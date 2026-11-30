package com.powergrid.loadmaster.trust.keystore;

import com.powergrid.loadmaster.trust.TrustStoreConfigurationException;
import com.powergrid.loadmaster.trust.TrustStoreIntegrityException;
import com.powergrid.loadmaster.trust.audit.JulAuditSink;
import com.powergrid.loadmaster.trust.config.PasswordSuppliers;
import com.powergrid.loadmaster.trust.config.TrustStoreConfig;
import com.powergrid.loadmaster.trust.crypto.Digests;
import com.powergrid.loadmaster.trust.fixtures.TestKeystores;
import com.powergrid.loadmaster.trust.fixtures.TestPki;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TrustStoreLoaderTest {

    @TempDir
    Path tempDir;

    private TrustStoreConfig config(Path store) {
        return TrustStoreConfig.builder(store, PasswordSuppliers.of(TestKeystores.PASSWORD))
                .watchServiceEnabled(false)
                .build();
    }

    private TrustStoreLoader loader(TrustStoreConfig config) {
        return new TrustStoreLoader(config, new JulAuditSink());
    }

    // ---------- 正常路径 ----------

    @Test
    void loadsJksWithPasswordAndEnforcesIntegrityHash() throws Exception {
        TestPki.GeneratedCert root = TestPki.rootCa("root-jks");
        Path jks = TestKeystores.createTrustStore("JKS", tempDir.resolve("trust.jks"),
                List.of(new TestKeystores.NamedCert("root", root.certificate())));

        TrustAnchorSnapshot snapshot = loader(config(jks)).load();
        assertEquals(1, snapshot.anchorCount());
        assertEquals(TrustStoreFormat.JKS, snapshot.format());
        assertEquals(Digests.sha256Hex(Files.readAllBytes(jks)), snapshot.fileHashHex());
        assertEquals(root.certificate(), snapshot.anchors().get(0));
    }

    @Test
    void loadsPkcs12AndRecordsMacAlgorithm() throws Exception {
        TestPki.GeneratedCert root = TestPki.rootCa("root-p12");
        Path p12 = TestKeystores.createTrustStore("PKCS12", tempDir.resolve("trust.p12"),
                List.of(new TestKeystores.NamedCert("root", root.certificate())));

        TrustAnchorSnapshot snapshot = loader(config(p12)).load();
        assertEquals(TrustStoreFormat.PKCS12, snapshot.format());
        assertNotNull(snapshot.macAlgorithm());
        assertTrue(snapshot.macAlgorithm().contains("256"));
    }

    // ---------- 原始缺陷 1：无口令导致完整性不校验 ----------

    @Test
    void emptyPasswordIsRejectedUpfront() throws Exception {
        TestPki.GeneratedCert root = TestPki.rootCa("root");
        Path jks = TestKeystores.createTrustStore("JKS", tempDir.resolve("trust.jks"),
                List.of(new TestKeystores.NamedCert("root", root.certificate())));

        // 正确口令可以加载
        TrustStoreConfig good = TrustStoreConfig.builder(jks,
                        PasswordSuppliers.of(TestKeystores.PASSWORD))
                .watchServiceEnabled(false).build();
        assertEquals(1, loader(good).load().anchorCount());

        // 空口令供应器：入口直接拒绝（JKS 无口令即无完整性校验）
        TrustStoreConfig emptyPwd = TrustStoreConfig.builder(jks,
                        () -> new char[0])
                .watchServiceEnabled(false).build();
        TrustStoreConfigurationException ex = assertThrows(TrustStoreConfigurationException.class,
                () -> loader(emptyPwd).load());
        assertTrue(ex.getMessage().contains("口令"));

        // null 口令供应器同样拒绝
        TrustStoreConfig nullPwd = TrustStoreConfig.builder(jks, () -> null)
                .watchServiceEnabled(false).build();
        assertThrows(TrustStoreConfigurationException.class, () -> loader(nullPwd).load());
    }

    @Test
    void tamperedJksIsDetectedBecausePasswordForcesHashCheck() throws Exception {
        TestPki.GeneratedCert root = TestPki.rootCa("root");
        Path good = TestKeystores.createTrustStore("JKS", tempDir.resolve("good.jks"),
                List.of(new TestKeystores.NamedCert("root", root.certificate())));
        Path tampered = TestKeystores.tamperCopy(good, tempDir.resolve("tampered.jks"));

        // 佐证原始缺陷：JDK 用 null 口令加载被篡改 JKS 时静默成功
        assertTrue(TestKeystores.jdkSilentlyLoadsWithNullPassword(tampered),
                "测试前提：JDK 无口令加载确实不校验 JKS 完整性");

        // 我们的加载器必须拒绝
        TrustStoreIntegrityException ex = assertThrows(TrustStoreIntegrityException.class,
                () -> loader(config(tampered)).load());
        assertTrue(ex.getMessage().contains("完整性"));
    }

    @Test
    void wrongPasswordIsRejected() throws Exception {
        TestPki.GeneratedCert root = TestPki.rootCa("root");
        Path jks = TestKeystores.createTrustStore("JKS", tempDir.resolve("trust.jks"),
                List.of(new TestKeystores.NamedCert("root", root.certificate())));
        TrustStoreConfig cfg = TrustStoreConfig.builder(jks,
                        PasswordSuppliers.of("wrong-password".toCharArray()))
                .watchServiceEnabled(false).build();
        assertThrows(TrustStoreIntegrityException.class, () -> loader(cfg).load());
    }

    @Test
    void tamperedPkcs12IsDetected() throws Exception {
        TestPki.GeneratedCert root = TestPki.rootCa("root");
        Path good = TestKeystores.createTrustStore("PKCS12", tempDir.resolve("good.p12"),
                List.of(new TestKeystores.NamedCert("root", root.certificate())));
        Path tampered = TestKeystores.tamperCopy(good, tempDir.resolve("tampered.p12"));
        assertThrows(TrustStoreIntegrityException.class,
                () -> loader(config(tampered)).load());
    }

    @Test
    void macLessPfxIsRejectedEvenThoughKeyStoreAcceptsIt() throws Exception {
        TestPki.GeneratedCert root = TestPki.rootCa("root");
        Path macLess = TestKeystores.createMacLessPfx(tempDir.resolve("no-mac.p12"),
                List.of(new TestKeystores.NamedCert("root", root.certificate())));
        TrustStoreIntegrityException ex = assertThrows(TrustStoreIntegrityException.class,
                () -> loader(config(macLess)).load());
        assertTrue(ex.getMessage().contains("macData"));
    }

    // ---------- 原始缺陷 2：文件缺失静默回退默认根 ----------

    @Test
    void missingFileFailsClosedAndNeverFallsBackToCacerts() {
        Path missing = tempDir.resolve("does-not-exist.jks");
        TrustStoreConfigurationException ex = assertThrows(TrustStoreConfigurationException.class,
                () -> loader(config(missing)).load());
        assertTrue(ex.getMessage().contains("缺失"));
        assertTrue(ex.getMessage().contains("fail-closed"));
    }

    // ---------- 纵深防御：锚点允许清单 ----------

    @Test
    void pinListRejectsUnauthorizedAddedRoot() throws Exception {
        TestPki.GeneratedCert authorized = TestPki.rootCa("authorized-root");
        TestPki.GeneratedCert attacker = TestPki.rootCa("redteam-root");

        Path store = TestKeystores.createTrustStore("PKCS12", tempDir.resolve("trust.p12"),
                List.of(new TestKeystores.NamedCert("root", authorized.certificate())));
        Path pinFile = tempDir.resolve("pins.txt");
        Files.writeString(pinFile, "# 运维签发的允许清单\n"
                + Digests.sha256Hex(authorized.certificate()) + "\n");

        TrustStoreConfig goodCfg = TrustStoreConfig.builder(store,
                        PasswordSuppliers.of(TestKeystores.PASSWORD))
                .anchorPinFile(pinFile).watchServiceEnabled(false).build();
        assertEquals(1, loader(goodCfg).load().anchorCount());

        // 红队拿口令重写信任库，加入自己的根
        Path poisoned = tempDir.resolve("poisoned.p12");
        TestKeystores.createTrustStore("PKCS12", poisoned, List.of(
                new TestKeystores.NamedCert("root", authorized.certificate()),
                new TestKeystores.NamedCert("redteam", attacker.certificate())));
        TrustStoreConfig poisonedCfg = TrustStoreConfig.builder(poisoned,
                        PasswordSuppliers.of(TestKeystores.PASSWORD))
                .anchorPinFile(pinFile).watchServiceEnabled(false).build();

        TrustStoreIntegrityException ex = assertThrows(TrustStoreIntegrityException.class,
                () -> loader(poisonedCfg).load());
        assertTrue(ex.getMessage().contains("允许清单"));
    }

    @Test
    void missingPinFileAlsoFailsClosed() throws Exception {
        TestPki.GeneratedCert root = TestPki.rootCa("root");
        Path store = TestKeystores.createTrustStore("JKS", tempDir.resolve("trust.jks"),
                List.of(new TestKeystores.NamedCert("root", root.certificate())));
        TrustStoreConfig cfg = TrustStoreConfig.builder(store,
                        PasswordSuppliers.of(TestKeystores.PASSWORD))
                .anchorPinFile(tempDir.resolve("no-pins.txt"))
                .watchServiceEnabled(false).build();
        assertThrows(TrustStoreConfigurationException.class, () -> loader(cfg).load());
    }

    // ---------- 条目级约束 ----------

    @Test
    void rejectsTrustStoreContainingPrivateKeyEntries() throws Exception {
        TestPki.GeneratedCert ca = TestPki.rootCa("ca-with-key");
        Path store = TestKeystores.createKeystoreWithPrivateKey(
                tempDir.resolve("with-key.p12"), ca);
        TrustStoreIntegrityException ex = assertThrows(TrustStoreIntegrityException.class,
                () -> loader(config(store)).load());
        assertTrue(ex.getMessage().contains("KeyEntry"));
    }

    @Test
    void rejectsNonCaCertificateAsAnchor() throws Exception {
        TestPki.GeneratedCert root = TestPki.rootCa("root");
        TestPki.GeneratedCert leaf = TestPki.leaf("meter-001", root);
        // 叶子证书（无 CA 约束）被错误放进信任库
        Path store = TestKeystores.createTrustStore("PKCS12", tempDir.resolve("bad-anchor.p12"),
                List.of(new TestKeystores.NamedCert("leaf", leaf.certificate())));
        TrustStoreIntegrityException ex = assertThrows(TrustStoreIntegrityException.class,
                () -> loader(config(store)).load());
        assertTrue(ex.getMessage().contains("CA"));
    }
}
