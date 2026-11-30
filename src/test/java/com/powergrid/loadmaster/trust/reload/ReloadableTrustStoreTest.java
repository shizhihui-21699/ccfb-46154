package com.powergrid.loadmaster.trust.reload;

import com.powergrid.loadmaster.trust.audit.JulAuditSink;
import com.powergrid.loadmaster.trust.config.PasswordSuppliers;
import com.powergrid.loadmaster.trust.config.TrustStoreConfig;
import com.powergrid.loadmaster.trust.crypto.Digests;
import com.powergrid.loadmaster.trust.fixtures.TestKeystores;
import com.powergrid.loadmaster.trust.fixtures.TestPki;
import com.powergrid.loadmaster.trust.keystore.TrustAnchorSnapshot;
import com.powergrid.loadmaster.trust.keystore.TrustStoreLoader;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ReloadableTrustStoreTest {

    @TempDir
    Path tempDir;

    private TrustStoreConfig config(Path store) {
        return TrustStoreConfig.builder(store, PasswordSuppliers.of(TestKeystores.PASSWORD))
                .watchServiceEnabled(false)        // 测试用手动 reload，保证确定性
                .reloadIntervalMillis(1_000)
                .build();
    }

    @Test
    void swapsSnapshotAfterValidReplacementAndKeepsOldOnFailure() throws Exception {
        TestPki.GeneratedCert root1 = TestPki.rootCa("root-v1");
        TestPki.GeneratedCert root2 = TestPki.rootCa("root-v2");
        Path store = tempDir.resolve("trust.p12");
        TestKeystores.createTrustStore("PKCS12", store,
                List.of(new TestKeystores.NamedCert("root", root1.certificate())));

        AtomicInteger swaps = new AtomicInteger();
        ReloadableTrustStore holder = new ReloadableTrustStore(
                new TrustStoreLoader(config(store), new JulAuditSink()),
                config(store), new JulAuditSink(), s -> swaps.incrementAndGet());
        holder.start();
        String firstHash = holder.currentSnapshot().fileHashHex();
        assertEquals(1, holder.currentSnapshot().anchorCount());

        // 合法替换：加入第二个锚点
        Path goodV2 = tempDir.resolve("v2.p12");
        TestKeystores.createTrustStore("PKCS12", goodV2, List.of(
                new TestKeystores.NamedCert("root1", root1.certificate()),
                new TestKeystores.NamedCert("root2", root2.certificate())));
        Files.copy(goodV2, store, StandardCopyOption.REPLACE_EXISTING);

        assertTrue(holder.reload());
        assertEquals(2, holder.currentSnapshot().anchorCount());
        assertFalse(firstHash.equals(holder.currentSnapshot().fileHashHex()));
        assertEquals(1, swaps.get());

        // 非法替换：篡改文件——旧快照必须保留
        Path tampered = TestKeystores.tamperCopy(store, tempDir.resolve("bad.p12"));
        Files.copy(tampered, store, StandardCopyOption.REPLACE_EXISTING);
        assertFalse(holder.reload());
        assertEquals(2, holder.currentSnapshot().anchorCount(),
                "坏文件不得替换当前有效快照");
        assertEquals(1, swaps.get(), "失败重载不得触发 swap 回调");

        holder.close();
    }

    @Test
    void unchangedFileSkipsReload() throws Exception {
        TestPki.GeneratedCert root = TestPki.rootCa("root");
        Path store = tempDir.resolve("trust.jks");
        TestKeystores.createTrustStore("JKS", store,
                List.of(new TestKeystores.NamedCert("root", root.certificate())));
        ReloadableTrustStore holder = new ReloadableTrustStore(
                new TrustStoreLoader(config(store), new JulAuditSink()),
                config(store), new JulAuditSink(), null);
        holder.start();
        // mtime 未变时跳过（同毫秒替换的极端情况由文件哈希校验兜底）
        assertFalse(holder.reload());
        holder.close();
    }

    @Test
    void anchorDiffIsDetectableAcrossGenerations() throws Exception {
        TestPki.GeneratedCert root1 = TestPki.rootCa("root-v1");
        TestPki.GeneratedCert root2 = TestPki.rootCa("root-v2");
        Path store = tempDir.resolve("trust.p12");
        TestKeystores.createTrustStore("PKCS12", store,
                List.of(new TestKeystores.NamedCert("root", root1.certificate())));
        ReloadableTrustStore holder = new ReloadableTrustStore(
                new TrustStoreLoader(config(store), new JulAuditSink()),
                config(store), new JulAuditSink(), null);
        TrustAnchorSnapshot first = holder.start();

        Path v2 = tempDir.resolve("v2.p12");
        TestKeystores.createTrustStore("PKCS12", v2,
                List.of(new TestKeystores.NamedCert("root", root2.certificate())));
        Files.copy(v2, store, StandardCopyOption.REPLACE_EXISTING);
        assertTrue(holder.reload());

        TrustAnchorSnapshot.AnchorDiff diff = holder.currentSnapshot().diffAgainst(first);
        assertEquals(1, diff.added().size());
        assertEquals(1, diff.removed().size());
        holder.close();
    }

    @Test
    void initialLoadFailureAbortsStart() throws Exception {
        Path missing = tempDir.resolve("missing.jks");
        ReloadableTrustStore holder = new ReloadableTrustStore(
                new TrustStoreLoader(config(missing), new JulAuditSink()),
                config(missing), new JulAuditSink(), null);
        assertThrows(com.powergrid.loadmaster.trust.TrustEngineException.class, holder::start);
    }

    @Test
    void snapshotIsImmutableToCallers() throws Exception {
        TestPki.GeneratedCert root = TestPki.rootCa("root");
        Path store = tempDir.resolve("trust.jks");
        TestKeystores.createTrustStore("JKS", store,
                List.of(new TestKeystores.NamedCert("root", root.certificate())));
        ReloadableTrustStore holder = new ReloadableTrustStore(
                new TrustStoreLoader(config(store), new JulAuditSink()),
                config(store), new JulAuditSink(), null);
        holder.start();
        assertThrows(UnsupportedOperationException.class,
                () -> holder.currentSnapshot().anchors().add(null));
        holder.close();
    }

    private static void assertThrows(Class<? extends Throwable> type, Runnable r) {
        org.junit.jupiter.api.Assertions.assertThrows(type, r::run);
    }

    @Test
    void hashHelpersAreStable() {
        String fp = Digests.sha256Hex(new byte[] {1, 2, 3});
        assertEquals(64, fp.length());
    }
}
