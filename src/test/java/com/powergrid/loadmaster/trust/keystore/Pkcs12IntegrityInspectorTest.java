package com.powergrid.loadmaster.trust.keystore;

import com.powergrid.loadmaster.trust.TrustStoreIntegrityException;
import com.powergrid.loadmaster.trust.fixtures.TestKeystores;
import com.powergrid.loadmaster.trust.fixtures.TestPki;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class Pkcs12IntegrityInspectorTest {

    @TempDir
    Path tempDir;

    @Test
    void acceptsModernPfxWithStrongMac() throws Exception {
        TestPki.GeneratedCert root = TestPki.rootCa("test-root");
        Path p12 = TestKeystores.createTrustStore("PKCS12",
                tempDir.resolve("strong.p12"),
                List.of(new TestKeystores.NamedCert("root", root.certificate())));

        Pkcs12IntegrityInspector.MacInfo info = Pkcs12IntegrityInspector.inspect(
                TestKeystores.readAll(p12),
                Pkcs12IntegrityInspector.DEFAULT_ALLOWED_DIGESTS);
        assertTrue(info.present());
        // JDK 17+ 默认 PB MAC 为 HMAC-SHA256 家族
        assertTrue(info.digestAlgorithm().contains("256"),
                "期望强 MAC 算法，实际=" + info.digestAlgorithm());
    }

    @Test
    void rejectsPfxWithoutMacData() throws Exception {
        TestPki.GeneratedCert root = TestPki.rootCa("test-root");
        Path macLess = TestKeystores.createMacLessPfx(
                tempDir.resolve("no-mac.p12"),
                List.of(new TestKeystores.NamedCert("root", root.certificate())));

        TrustStoreIntegrityException ex = assertThrows(TrustStoreIntegrityException.class,
                () -> Pkcs12IntegrityInspector.inspect(
                        TestKeystores.readAll(macLess),
                        Pkcs12IntegrityInspector.DEFAULT_ALLOWED_DIGESTS));
        assertTrue(ex.getMessage().contains("macData"),
                "错误必须明确指出缺少 macData，实际: " + ex.getMessage());
    }

    @Test
    void rejectsMalformedDer() {
        byte[] broken = {0x30, 0x05, 0x02, 0x01};
        assertThrows(TrustStoreIntegrityException.class,
                () -> Pkcs12IntegrityInspector.inspect(
                        broken, Pkcs12IntegrityInspector.DEFAULT_ALLOWED_DIGESTS));
    }

    @Test
    void rejectsWrongPfxVersion() throws Exception {
        // 手工构造 version=2 的 PFX 外壳
        byte[] version = {0x02, 0x01, 0x02};
        byte[] dummyOctet = {0x04, 0x00};
        byte[] pfx = TestKeystores.derSequence(version, dummyOctet);
        TrustStoreIntegrityException ex = assertThrows(TrustStoreIntegrityException.class,
                () -> Pkcs12IntegrityInspector.inspect(
                        pfx, Pkcs12IntegrityInspector.DEFAULT_ALLOWED_DIGESTS));
        assertEquals(true, ex.getMessage().contains("version"));
    }
}
