package com.powergrid.loadmaster.trust.keystore;

import com.powergrid.loadmaster.trust.TrustStoreIntegrityException;
import com.powergrid.loadmaster.trust.crypto.Digests;
import com.powergrid.loadmaster.trust.fixtures.TestPki;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AnchorPinStoreTest {

    @TempDir
    Path tempDir;

    @Test
    void parsesFingerprintsWithColonsAndComments() throws Exception {
        TestPki.GeneratedCert root = TestPki.rootCa("root");
        String fp = Digests.sha256Hex(root.certificate());
        String withColons = fp.replaceAll("(.{2})", "$1:").replaceAll(":$", "");
        Path file = tempDir.resolve("pins.txt");
        Files.writeString(file, "# 注释行\n\n " + withColons + " \n");

        AnchorPinStore store = AnchorPinStore.load(file);
        AnchorPinStore.PinDiff diff = store.compare(java.util.List.of(root.certificate()));
        assertTrue(diff.exactMatch());
    }

    @Test
    void detectsUnexpectedAndMissingAnchors() throws Exception {
        TestPki.GeneratedCert a = TestPki.rootCa("a");
        TestPki.GeneratedCert b = TestPki.rootCa("b");
        TestPki.GeneratedCert c = TestPki.rootCa("c");
        Path file = tempDir.resolve("pins.txt");
        Files.writeString(file, Digests.sha256Hex(a.certificate()) + "\n"
                + Digests.sha256Hex(b.certificate()) + "\n");

        AnchorPinStore store = AnchorPinStore.load(file);
        // 实际库：a 在，b 缺失，c 是未授权新增
        AnchorPinStore.PinDiff diff = store.compare(java.util.List.of(a.certificate(), c.certificate()));
        assertFalse(diff.exactMatch());
        assertEquals(1, diff.unexpected().size());
        assertEquals(1, diff.missing().size());
        assertThrows(TrustStoreIntegrityException.class, diff::requireExactMatch);
    }

    @Test
    void rejectsMalformedFingerprintLine() throws Exception {
        Path file = tempDir.resolve("pins.txt");
        Files.writeString(file, "not-a-hash\n");
        assertThrows(com.powergrid.loadmaster.trust.TrustStoreConfigurationException.class,
                () -> AnchorPinStore.load(file));
    }

    @Test
    void rejectsEmptyPinFile() throws Exception {
        Path file = tempDir.resolve("pins.txt");
        Files.writeString(file, "# 只有注释\n");
        assertThrows(com.powergrid.loadmaster.trust.TrustStoreConfigurationException.class,
                () -> AnchorPinStore.load(file));
    }

    @Test
    void rejectsMissingPinFile() {
        assertThrows(com.powergrid.loadmaster.trust.TrustStoreConfigurationException.class,
                () -> AnchorPinStore.load(tempDir.resolve("nope.txt")));
    }

    @Test
    void exposedSetIsImmutable() throws Exception {
        Path file = tempDir.resolve("pins.txt");
        TestPki.GeneratedCert root = TestPki.rootCa("root");
        Files.writeString(file, Digests.sha256Hex(root.certificate()) + "\n");
        AnchorPinStore store = AnchorPinStore.load(file);
        assertThrows(UnsupportedOperationException.class,
                () -> store.allowedFingerprints().addAll(Set.of("x")));
    }
}
