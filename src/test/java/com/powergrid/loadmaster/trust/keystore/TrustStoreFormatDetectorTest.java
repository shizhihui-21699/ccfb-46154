package com.powergrid.loadmaster.trust.keystore;

import com.powergrid.loadmaster.trust.TrustStoreConfigurationException;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class TrustStoreFormatDetectorTest {

    @Test
    void detectsJksByMagicBytes() {
        // JKS 魔数 FE ED FE ED（注意与 JCEKS 的 FE ED FE CE 区分）
        byte[] jksHeader = {(byte) 0xFE, (byte) 0xED, (byte) 0xFE, (byte) 0xED, 0, 0, 0, 1};
        assertEquals(TrustStoreFormat.JKS, TrustStoreFormat.detect(jksHeader));
    }

    @Test
    void detectsJceksByMagicBytes() {
        byte[] jceksHeader = {(byte) 0xFE, (byte) 0xED, (byte) 0xFE, (byte) 0xCE, 0, 0, 0, 1};
        assertEquals(TrustStoreFormat.JCEKS, TrustStoreFormat.detect(jceksHeader));
    }

    @Test
    void detectsPkcs12ByDerSequenceTag() {
        // 典型 PFX 起始：SEQUENCE + 长形式长度
        byte[] pfxHeader = {0x30, (byte) 0x82, 0x01, 0x23, 0x02, 0x01, 0x03};
        assertEquals(TrustStoreFormat.PKCS12, TrustStoreFormat.detect(pfxHeader));
    }

    @Test
    void rejectsPemPlaintextExplicitly() {
        byte[] pem = "-----BEGIN CERTIFICATE-----".getBytes(StandardCharsets.US_ASCII);
        TrustStoreConfigurationException ex = assertThrows(
                TrustStoreConfigurationException.class, () -> TrustStoreFormat.detect(pem));
        // 错误信息必须点明无完整性保护，而不是模糊的“格式错误”
        org.junit.jupiter.api.Assertions.assertTrue(ex.getMessage().contains("PEM"));
    }

    @Test
    void rejectsUnknownMagic() {
        byte[] garbage = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60};
        assertThrows(TrustStoreConfigurationException.class,
                () -> TrustStoreFormat.detect(garbage));
    }

    @Test
    void rejectsEmptyOrTruncatedContent() {
        assertThrows(TrustStoreConfigurationException.class,
                () -> TrustStoreFormat.detect(new byte[] {0x30}));
        assertThrows(TrustStoreConfigurationException.class,
                () -> TrustStoreFormat.detect(new byte[0]));
    }
}
