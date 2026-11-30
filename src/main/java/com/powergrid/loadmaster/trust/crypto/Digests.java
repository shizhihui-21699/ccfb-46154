package com.powergrid.loadmaster.trust.crypto;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.util.Locale;

/** SHA-256 指纹工具：信任库文件哈希、锚点允许清单、验证缓存键统一使用同一编码。 */
public final class Digests {

    private static final char[] HEX = "0123456789abcdef".toCharArray();

    private Digests() {
    }

    public static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("JDK 缺少 SHA-256 实现", e);
        }
    }

    /** 证书 DER 编码的 SHA-256，小写冒号分隔 hex，例如 ab:cd:... */
    public static String sha256Hex(X509Certificate certificate) {
        try {
            return toHex(sha256(certificate.getEncoded()));
        } catch (CertificateEncodingException e) {
            throw new IllegalArgumentException("证书无法 DER 编码: " + certificate, e);
        }
    }

    public static String sha256Hex(byte[] data) {
        return toHex(sha256(data));
    }

    public static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(HEX[(b >> 4) & 0xF]).append(HEX[b & 0xF]);
        }
        return sb.toString();
    }

    /** 容忍冒号/空白/大小写差异，统一成小写无分隔 hex 后比较。 */
    public static String normalizeFingerprint(String raw) {
        return raw.toLowerCase(Locale.ROOT).replaceAll("[:\\s-]", "");
    }
}
