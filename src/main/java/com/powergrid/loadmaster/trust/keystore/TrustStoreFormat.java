package com.powergrid.loadmaster.trust.keystore;

/**
 * 受支持的信任库格式。格式只能由文件内容魔数判定，扩展名（.jks/.p12）不可信——
 * 攻击者可以把任意内容改名成受信任的文件名。
 *
 * <p>完整性保护差异（本项目的核心防御依据）：</p>
 * <ul>
 *   <li>JKS：整库基于口令的 keyed 哈希（SHA-1 派生）。<b>只有传入非空口令时才校验</b>，
 *       传 null 口令加载被篡改的库不会报错——这正是红队投毒得手的根因之一。</li>
 *   <li>JCEKS：同 JKS 的整库哈希机制。遗留格式，组件仍可加载以兼容存量系统，
 *       但运维应规划迁移到 PKCS12（其 PBE 算法为 TripleDES/MD5 时代设计）。</li>
 *   <li>PKCS12：RFC 7292 的 MacData 是可选字段。没有 MacData 的 PFX 用 null 口令也能被
 *       KeyStore API 静默加载；本项目在 KeyStore 加载前自行解析 ASN.1，强制要求 MacData 存在
 *       且摘要算法在允许列表内，再配合非空口令让 JDK 真正执行 MAC 校验。</li>
 * </ul>
 */
public enum TrustStoreFormat {

    JKS("JKS", new byte[] {(byte) 0xFE, (byte) 0xED, (byte) 0xFE, (byte) 0xED}),
    JCEKS("JCEKS", new byte[] {(byte) 0xFE, (byte) 0xED, (byte) 0xFE, (byte) 0xCE}),
    PKCS12("PKCS12", new byte[] {0x30}),
    PEM("PEM", null);

    private final String keyStoreType;
    private final byte[] magic;

    TrustStoreFormat(String keyStoreType, byte[] magic) {
        this.keyStoreType = keyStoreType;
        this.magic = magic;
    }

    /** 对应 {@link java.security.KeyStore#getInstance(String)} 使用的类型名。 */
    public String keyStoreType() {
        return keyStoreType;
    }

    /**
     * 按内容魔数识别格式。
     *
     * @throws com.powergrid.loadmaster.trust.TrustStoreConfigurationException
     *         格式未知（包括 PEM 明文证书目录——该格式没有任何完整性保护，明确拒绝）
     */
    public static TrustStoreFormat detect(byte[] content) {
        if (content == null || content.length < 4) {
            throw new com.powergrid.loadmaster.trust.TrustStoreConfigurationException(
                    "信任库内容为空或过短，无法识别格式");
        }
        if (startsWith(content, JKS.magic)) {
            return JKS;
        }
        if (startsWith(content, JCEKS.magic)) {
            return JCEKS;
        }
        if (content[0] == 0x30) {
            // SEQUENCE 标签：DER 编码的 PKCS#12 PFX（也可能是其它 ASN.1 结构，
            // 由 Pkcs12IntegrityInspector 进一步验证 PFX version == 3）
            return PKCS12;
        }
        if (content.length >= 11 && looksLikePem(content)) {
            throw new com.powergrid.loadmaster.trust.TrustStoreConfigurationException(
                    "检测到 PEM 明文证书格式：该格式没有口令完整性保护，禁止作为信任库使用");
        }
        throw new com.powergrid.loadmaster.trust.TrustStoreConfigurationException(
                "未知信任库格式，前 4 字节=" + toHex(content, 4));
    }

    private static boolean startsWith(byte[] content, byte[] magic) {
        if (content.length < magic.length) {
            return false;
        }
        for (int i = 0; i < magic.length; i++) {
            if (content[i] != magic[i]) {
                return false;
            }
        }
        return true;
    }

    private static boolean looksLikePem(byte[] content) {
        byte[] prefix = "-----BEGIN ".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        if (content.length < prefix.length) {
            return false;
        }
        for (int i = 0; i < prefix.length; i++) {
            if (content[i] != prefix[i]) {
                return false;
            }
        }
        return true;
    }

    private static String toHex(byte[] data, int limit) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < Math.min(limit, data.length); i++) {
            sb.append(String.format("%02X ", data[i]));
        }
        return sb.toString().trim();
    }
}
