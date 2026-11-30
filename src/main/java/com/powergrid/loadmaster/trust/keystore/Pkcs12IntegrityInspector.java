package com.powergrid.loadmaster.trust.keystore;

import com.powergrid.loadmaster.trust.TrustStoreIntegrityException;
import com.powergrid.loadmaster.trust.asn1.Asn1DecodingException;
import com.powergrid.loadmaster.trust.asn1.DerReader;
import com.powergrid.loadmaster.trust.asn1.DerReader.Tlv;

import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * PKCS#12（RFC 7292）完整性探针。
 *
 * <p>为什么需要这个类：{@link java.security.KeyStore} 对 PKCS12 的处理是——PFX 里没有
 * macData 时，传 null/空口令也能把证书 bag 全部加载出来且不报错。也就是说仅靠 KeyStore API
 * 无法区分“带 MAC、已校验完整性”和“无 MAC、完全不校验”的文件。本类在把字节交给 KeyStore
 * 之前先做结构检查：</p>
 * <ol>
 *   <li>外层必须是 PFX SEQUENCE，version 必须为 3；</li>
 *   <li>必须存在 MacData（缺失即拒绝，杜绝无 MAC PFX 投毒）；</li>
 *   <li>MAC 摘要算法 OID 必须在配置允许列表内（默认拒绝 SHA-1/MD5 等弱算法）。</li>
 * </ol>
 *
 * <p>结构通过后，加载层仍以非空口令调用 KeyStore.load，由 JDK 执行真正的 HMAC 比对；
 * 口令错误或内容被篡改时 JDK 抛错，加载层统一转成 {@link TrustStoreIntegrityException}。</p>
 */
public final class Pkcs12IntegrityInspector {

    /** PFX: 1.2.840.113549.1.12.10.1 */
    public static final String PFX_OID = "1.2.840.113549.1.12.10.1";

    /** DigestAlgorithmIdentifier 允许的 OID -> 人类可读名称。 */
    public static final Map<String, String> SUPPORTED_DIGEST_OIDS = Map.of(
            "2.16.840.1.101.3.4.2.1", "SHA-256",
            "2.16.840.1.101.3.4.2.2", "SHA-384",
            "2.16.840.1.101.3.4.2.3", "SHA-512",
            "2.16.840.1.101.3.4.2.4", "SHA-224",
            "1.3.14.3.2.26", "SHA-1",
            "1.2.840.113549.2.7", "HMAC-SHA-1",
            "1.2.840.113549.2.9", "HMAC-SHA-256",
            "1.2.840.113549.2.10", "HMAC-SHA-384",
            "1.2.840.113549.2.11", "HMAC-SHA-512"
    );

    /** 默认允许的强算法集合；SHA-1 家族默认拒绝。 */
    public static final Set<String> DEFAULT_ALLOWED_DIGESTS =
            Set.of("SHA-256", "SHA-384", "SHA-512", "SHA-224",
                    "HMAC-SHA-256", "HMAC-SHA-384", "HMAC-SHA-512");

    private Pkcs12IntegrityInspector() {
    }

    /** 探针结论。 */
    public record MacInfo(boolean present, String digestAlgorithm, String digestOid) {
    }

    /**
     * 检查 PFX 字节。
     *
     * @param allowedDigestNames 允许的 MAC 摘要算法名称集合（名称取自 {@link #SUPPORTED_DIGEST_OIDS} 的 value）
     * @throws TrustStoreIntegrityException 无 macData、版本错误、算法过弱或结构畸形
     */
    public static MacInfo inspect(byte[] pfxBytes, Set<String> allowedDigestNames) {
        final Tlv pfx;
        final List<Tlv> pfxChildren;
        try {
            pfx = DerReader.parseSingle(pfxBytes);
            if (pfx.tag() != DerReader.TAG_SEQUENCE) {
                throw new TrustStoreIntegrityException(
                        "PKCS12 外层不是 SEQUENCE，tag=0x" + Integer.toHexString(pfx.tag()));
            }
            pfxChildren = DerReader.children(pfx);
        } catch (Asn1DecodingException e) {
            throw new TrustStoreIntegrityException("PKCS12 结构解析失败，按篡改处理: " + e.getMessage(), e);
        }
        if (pfxChildren.size() < 2) {
            throw new TrustStoreIntegrityException(
                    "PFX 结构不完整（缺少 version/authSafe），按篡改处理");
        }
        long version = DerReader.integerValue(pfxChildren.get(0));
        if (version != 3) {
            throw new TrustStoreIntegrityException("PFX version 必须为 3，实际=" + version);
        }

        Tlv macData = findMacData(pfxChildren);
        if (macData == null) {
            throw new TrustStoreIntegrityException(
                    "PKCS12 文件缺少 macData：没有任何完整性保护，KeyStore 将以空口令静默加载，拒绝使用");
        }

        List<Tlv> macDataChildren;
        try {
            macDataChildren = DerReader.children(macData);
        } catch (Asn1DecodingException e) {
            throw new TrustStoreIntegrityException("macData 解析失败，按篡改处理: " + e.getMessage(), e);
        }
        if (macDataChildren.isEmpty()) {
            throw new TrustStoreIntegrityException("macData 为空，按篡改处理");
        }
        // MacData ::= SEQUENCE { mac DigestInfo, macSalt OCTET STRING, iterations INTEGER OPTIONAL }
        Tlv digestInfo = macDataChildren.get(0);
        Tlv algorithmId = firstChildOrFail(digestInfo, "DigestInfo");
        Tlv oidNode = firstChildOrFail(algorithmId, "AlgorithmIdentifier");
        String oid = DerReader.oidToString(oidNode);
        String name = SUPPORTED_DIGEST_OIDS.get(oid);
        if (name == null) {
            throw new TrustStoreIntegrityException(
                    "PKCS12 MAC 使用了未知/不支持的摘要算法 OID=" + oid);
        }
        if (!allowedDigestNames.contains(name)) {
            throw new TrustStoreIntegrityException(
                    "PKCS12 MAC 摘要算法 " + name + " (" + oid + ") 不在允许列表 "
                            + allowedDigestNames + " 内，拒绝使用（防止弱算法完整性保护）");
        }
        return new MacInfo(true, name, oid);
    }

    /** PFX 第 3 个直接子节点（可选）即 MacData SEQUENCE。 */
    private static Tlv findMacData(List<Tlv> pfxChildren) {
        if (pfxChildren.size() < 3) {
            return null;
        }
        Tlv candidate = pfxChildren.get(2);
        return candidate.tag() == DerReader.TAG_SEQUENCE ? candidate : null;
    }

    private static Tlv firstChildOrFail(Tlv sequence, String what) {
        try {
            List<Tlv> children = DerReader.children(sequence);
            if (children.isEmpty()) {
                throw new TrustStoreIntegrityException(what + " 结构为空，按篡改处理");
            }
            return children.get(0);
        } catch (Asn1DecodingException e) {
            throw new TrustStoreIntegrityException(what + " 解析失败，按篡改处理: " + e.getMessage(), e);
        }
    }
}
