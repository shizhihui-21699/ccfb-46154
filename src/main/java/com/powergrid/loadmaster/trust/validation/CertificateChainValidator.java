package com.powergrid.loadmaster.trust.validation;

import com.powergrid.loadmaster.trust.TrustEngineException;
import com.powergrid.loadmaster.trust.audit.AuditEvent;
import com.powergrid.loadmaster.trust.audit.AuditSink;
import com.powergrid.loadmaster.trust.config.TrustStoreConfig;
import com.powergrid.loadmaster.trust.keystore.TrustAnchorSnapshot;

import java.security.GeneralSecurityException;
import java.security.InvalidAlgorithmParameterException;
import java.security.cert.CertPath;
import java.security.cert.CertPathBuilder;
import java.security.cert.CertPathBuilderException;
import java.security.cert.CertStore;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXBuilderParameters;
import java.security.cert.PKIXCertPathBuilderResult;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CertSelector;
import java.security.cert.X509Certificate;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

/**
 * 证书链 PKIX 验证器（RFC 5280），信任决策的真正执行点。
 *
 * <h2>关键设计：信任锚只来自显式快照</h2>
 * 通过 {@link PKIXBuilderParameters#PKIXBuilderParameters(Set, X509CertSelector)}
 * 传入快照中的锚点集合，<b>不</b>使用 {@code TrustManagerFactory.getDefaultAlgorithm()} 或
 * 基于 KeyStore 的默认构造——后者在库缺失/为空时会悄悄连到 JDK 自带 cacerts 公共根列表，
 * 这是原始系统第二个被利用的缺陷。锚点集合为空时 PKIX 参数构造直接抛错，天然 fail-closed。
 *
 * <h2>中间机构约束由 PKIX 算法原生强制</h2>
 * <ul>
 *   <li>BasicConstraints.cA 与 pathLenConstraint：中间 CA 超深度签发直接路径构建失败；</li>
 *   <li>NameConstraints：带名称约束的中间 CA，叶子不在允许子树内即拒绝；</li>
 *   <li>KeyUsage、有效期、签名算法、AKI/SKI 链关系均由 PKIX builder 校验；</li>
 *   <li>本类在算法之外再做显式深度上限和叶子非 CA 检查，作为审计可见的二次防线。</li>
 * </ul>
 */
public final class CertificateChainValidator {

    private final Supplier<TrustAnchorSnapshot> snapshotSupplier;
    private final TrustStoreConfig config;
    private final ValidationCache cache;
    private final AuditSink auditSink;
    private final CertPathBuilder pathBuilder;

    public CertificateChainValidator(Supplier<TrustAnchorSnapshot> snapshotSupplier,
                                     TrustStoreConfig config,
                                     ValidationCache cache,
                                     AuditSink auditSink) {
        this.snapshotSupplier = snapshotSupplier;
        this.config = config;
        this.cache = cache;
        this.auditSink = auditSink;
        try {
            this.pathBuilder = CertPathBuilder.getInstance("PKIX");
        } catch (GeneralSecurityException e) {
            throw new TrustEngineException("JDK 缺少 PKIX CertPathBuilder", e);
        }
    }

    /**
     * 验证终端电表提交的证书链。
     *
     * @param presentedChain 终端实体证书在前，其后为终端提交的中间证书
     * @return 信任决策（含缓存命中信息）；拒绝时抛 {@link GeneralSecurityException}
     */
    public TrustDecision validate(List<X509Certificate> presentedChain)
            throws GeneralSecurityException {

        if (presentedChain == null || presentedChain.isEmpty()) {
            throw new CertPathBuilderException("终端未提交证书链");
        }
        String key = ValidationCache.cacheKey(presentedChain);
        ValidationCache.Entry cached = cache.get(key);
        if (cached != null) {
            if (cached.trusted()) {
                return TrustDecision.trusted(cached.reason(), true);
            }
            throw new CertPathBuilderException("命中负缓存，此前验证失败: " + cached.reason());
        }

        TrustAnchorSnapshot snapshot = snapshotSupplier.get();
        PKIXCertPathBuilderResult result = buildPath(presentedChain, snapshot);
        applyExplicitChecks(presentedChain, result);

        cache.putPositive(key, presentedChain);
        return TrustDecision.trusted("pkix-validated", false);
    }

    private PKIXCertPathBuilderResult buildPath(List<X509Certificate> presented,
                                                TrustAnchorSnapshot snapshot)
            throws GeneralSecurityException {

        X509Certificate leaf = presented.get(0);
        X509CertSelector target = new X509CertSelector();
        target.setCertificate(leaf);

        Set<TrustAnchor> anchors = new HashSet<>();
        for (X509Certificate anchorCert : snapshot.anchors()) {
            anchors.add(new TrustAnchor(anchorCert, null));
        }
        if (anchors.isEmpty()) {
            // 理论上加载层已拦截零锚点，这里再守一道
            throw new InvalidAlgorithmParameterException("信任锚集合为空，拒绝验证");
        }

        PKIXBuilderParameters params;
        try {
            params = new PKIXBuilderParameters(anchors, target);
        } catch (InvalidAlgorithmParameterException e) {
            throw new CertPathBuilderException("构建 PKIX 参数失败: " + e.getMessage(), e);
        }

        // 终端提交的中间证书作为候选材料，builder 自行择优建链
        CertStore intermediates = CertStore.getInstance("Collection",
                new CollectionCertStoreParameters(presented));
        params.addCertStore(intermediates);

        // 显式策略，不依赖全局默认值
        params.setMaxPathLength(config.maxChainDepth() - 1);
        params.setRevocationEnabled(config.revocationEnabled());
        if (config.revocationEnabled()) {
            configureRevocation(params);
        }
        // 保留 JDK 安全默认：不调用 setExplicitPolicyRequired/setPolicyQualifiersRejected
        // 去放松证书策略校验

        try {
            return (PKIXCertPathBuilderResult) pathBuilder.build(params);
        } catch (CertPathBuilderException e) {
            cache.putNegative(ValidationCache.cacheKey(presented),
                    e.getClass().getSimpleName() + ":" + safeMessage(e));
            auditSink.emit(AuditEvent.of(AuditEvent.Level.WARN,
                    AuditEvent.EventType.CERTIFICATE_REJECTED,
                    "电表证书链 PKIX 验证失败: " + safeMessage(e),
                    java.util.Map.of(
                            "leafSubject", leaf.getSubjectX500Principal().getName(),
                            "anchorHash", snapshot.fileHashHex())));
            throw e;
        }
    }

    /**
     * 吊销检查配置。硬失败（默认）：OCSP/CRL 基础设施不可达即拒绝；
     * 软失败仅在显式配置 {@code revocationHardFail=false} 时开启，并写审计日志。
     */
    private void configureRevocation(PKIXBuilderParameters params) {
        var checker = pathBuilder.getRevocationChecker();
        if (checker instanceof java.security.cert.PKIXRevocationChecker prc) {
            java.util.Set<java.security.cert.PKIXRevocationChecker.Option> options =
                    new java.util.HashSet<>();
            // 只走证书声明的吊销通道，不向公共服务商发额外请求，适配电力专网
            if (!config.revocationHardFail()) {
                options.add(java.security.cert.PKIXRevocationChecker.Option.SOFT_FAIL);
                options.add(java.security.cert.PKIXRevocationChecker.Option.ONLY_END_ENTITY);
            }
            prc.setOptions(options);
            params.addCertPathChecker(prc);
        }
        if (!config.revocationHardFail()) {
            auditSink.emit(AuditEvent.of(AuditEvent.Level.WARN,
                    AuditEvent.EventType.CERTIFICATE_REJECTED,
                    "吊销检查配置为软失败模式，生产环境不推荐", Map.of()));
        }
    }

    /**
     * PKIX 之外的显式检查，保证关键约束即使被 JDK 默认策略调整也仍然生效，
     * 并且失败原因在审计日志中清晰可辨。
     */
    private void applyExplicitChecks(List<X509Certificate> presented,
                                     PKIXCertPathBuilderResult result)
            throws CertPathBuilderException {
        CertPath trustedPath = result.getCertPath();
        int pathLength = trustedPath.getCertificates().size();
        if (pathLength > config.maxChainDepth()) {
            throw new CertPathBuilderException(
                    "证书链深度 " + pathLength + " 超过配置上限 " + config.maxChainDepth());
        }

        X509Certificate leaf = presented.get(0);
        // 终端实体证书不得带 CA=true（电表证书被误配/伪造成 CA 的拦截）
        if (leaf.getBasicConstraints() != -1) {
            throw new CertPathBuilderException(
                    "终端实体证书带 CA 基本约束，拒绝作为电表叶子证书: "
                            + leaf.getSubjectX500Principal());
        }

        boolean[] keyUsage = leaf.getKeyUsage();
        if (keyUsage != null && !keyUsage[0]) {
            // bit 0 = digitalSignature，TLS 客户端认证必须支持
            throw new CertPathBuilderException(
                    "叶子证书 KeyUsage 不包含 digitalSignature: "
                            + leaf.getSubjectX500Principal());
        }

        // 信任锚必须确实来自当前快照（builder 返回的锚点理论上必然如此，显式核验）
        TrustAnchor used = result.getTrustAnchor();
        if (used.getTrustedCert() == null
                || !snapshotSupplier.get().containsAnchor(
                        TrustAnchorSnapshot.TrustAnchorKey.of(used.getTrustedCert()))) {
            throw new CertPathBuilderException("信任锚不属于当前受管快照，拒绝");
        }
    }

    private static String safeMessage(Throwable t) {
        return t.getMessage() == null ? t.getClass().getSimpleName() : t.getMessage();
    }

    /** 一次信任决策的结构化结果。 */
    public record TrustDecision(boolean trusted, String reason, boolean cacheHit) {

        static TrustDecision trusted(String reason, boolean cacheHit) {
            return new TrustDecision(true, reason, cacheHit);
        }
    }
}
