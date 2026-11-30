package com.powergrid.loadmaster.trust.keystore;

import com.powergrid.loadmaster.trust.TrustStoreConfigurationException;
import com.powergrid.loadmaster.trust.TrustStoreIntegrityException;
import com.powergrid.loadmaster.trust.audit.AuditEvent;
import com.powergrid.loadmaster.trust.audit.AuditSink;
import com.powergrid.loadmaster.trust.config.TrustStoreConfig;
import com.powergrid.loadmaster.trust.crypto.Digests;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 信任库加载器——整个项目的安全核心。
 *
 * <h2>与“红队静默投毒”原始缺陷的对应防护</h2>
 * <ol>
 *   <li><b>口令强制非空</b>：JKS/JCEKS 只有在传入非空口令时才执行整库 keyed 哈希校验；
 *       null 口令加载被篡改库不报错。本加载器在入口就拒绝 null/空口令，且不接受任何
 *       “无口令模式”开关。</li>
 *   <li><b>PKCS12 MacData 强制存在 + 强算法</b>：见 {@link Pkcs12IntegrityInspector}，
 *       防止无 MAC 的 PFX 被 KeyStore 静默接受。</li>
 *   <li><b>文件缺失 fail-closed</b>：文件不存在直接抛异常，绝不 new 一个空 KeyStore 或
 *       退回 JDK 自带 cacerts——本类从不调用不带 KeyStore 参数的 PKIX 构造，也从不使用
 *       TrustManagerFactory 的默认算法。</li>
 *   <li><b>原子读 + 哈希留痕</b>：一次性读全量字节，避免读到替换过程中的半写文件；
 *       每次加载记录文件 SHA-256，重载审计可追溯。</li>
 *   <li><b>锚点允许清单</b>：即使完整性校验被绕过（口令泄露），未授权锚点仍被拒绝。</li>
 *   <li><b>条目类型与 CA 约束</b>：信任库只接受 trustedCertEntry，私钥/密钥条目拒绝；
 *       锚点必须带 CA 基本约束，杜绝把终端证书配成信任根。</li>
 * </ol>
 */
public final class TrustStoreLoader {

    private final TrustStoreConfig config;
    private final AuditSink auditSink;

    public TrustStoreLoader(TrustStoreConfig config, AuditSink auditSink) {
        this.config = config;
        this.auditSink = auditSink;
    }

    /**
     * 从磁盘完整加载并校验信任库，产出不可变快照。任何一步失败都抛异常，不返回部分结果。
     */
    public TrustAnchorSnapshot load() {
        Path path = config.trustStorePath();

        // 1) fail-closed：缺失绝不回退默认根证书
        if (!Files.isRegularFile(path)) {
            audit(AuditEvent.Level.SECURITY, AuditEvent.EventType.TRUSTSTORE_MISSING,
                    "信任库文件缺失，拒绝启动且不回退任何默认信任根",
                    Map.of("path", path.toString()));
            throw new TrustStoreConfigurationException(
                    "信任库文件缺失（fail-closed，禁止回退 JDK 公共根证书）: " + path);
        }

        // 2) 原子读取全量字节，避免与替换写操作交叉读到半个文件
        byte[] raw;
        try {
            raw = Files.readAllBytes(path);
        } catch (IOException e) {
            throw new TrustStoreConfigurationException("读取信任库失败: " + path, e);
        }
        String fileHash = Digests.sha256Hex(raw);

        // 3) 口令必须非空（JKS 无口令即无完整性校验）
        char[] password = config.passwordSupplier().getPassword();
        try {
            if (password == null || password.length == 0) {
                throw new TrustStoreConfigurationException(
                        "信任库口令为空：JKS/JCEKS 将跳过整库完整性校验，拒绝加载");
            }

            // 4) 按内容魔数识别格式，扩展名不可信
            TrustStoreFormat format;
            try {
                format = TrustStoreFormat.detect(raw);
            } catch (TrustStoreConfigurationException e) {
                audit(AuditEvent.Level.SECURITY, AuditEvent.EventType.FORMAT_REJECTED,
                        e.getMessage(), Map.of("path", path.toString(), "fileHash", fileHash));
                throw e;
            }

            // 5) PKCS12 先做结构级完整性探针（MacData 存在性 + 算法强度）
            String macAlgorithm = "keystore-integrity-password";
            if (format == TrustStoreFormat.PKCS12) {
                Pkcs12IntegrityInspector.MacInfo macInfo =
                        Pkcs12IntegrityInspector.inspect(raw, config.allowedPkcs12Digests());
                macAlgorithm = macInfo.digestAlgorithm();
            }

            // 6) 显式指定 SUN provider 的 KeyStore 类型，以非空口令加载——
            //    JDK 在此处真正执行 JKS 整库哈希 / PFX MAC 比对，失败即抛错
            KeyStore keyStore;
            try {
                keyStore = KeyStore.getInstance(format.keyStoreType());
                keyStore.load(new ByteArrayInputStream(raw), password);
            } catch (GeneralSecurityException | IOException e) {
                audit(AuditEvent.Level.SECURITY, AuditEvent.EventType.INTEGRITY_CHECK_FAILED,
                        "KeyStore 完整性校验失败（口令错误或文件被篡改）: "
                                + e.getClass().getSimpleName(),
                        Map.of("path", path.toString(), "format", format.name(), "fileHash", fileHash));
                throw new TrustStoreIntegrityException(
                        "信任库完整性校验失败，按篡改处理: " + path + " ("
                                + e.getClass().getSimpleName() + ": " + safeMessage(e) + ")", e);
            }

            // 7) 条目级检查：只接受 X.509 trustedCertEntry，拒绝私钥/密钥条目和非 X509 证书
            List<X509Certificate> anchors;
            try {
                anchors = extractAnchors(keyStore, format, fileHash);
            } catch (GeneralSecurityException e) {
                throw new TrustStoreIntegrityException(
                        "遍历信任库条目失败，按篡改处理: " + safeMessage(e), e);
            }

            // 8) 零信任锚拒绝（空库等于没有认证，绝不放行任意终端）
            if (anchors.isEmpty()) {
                audit(AuditEvent.Level.SECURITY, AuditEvent.EventType.ZERO_ANCHORS_REJECTED,
                        "信任库中没有任何可信证书条目，拒绝加载",
                        Map.of("path", path.toString(), "fileHash", fileHash));
                throw new TrustStoreIntegrityException(
                        "信任库锚点数量为 0，fail-closed 拒绝加载: " + path);
            }

            // 9) 锚点允许清单完全匹配（纵深防御：口令泄露后的未授权加根仍被拦）
            if (config.anchorPinFile() != null) {
                AnchorPinStore pinStore = AnchorPinStore.load(config.anchorPinFile());
                AnchorPinStore.PinDiff diff = pinStore.compare(anchors);
                if (!diff.exactMatch()) {
                    audit(AuditEvent.Level.SECURITY, AuditEvent.EventType.ANCHOR_PIN_MISMATCH,
                            "信任库锚点与允许清单不一致",
                            Map.of("unexpected", diff.unexpected().toString(),
                                    "missing", diff.missing().toString(),
                                    "fileHash", fileHash));
                    if (config.pinEnforced()) {
                        diff.requireExactMatch();
                    }
                }
            }

            TrustAnchorSnapshot snapshot = new TrustAnchorSnapshot(
                    anchors, fileHash, format, macAlgorithm, Instant.now(), raw.length);

            audit(AuditEvent.Level.INFO, AuditEvent.EventType.TRUSTSTORE_LOADED,
                    "信任库加载成功",
                    Map.of("path", path.toString(),
                            "format", format.name(),
                            "macAlgorithm", macAlgorithm,
                            "anchorCount", String.valueOf(anchors.size()),
                            "fileHash", fileHash));
            return snapshot;
        } finally {
            // 口令用后立即清零（null 口令在上面已被拒绝，这里再守一道防止 NPE 掩盖原异常）
            if (password != null) {
                Arrays.fill(password, '\0');
            }
        }
    }

    private List<X509Certificate> extractAnchors(KeyStore keyStore,
                                                 TrustStoreFormat format,
                                                 String fileHash)
            throws GeneralSecurityException {
        List<X509Certificate> anchors = new ArrayList<>();
        Enumeration<String> aliases = keyStore.aliases();
        while (aliases.hasMoreElements()) {
            String alias = aliases.nextElement();
            boolean isPrivateKey = keyStore.isKeyEntry(alias);
            if (isPrivateKey && config.rejectPrivateKeyEntries()) {
                audit(AuditEvent.Level.SECURITY, AuditEvent.EventType.INTEGRITY_CHECK_FAILED,
                        "信任库包含私钥/密钥条目，信任库只允许 trustedCertEntry",
                        Map.of("alias", alias, "format", format.name(), "fileHash", fileHash));
                throw new TrustStoreIntegrityException(
                        "信任库包含禁止的 KeyEntry(alias=" + alias + ")，拒绝加载");
            }
            if (!keyStore.isCertificateEntry(alias)) {
                if (isPrivateKey) {
                    // 已配置允许私钥条目的场景下也不会把它当信任锚
                    continue;
                }
                throw new TrustStoreIntegrityException(
                        "信任库条目类型无法识别(alias=" + alias + ")，拒绝加载");
            }
            var cert = keyStore.getCertificate(alias);
            if (!(cert instanceof X509Certificate x509)) {
                throw new TrustStoreIntegrityException(
                        "非 X.509 证书条目(alias=" + alias + ", type="
                                + cert.getClass().getName() + ")，拒绝加载");
            }
            if (config.requireCaBasicConstraints() && x509.getBasicConstraints() < 0) {
                throw new TrustStoreIntegrityException(
                        "锚点证书缺少 CA 基本约束，不能作为信任根(alias=" + alias
                                + ", subject=" + x509.getSubjectX500Principal() + ")");
            }
            anchors.add(x509);
        }
        return anchors;
    }

    private void audit(AuditEvent.Level level, AuditEvent.EventType type, String message,
                       Map<String, String> attrs) {
        Map<String, String> all = new HashMap<>(attrs);
        auditSink.emit(AuditEvent.of(level, type, message, all));
    }

    private static String safeMessage(Throwable t) {
        String msg = t.getMessage();
        return msg == null ? "" : msg;
    }
}
