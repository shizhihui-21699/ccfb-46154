package com.powergrid.loadmaster.trust;

import com.powergrid.loadmaster.trust.audit.AuditSink;
import com.powergrid.loadmaster.trust.audit.JulAuditSink;
import com.powergrid.loadmaster.trust.config.TrustStoreConfig;
import com.powergrid.loadmaster.trust.keystore.TrustAnchorSnapshot;
import com.powergrid.loadmaster.trust.keystore.TrustStoreLoader;
import com.powergrid.loadmaster.trust.reload.ReloadableTrustStore;
import com.powergrid.loadmaster.trust.tls.AnchorX509TrustManager;
import com.powergrid.loadmaster.trust.tls.TlsContextFactory;
import com.powergrid.loadmaster.trust.validation.CertificateChainValidator;
import com.powergrid.loadmaster.trust.validation.ValidationCache;

import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.function.Supplier;

/**
 * 信任引擎门面：主站业务侧只接触这一个类。
 *
 * <p>典型用法：</p>
 * <pre>{@code
 * TrustStoreConfig config = TrustStoreConfig.builder(keystorePath, PasswordSuppliers.fromEnv("TS_PWD"))
 *         .anchorPinFile(pinFilePath)
 *         .build();
 * try (TrustEngine engine = TrustEngine.boot(config)) {
 *     SSLContext context = engine.serverSslContext(serverKeyManagers);
 *     // 把 context 交给 Netty/SSLEngine/SSLServerSocket，之后无需关心信任库变化
 * }
 * }</pre>
 *
 * <p>启动顺序保证：首次加载失败直接抛异常，{@code boot} 不会返回一个半初始化引擎，
 * 主站进程应据此拒绝启动（fail-closed），而不是带着默认信任根继续监听。</p>
 */
public final class TrustEngine implements AutoCloseable {

    private final TrustStoreConfig config;
    private final AuditSink auditSink;
    private final ReloadableTrustStore reloadable;
    private final ValidationCache validationCache;
    private final CertificateChainValidator validator;
    private final AnchorX509TrustManager trustManager;
    private final Supplier<TrustAnchorSnapshot> snapshotSupplier;

    private TrustEngine(TrustStoreConfig config, AuditSink auditSink) {
        this.config = config;
        this.auditSink = auditSink;
        this.validationCache = new ValidationCache(
                config.validationCacheTtlMillis(), config.validationCacheMaxEntries());
        this.reloadable = new ReloadableTrustStore(
                new TrustStoreLoader(config, auditSink), config, auditSink,
                snapshot -> validationCache.invalidateAll());
        // 每次取快照都走 volatile 引用；TrustManager/Validator 全程不重建
        this.snapshotSupplier = reloadable::currentSnapshot;
        this.validator = new CertificateChainValidator(
                snapshotSupplier, config, validationCache, auditSink);
        this.trustManager = new AnchorX509TrustManager(snapshotSupplier, validator, auditSink);
    }

    /**
     * 启动引擎。信任库首次加载/校验失败即抛 {@link TrustEngineException}，调用方必须中止启动。
     */
    public static TrustEngine boot(TrustStoreConfig config) {
        return boot(config, new JulAuditSink());
    }

    public static TrustEngine boot(TrustStoreConfig config, AuditSink auditSink) {
        TrustEngine engine = new TrustEngine(config, auditSink);
        engine.reloadable.start(); // fail-closed：异常直接向上抛
        return engine;
    }

    /** 创建（或复用）服务端 SSLContext。整个引擎生命周期内可多次调用，TrustManager 单例共享。 */
    public SSLContext serverSslContext(KeyManager[] serverKeyManagers) {
        return TlsContextFactory.createServerContext(serverKeyManagers, trustManager);
    }

    /** 直接对一条电表证书链做信任决策（便于在非 TLS 入口或网关侧复用）。 */
    public CertificateChainValidator.TrustDecision decide(List<X509Certificate> chain)
            throws java.security.GeneralSecurityException {
        return validator.validate(chain);
    }

    public TrustAnchorSnapshot currentSnapshot() {
        return snapshotSupplier.get();
    }

    public AnchorX509TrustManager trustManager() {
        return trustManager;
    }

    /** 管理接口手动触发重载；返回 false 表示无变化或校验失败（旧快照继续生效）。 */
    public boolean reloadNow() {
        return reloadable.reload();
    }

    public ValidationCache.CacheStats cacheStats() {
        return validationCache.stats();
    }

    public TrustStoreConfig config() {
        return config;
    }

    @Override
    public void close() {
        reloadable.close();
        validationCache.invalidateAll();
    }
}
