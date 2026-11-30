package com.powergrid.loadmaster.trust.config;

import com.powergrid.loadmaster.trust.TrustStoreConfigurationException;
import com.powergrid.loadmaster.trust.keystore.Pkcs12IntegrityInspector;

import java.nio.file.Path;
import java.util.Objects;
import java.util.Set;

/**
 * 信任引擎不可变配置。所有安全相关默认值取最严格档，必须显式放宽才会放松。
 */
public final class TrustStoreConfig {

    private final Path trustStorePath;
    private final PasswordSupplier passwordSupplier;
    private final Path anchorPinFile;
    private final boolean pinEnforced;
    private final boolean rejectPrivateKeyEntries;
    private final boolean requireCaBasicConstraints;
    private final Set<String> allowedPkcs12Digests;
    private final long reloadIntervalMillis;
    private final boolean watchServiceEnabled;
    private final long validationCacheTtlMillis;
    private final int validationCacheMaxEntries;
    private final int maxChainDepth;
    private final boolean revocationEnabled;
    private final boolean revocationHardFail;

    private TrustStoreConfig(Builder b) {
        this.trustStorePath = Objects.requireNonNull(b.trustStorePath, "trustStorePath");
        this.passwordSupplier = Objects.requireNonNull(b.passwordSupplier, "passwordSupplier");
        this.anchorPinFile = b.anchorPinFile;
        this.pinEnforced = b.pinEnforced;
        this.rejectPrivateKeyEntries = b.rejectPrivateKeyEntries;
        this.requireCaBasicConstraints = b.requireCaBasicConstraints;
        this.allowedPkcs12Digests = Set.copyOf(b.allowedPkcs12Digests);
        if (this.allowedPkcs12Digests.isEmpty()) {
            throw new TrustStoreConfigurationException("允许的 PKCS12 MAC 算法集合不能为空");
        }
        if (b.reloadIntervalMillis < 1000) {
            throw new TrustStoreConfigurationException("轮询间隔不得小于 1000ms");
        }
        this.reloadIntervalMillis = b.reloadIntervalMillis;
        this.watchServiceEnabled = b.watchServiceEnabled;
        if (b.validationCacheTtlMillis < 0) {
            throw new TrustStoreConfigurationException("验证缓存 TTL 不能为负");
        }
        this.validationCacheTtlMillis = b.validationCacheTtlMillis;
        if (b.validationCacheMaxEntries < 0) {
            throw new TrustStoreConfigurationException("验证缓存容量不能为负");
        }
        this.validationCacheMaxEntries = b.validationCacheMaxEntries;
        if (b.maxChainDepth < 1) {
            throw new TrustStoreConfigurationException("最大链深度必须 >= 1");
        }
        this.maxChainDepth = b.maxChainDepth;
        this.revocationEnabled = b.revocationEnabled;
        this.revocationHardFail = b.revocationHardFail;
    }

    public static Builder builder(Path trustStorePath, PasswordSupplier passwordSupplier) {
        return new Builder(trustStorePath, passwordSupplier);
    }

    public Path trustStorePath() {
        return trustStorePath;
    }

    public PasswordSupplier passwordSupplier() {
        return passwordSupplier;
    }

    /** 锚点允许清单文件；null 表示不启用清单（仍有格式/口令/零锚点防护）。 */
    public Path anchorPinFile() {
        return anchorPinFile;
    }

    /** true 时信任库锚点集合必须与允许清单完全一致，多一个少一个都拒绝。 */
    public boolean pinEnforced() {
        return pinEnforced;
    }

    /** 信任库中出现 PrivateKeyEntry/SecretKeyEntry 时是否拒绝（默认拒绝，信任库只放 trustedCertEntry）。 */
    public boolean rejectPrivateKeyEntries() {
        return rejectPrivateKeyEntries;
    }

    /** 锚点证书是否必须带 CA 基本约束（默认必须，防止把终端实体证书配成信任锚）。 */
    public boolean requireCaBasicConstraints() {
        return requireCaBasicConstraints;
    }

    public Set<String> allowedPkcs12Digests() {
        return allowedPkcs12Digests;
    }

    public long reloadIntervalMillis() {
        return reloadIntervalMillis;
    }

    public boolean watchServiceEnabled() {
        return watchServiceEnabled;
    }

    public long validationCacheTtlMillis() {
        return validationCacheTtlMillis;
    }

    public int validationCacheMaxEntries() {
        return validationCacheMaxEntries;
    }

    public int maxChainDepth() {
        return maxChainDepth;
    }

    public boolean revocationEnabled() {
        return revocationEnabled;
    }

    /** 吊销检查开启后，OCSP/CRL 基础设施不可用时是否按失败处理（默认 true，硬失败）。 */
    public boolean revocationHardFail() {
        return revocationHardFail;
    }

    public static final class Builder {

        private Path trustStorePath;
        private PasswordSupplier passwordSupplier;
        private Path anchorPinFile;
        private boolean pinEnforced = true;
        private boolean rejectPrivateKeyEntries = true;
        private boolean requireCaBasicConstraints = true;
        private Set<String> allowedPkcs12Digests =
                Set.copyOf(Pkcs12IntegrityInspector.DEFAULT_ALLOWED_DIGESTS);
        private long reloadIntervalMillis = 10_000;
        private boolean watchServiceEnabled = true;
        private long validationCacheTtlMillis = 60_000;
        private int validationCacheMaxEntries = 200_000;
        private int maxChainDepth = 8;
        private boolean revocationEnabled = false;
        private boolean revocationHardFail = true;

        private Builder(Path trustStorePath, PasswordSupplier passwordSupplier) {
            this.trustStorePath = trustStorePath;
            this.passwordSupplier = passwordSupplier;
        }

        /** 配置锚点 SHA-256 允许清单（每行一个 hex 指纹，# 开头为注释）。 */
        public Builder anchorPinFile(Path pinFile) {
            this.anchorPinFile = pinFile;
            return this;
        }

        /**
         * 允许清单模式：true=强制完全匹配（默认，红队加根证书会被拒）；
         * false=仅审计差异不阻断（不推荐，仅迁移期使用）。
         */
        public Builder pinEnforced(boolean enforced) {
            this.pinEnforced = enforced;
            return this;
        }

        public Builder rejectPrivateKeyEntries(boolean reject) {
            this.rejectPrivateKeyEntries = reject;
            return this;
        }

        public Builder requireCaBasicConstraints(boolean required) {
            this.requireCaBasicConstraints = required;
            return this;
        }

        public Builder allowedPkcs12Digests(Set<String> digests) {
            this.allowedPkcs12Digests = Set.copyOf(digests);
            return this;
        }

        /** 轮询兜底间隔（WatchService 不可用/网络文件系统场景生效）。 */
        public Builder reloadIntervalMillis(long interval) {
            this.reloadIntervalMillis = interval;
            return this;
        }

        public Builder watchServiceEnabled(boolean enabled) {
            this.watchServiceEnabled = enabled;
            return this;
        }

        /** 验证结果缓存 TTL；0 表示关闭缓存（每条链都重新 PKIX 验证）。 */
        public Builder validationCacheTtlMillis(long ttl) {
            this.validationCacheTtlMillis = ttl;
            return this;
        }

        public Builder validationCacheMaxEntries(int max) {
            this.validationCacheMaxEntries = max;
            return this;
        }

        public Builder maxChainDepth(int depth) {
            this.maxChainDepth = depth;
            return this;
        }

        /**
         * 启用 OCSP/CRL 吊销检查（需要主站能访问 PKI 基础设施）。
         * 电力终端常见离线 PKI，默认关闭；开启后默认硬失败。
         */
        public Builder revocationEnabled(boolean enabled) {
            this.revocationEnabled = enabled;
            return this;
        }

        public Builder revocationHardFail(boolean hardFail) {
            this.revocationHardFail = hardFail;
            return this;
        }

        public TrustStoreConfig build() {
            return new TrustStoreConfig(this);
        }
    }

    /** 便于日志输出的安全摘要，不含口令。 */
    @Override
    public String toString() {
        return "TrustStoreConfig{path=" + trustStorePath
                + ", pinFile=" + anchorPinFile
                + ", pinEnforced=" + pinEnforced
                + ", allowedPkcs12Digests=" + allowedPkcs12Digests
                + ", reloadIntervalMillis=" + reloadIntervalMillis
                + ", cacheTtlMillis=" + validationCacheTtlMillis
                + ", cacheMaxEntries=" + validationCacheMaxEntries
                + ", maxChainDepth=" + maxChainDepth
                + ", revocationEnabled=" + revocationEnabled + '}';
    }
}
