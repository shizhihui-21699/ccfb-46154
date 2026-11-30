package com.powergrid.loadmaster.trust.validation;

import com.powergrid.loadmaster.trust.audit.JulAuditSink;
import com.powergrid.loadmaster.trust.config.PasswordSuppliers;
import com.powergrid.loadmaster.trust.config.TrustStoreConfig;
import com.powergrid.loadmaster.trust.fixtures.TestKeystores;
import com.powergrid.loadmaster.trust.fixtures.TestPki;
import com.powergrid.loadmaster.trust.keystore.TrustAnchorSnapshot;
import com.powergrid.loadmaster.trust.keystore.TrustStoreFormat;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

/**
 * 重连风暴下的性能基准：模拟同一批电表反复重连，验证缓存命中使验证开销趋近常数。
 * 这是功能验证而非严格微基准，CI 中以相对阈值断言。
 */
class ReconnectPerformanceTest {

    @TempDir
    Path tempDir;

    @Test
    void cachedValidationIsOrderOfMagnitudeFasterThanFullPkix() throws Exception {
        TestPki.GeneratedCert root = TestPki.rootCa("perf-root");
        TestPki.GeneratedCert inter = TestPki.intermediateCa("perf-inter", root, 0);
        int meterCount = 200;
        List<List<java.security.cert.X509Certificate>> chains = new ArrayList<>();
        for (int i = 0; i < meterCount; i++) {
            TestPki.GeneratedCert meter = TestPki.leaf("meter-" + i + ".grid.example", inter);
            chains.add(List.of(meter.certificate(), inter.certificate()));
        }

        AtomicReference<TrustAnchorSnapshot> ref = new AtomicReference<>(
                new TrustAnchorSnapshot(List.of(root.certificate()), "h",
                        TrustStoreFormat.JKS, "t", Instant.now(), 0));
        TrustStoreConfig cfg = TrustStoreConfig
                .builder(tempDir.resolve("x.jks"),
                        PasswordSuppliers.of(TestKeystores.PASSWORD))
                .watchServiceEnabled(false)
                .validationCacheTtlMillis(120_000)
                .validationCacheMaxEntries(500_000)
                .build();

        // 冷路径：每条链完整 PKIX 验证（模拟首次接入）
        ValidationCache coldCache = new ValidationCache(120_000, 500_000);
        CertificateChainValidator coldValidator =
                new CertificateChainValidator(ref::get, cfg, coldCache, new JulAuditSink());
        long coldStart = System.nanoTime();
        for (var chain : chains) {
            coldValidator.validate(chain);
        }
        long coldElapsed = System.nanoTime() - coldStart;

        // 暖路径：相同链重复验证 10 轮（模拟故障恢复集中重连），全部缓存命中
        ValidationCache warmCache = new ValidationCache(120_000, 500_000);
        CertificateChainValidator warmValidator =
                new CertificateChainValidator(ref::get, cfg, warmCache, new JulAuditSink());
        for (var chain : chains) {
            warmValidator.validate(chain); // 预热
        }
        long warmStart = System.nanoTime();
        for (int round = 0; round < 10; round++) {
            for (var chain : chains) {
                warmValidator.validate(chain);
            }
        }
        long warmElapsedPerRound = (System.nanoTime() - warmStart) / 10;

        // 每轮验证数量相同，缓存后单轮耗时应远低于冷启动轮（至少 5 倍）
        double speedup = (double) coldElapsed / Math.max(warmElapsedPerRound, 1);
        System.out.printf("重连性能: 冷验证轮=%d us, 缓存命中轮=%d us, 加速比=%.1fx%n",
                coldElapsed / 1000, warmElapsedPerRound / 1000, speedup);
        org.junit.jupiter.api.Assertions.assertTrue(speedup >= 5.0,
                "缓存加速比不足: " + speedup);
        org.junit.jupiter.api.Assertions.assertEquals(0, warmCache.stats().misses() - meterCount,
                "预热之后不应再出现缓存未命中");
    }
}
