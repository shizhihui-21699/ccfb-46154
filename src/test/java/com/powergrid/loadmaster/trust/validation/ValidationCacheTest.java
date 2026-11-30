package com.powergrid.loadmaster.trust.validation;

import com.powergrid.loadmaster.trust.fixtures.TestPki;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ValidationCacheTest {

    @Test
    void sameChainProducesStableKeyAndDifferentChainDoesNotCollide() throws Exception {
        TestPki.GeneratedCert root = TestPki.rootCa("root");
        TestPki.GeneratedCert inter = TestPki.intermediateCa("inter", root, 0);
        TestPki.GeneratedCert m1 = TestPki.leaf("meter-1", inter);
        TestPki.GeneratedCert m2 = TestPki.leaf("meter-2", inter);

        String key1a = ValidationCache.cacheKey(List.of(m1.certificate(), inter.certificate()));
        String key1b = ValidationCache.cacheKey(List.of(m1.certificate(), inter.certificate()));
        String key2 = ValidationCache.cacheKey(List.of(m2.certificate(), inter.certificate()));
        assertEquals(key1a, key1b);
        assertTrue(!key1a.equals(key2));
    }

    @Test
    void positiveEntryExpires() throws Exception {
        TestPki.GeneratedCert root = TestPki.rootCa("root");
        TestPki.GeneratedCert inter = TestPki.intermediateCa("inter", root, 0);
        TestPki.GeneratedCert meter = TestPki.leaf("meter", inter);
        ValidationCache cache = new ValidationCache(20, 100);
        String key = ValidationCache.cacheKey(List.of(meter.certificate(), inter.certificate()));

        cache.putPositive(key, List.of(meter.certificate(), inter.certificate()));
        assertNotNull(cache.get(key));
        Thread.sleep(60);
        assertNull(cache.get(key));
    }

    @Test
    void ttlIsCappedByLeafExpiry() throws Exception {
        TestPki.GeneratedCert root = TestPki.rootCa("root");
        TestPki.GeneratedCert inter = TestPki.intermediateCa("inter", root, 0);
        // 叶子 2 秒后过期，而缓存 TTL 配置为 60 秒——实际有效期应被截断到 2 秒量级
        TestPki.GeneratedCert dying = TestPki.leaf("dying", inter,
                java.time.Instant.now().minusSeconds(1),
                java.time.Instant.now().plusSeconds(2));
        ValidationCache cache = new ValidationCache(60_000, 100);
        String key = ValidationCache.cacheKey(List.of(dying.certificate(), inter.certificate()));
        cache.putPositive(key, List.of(dying.certificate(), inter.certificate()));
        assertNotNull(cache.get(key), "写入后应立即可读");
        // 等待时间超过叶子有效期（留足余量），条目必须失效，而不是活到 60 秒 TTL
        Thread.sleep(2_500);
        assertNull(cache.get(key), "叶子过期后缓存条目必须失效");
    }

    @Test
    void lruEvictionBoundedByCapacity() throws Exception {
        TestPki.GeneratedCert root = TestPki.rootCa("root");
        TestPki.GeneratedCert inter = TestPki.intermediateCa("inter", root, 0);
        ValidationCache cache = new ValidationCache(60_000, 3);
        for (int i = 0; i < 10; i++) {
            TestPki.GeneratedCert meter = TestPki.leaf("meter-" + i, inter);
            cache.putPositive(ValidationCache.cacheKey(List.of(meter.certificate(), inter.certificate())),
                    List.of(meter.certificate(), inter.certificate()));
        }
        assertTrue(cache.stats().size() <= 3);
    }

    @Test
    void disabledCacheAlwaysMisses() throws Exception {
        TestPki.GeneratedCert root = TestPki.rootCa("root");
        ValidationCache cache = new ValidationCache(60_000, 0);
        cache.putPositive("k", List.of(root.certificate()));
        assertNull(cache.get("k"));
    }

    @Test
    void invalidateAllClearsEntries() throws Exception {
        TestPki.GeneratedCert root = TestPki.rootCa("root");
        ValidationCache cache = new ValidationCache(60_000, 10);
        cache.putPositive("k", List.of(root.certificate()));
        assertNotNull(cache.get("k"));
        cache.invalidateAll();
        assertNull(cache.get("k"));
    }
}
