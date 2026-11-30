package com.powergrid.loadmaster.trust.validation;

import com.powergrid.loadmaster.trust.crypto.Digests;

import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 证书链验证结果缓存。
 *
 * <p>场景：省级主站几十万终端，故障恢复/主站重启时会出现集中重连风暴。同一电表每次
 * 重连提交的证书链完全相同，对每条链都跑一遍 RFC 5280 PKIX 路径构建（含名称约束、
 * pathLen、有效期检查）是纯浪费。缓存命中后握手热路径只剩一次哈希查找。</p>
 *
 * <p>安全边界：</p>
 * <ul>
 *   <li>缓存键是整条链 DER 的 SHA-256，链上任何一张证书变化都会换键，无法复用旧结论；</li>
 *   <li>TTL 与叶子证书 notAfter 取较小值，证书过期后缓存结论自动失效；</li>
 *   <li>信任锚重载（generation 变化）必须整体清空，旧锚点下的结论不带入新锚点；</li>
 *   <li>拒绝结果用更短的负缓存 TTL，防止异常终端刷缓存，也避免长期放大故障；</li>
 *   <li>有界 LRU，容量打满淘汰最久未使用条目，内存可控。</li>
 * </ul>
 */
public final class ValidationCache {

    private final long ttlMillis;
    private final long negativeTtlMillis;
    private final int maxEntries;
    private final LinkedHashMap<String, Entry> map;
    private final AtomicLong hits = new AtomicLong();
    private final AtomicLong misses = new AtomicLong();
    private final AtomicLong negativeCached = new AtomicLong();

    public record Entry(boolean trusted, Instant expireAt, String reason) {

        boolean valid() {
            return Instant.now().isBefore(expireAt);
        }
    }

    public ValidationCache(long ttlMillis, int maxEntries) {
        this.ttlMillis = ttlMillis;
        this.negativeTtlMillis = Math.min(Math.max(ttlMillis / 10, 1_000L), 10_000L);
        this.maxEntries = maxEntries;
        if (maxEntries > 0) {
            this.map = new LinkedHashMap<String, Entry>(1024, 0.75f, true) {
                private static final long serialVersionUID = 1L;

                @Override
                protected boolean removeEldestEntry(
                        java.util.Map.Entry<String, ValidationCache.Entry> eldest) {
                    return size() > ValidationCache.this.maxEntries;
                }
            };
        } else {
            // 容量 0 = 关闭缓存
            this.map = null;
        }
    }

    public static String cacheKey(List<X509Certificate> chain) {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        for (X509Certificate cert : chain) {
            try {
                byte[] der = cert.getEncoded();
                out.write(der, 0, der.length);
                // 分隔符防止长度前缀歧义
                out.write(0);
            } catch (java.security.cert.CertificateEncodingException e) {
                throw new IllegalArgumentException("证书链中存在无法编码的证书", e);
            }
        }
        return Digests.sha256Hex(out.toByteArray());
    }

    public Entry get(String key) {
        if (map == null) {
            return null;
        }
        synchronized (map) {
            Entry e = map.get(key);
            if (e == null) {
                misses.incrementAndGet();
                return null;
            }
            if (!e.valid()) {
                map.remove(key);
                misses.incrementAndGet();
                return null;
            }
            hits.incrementAndGet();
            return e;
        }
    }

    public void putPositive(String key, List<X509Certificate> chain) {
        if (map == null) {
            return;
        }
        long ttl = ttlMillis;
        // TTL 不得跨越叶子证书有效期
        if (!chain.isEmpty()) {
            long untilExpiry = chain.get(0).getNotAfter().getTime() - System.currentTimeMillis();
            if (untilExpiry <= 0) {
                return;
            }
            ttl = Math.min(ttl, untilExpiry);
        }
        synchronized (map) {
            map.put(key, new Entry(true, Instant.now().plusMillis(ttl), "cached-ok"));
        }
    }

    public void putNegative(String key, String reason) {
        if (map == null) {
            return;
        }
        negativeCached.incrementAndGet();
        synchronized (map) {
            map.put(key, new Entry(false,
                    Instant.now().plusMillis(negativeTtlMillis), reason));
        }
    }

    /** 信任锚快照切换时必须调用：旧锚点下的信任结论全部作废。 */
    public void invalidateAll() {
        if (map == null) {
            return;
        }
        synchronized (map) {
            map.clear();
        }
    }

    public CacheStats stats() {
        synchronized (map == null ? new Object() : map) {
            int size = map == null ? 0 : map.size();
            return new CacheStats(size, hits.get(), misses.get(), negativeCached.get());
        }
    }

    public record CacheStats(int size, long hits, long misses, long negatives) {

        public double hitRate() {
            long total = hits + misses;
            return total == 0 ? 0.0 : (double) hits / total;
        }
    }
}
