package com.powergrid.loadmaster.trust.keystore;

import com.powergrid.loadmaster.trust.crypto.Digests;

import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.List;
import java.util.Set;

/**
 * 一次成功加载产生的不可变信任锚快照。
 *
 * <p>运行期所有握手只读取快照引用，绝不触碰磁盘上的信任库文件——
 * 这是“上万终端重连握手不变慢”的关键：热路径零 IO、零同步阻塞，
 * 重载通过 {@code volatile} 引用原子替换整个快照实现。</p>
 */
public final class TrustAnchorSnapshot {

    private final List<X509Certificate> anchors;
    private final Set<TrustAnchorKey> anchorKeys;
    private final String fileHashHex;
    private final TrustStoreFormat format;
    private final String macAlgorithm;
    private final Instant loadedAt;
    private final long fileSize;

    public TrustAnchorSnapshot(List<X509Certificate> anchors,
                               String fileHashHex,
                               TrustStoreFormat format,
                               String macAlgorithm,
                               Instant loadedAt,
                               long fileSize) {
        this.anchors = List.copyOf(anchors);
        this.anchorKeys = Set.copyOf(this.anchors.stream().map(TrustAnchorKey::of).toList());
        this.fileHashHex = fileHashHex;
        this.format = format;
        this.macAlgorithm = macAlgorithm;
        this.loadedAt = loadedAt;
        this.fileSize = fileSize;
    }

    public List<X509Certificate> anchors() {
        return anchors;
    }

    public boolean containsAnchor(TrustAnchorKey key) {
        return anchorKeys.contains(key);
    }

    public String fileHashHex() {
        return fileHashHex;
    }

    public TrustStoreFormat format() {
        return format;
    }

    public String macAlgorithm() {
        return macAlgorithm;
    }

    public Instant loadedAt() {
        return loadedAt;
    }

    public long fileSize() {
        return fileSize;
    }

    public int anchorCount() {
        return anchors.size();
    }

    /** 与另一个快照比较锚点集合差异，用于重载审计。 */
    public AnchorDiff diffAgainst(TrustAnchorSnapshot older) {
        Set<TrustAnchorKey> oldKeys = older == null ? Set.of() : older.anchorKeys;
        Set<TrustAnchorKey> added = new java.util.HashSet<>(anchorKeys);
        added.removeAll(oldKeys);
        Set<TrustAnchorKey> removed = new java.util.HashSet<>(oldKeys);
        removed.removeAll(anchorKeys);
        return new AnchorDiff(Set.copyOf(added), Set.copyOf(removed));
    }

    /** 锚点变化记录。 */
    public record AnchorDiff(Set<TrustAnchorKey> added, Set<TrustAnchorKey> removed) {
        public boolean unchanged() {
            return added.isEmpty() && removed.isEmpty();
        }

        @Override
        public String toString() {
            return "AnchorDiff{added=" + shortNames(added) + ", removed=" + shortNames(removed) + "}";
        }

        private static String shortNames(Set<TrustAnchorKey> keys) {
            return keys.stream().limit(10)
                    .map(k -> k.subject() + "(" + k.fingerprint().substring(0, 12) + "…)")
                    .toList()
                    .toString();
        }
    }

    /** 锚点身份键：主题 + 公钥指纹（同一主题换密钥能区分）。 */
    public record TrustAnchorKey(String subject, String fingerprint) {

        public static TrustAnchorKey of(X509Certificate cert) {
            return new TrustAnchorKey(cert.getSubjectX500Principal().getName(),
                    Digests.normalizeFingerprint(Digests.sha256Hex(cert)));
        }
    }
}
