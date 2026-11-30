package com.powergrid.loadmaster.trust.keystore;

import com.powergrid.loadmaster.trust.TrustStoreConfigurationException;
import com.powergrid.loadmaster.trust.TrustStoreIntegrityException;
import com.powergrid.loadmaster.trust.crypto.Digests;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * 锚点允许清单（pin list）：信任库中允许出现的根证书 SHA-256 指纹集合。
 *
 * <p>这是针对“红队拿到服务器写权限后往信任库加根证书”的纵深防御层：
 * 即使攻击者同时知道信任库口令、能通过 KeyStore 的完整性校验，
 * 只要新锚点指纹不在运维签发的清单内，加载/重载就会被拒绝并触发安全告警。
 * 清单文件本身应通过配置管理系统（只读挂载/审计）下发。</p>
 *
 * <p>文件格式：每行一个 SHA-256 hex 指纹，可带冒号分隔；# 开头为注释；空行忽略。</p>
 */
public final class AnchorPinStore {

    private final Set<String> allowedFingerprints;
    private final Path source;

    private AnchorPinStore(Path source, Set<String> allowedFingerprints) {
        this.source = source;
        this.allowedFingerprints = Set.copyOf(allowedFingerprints);
    }

    /** 加载清单；清单文件缺失/为空都属于配置故障，拒绝启动。 */
    public static AnchorPinStore load(Path pinFile) {
        if (pinFile == null) {
            throw new TrustStoreConfigurationException("锚点允许清单路径为 null");
        }
        if (!Files.isRegularFile(pinFile)) {
            throw new TrustStoreConfigurationException(
                    "锚点允许清单文件缺失，fail-closed 拒绝启动: " + pinFile);
        }
        Set<String> pins = new HashSet<>();
        try {
            List<String> lines = Files.readAllLines(pinFile);
            int lineNo = 0;
            for (String raw : lines) {
                lineNo++;
                String line = raw.trim();
                if (line.isEmpty() || line.startsWith("#")) {
                    continue;
                }
                String normalized = Digests.normalizeFingerprint(line);
                if (normalized.length() != 64 || !normalized.matches("[0-9a-f]{64}")) {
                    throw new TrustStoreConfigurationException(
                            "锚点清单第 " + lineNo + " 行不是合法 SHA-256 指纹: " + line);
                }
                pins.add(normalized);
            }
        } catch (TrustStoreConfigurationException e) {
            throw e;
        } catch (IOException e) {
            throw new TrustStoreConfigurationException(
                    "读取锚点允许清单失败: " + pinFile, e);
        }
        if (pins.isEmpty()) {
            throw new TrustStoreConfigurationException(
                    "锚点允许清单为空: " + pinFile + "，拒绝以零信任锚配置启动");
        }
        return new AnchorPinStore(pinFile, pins);
    }

    /** 对信任库实际锚点做完全匹配校验，返回差异（空集合表示完全匹配）。 */
    public PinDiff compare(List<X509Certificate> actualAnchors) {
        Set<String> actual = new HashSet<>();
        for (X509Certificate anchor : actualAnchors) {
            actual.add(Digests.normalizeFingerprint(Digests.sha256Hex(anchor)));
        }
        Set<String> unexpected = new HashSet<>(actual);
        unexpected.removeAll(allowedFingerprints);
        Set<String> missing = new HashSet<>(allowedFingerprints);
        missing.removeAll(actual);
        return new PinDiff(Set.copyOf(unexpected), Set.copyOf(missing));
    }

    public Set<String> allowedFingerprints() {
        return Collections.unmodifiableSet(allowedFingerprints);
    }

    public Path source() {
        return source;
    }

    /** 差异描述：unexpected=信任库里多出的（典型红队投物）；missing=清单要求但缺失的。 */
    public record PinDiff(Set<String> unexpected, Set<String> missing) {

        public boolean exactMatch() {
            return unexpected.isEmpty() && missing.isEmpty();
        }

        public void requireExactMatch() {
            if (!exactMatch()) {
                throw new TrustStoreIntegrityException(
                        "信任库锚点与允许清单不一致，拒绝加载。"
                                + "未授权新增锚点=" + abbreviate(unexpected)
                                + "，清单要求但缺失=" + abbreviate(missing));
            }
        }

        private static String abbreviate(Set<String> values) {
            if (values.isEmpty()) {
                return "[]";
            }
            return values.stream().limit(5).map(v -> v.substring(0, 12) + "…").toList().toString();
        }
    }
}
