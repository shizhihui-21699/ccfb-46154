package com.powergrid.loadmaster.trust.cli;

import com.powergrid.loadmaster.trust.TrustEngineException;
import com.powergrid.loadmaster.trust.audit.JulAuditSink;
import com.powergrid.loadmaster.trust.config.PasswordSupplier;
import com.powergrid.loadmaster.trust.config.PasswordSuppliers;
import com.powergrid.loadmaster.trust.config.TrustStoreConfig;
import com.powergrid.loadmaster.trust.crypto.Digests;
import com.powergrid.loadmaster.trust.keystore.Pkcs12IntegrityInspector;
import com.powergrid.loadmaster.trust.keystore.TrustAnchorSnapshot;
import com.powergrid.loadmaster.trust.keystore.TrustStoreFormat;
import com.powergrid.loadmaster.trust.keystore.TrustStoreLoader;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.util.List;

/**
 * 运维侧信任库检查工具（只读，不修改任何文件）。
 *
 * <pre>
 * inspect --store /etc/loadmaster/trust.p12 --password-env TS_PASSWORD [--pins /etc/loadmaster/pins.txt]
 * fingerprint --cert ca.cer        # 生成允许清单用的 SHA-256 指纹
 * </pre>
 */
public final class TrustTool {

    private TrustTool() {
    }

    public static void main(String[] args) {
        if (args.length == 0 || "-h".equals(args[0]) || "--help".equals(args[0])) {
            printUsage();
            return;
        }
        try {
            switch (args[0]) {
                case "inspect" -> inspect(args);
                case "fingerprint" -> fingerprint(args);
                default -> {
                    System.err.println("未知命令: " + args[0]);
                    printUsage();
                    System.exit(2);
                }
            }
        } catch (TrustEngineException e) {
            System.err.println("[拒绝] " + e.getMessage());
            System.exit(1);
        } catch (Exception e) {
            System.err.println("[错误] " + e.getClass().getSimpleName() + ": " + e.getMessage());
            System.exit(1);
        }
    }

    private static void inspect(String[] args) throws Exception {
        String store = null;
        String passwordEnv = null;
        String pins = null;
        for (int i = 1; i < args.length; i += 2) {
            switch (args[i]) {
                case "--store" -> store = args[i + 1];
                case "--password-env" -> passwordEnv = args[i + 1];
                case "--pins" -> pins = args[i + 1];
                default -> throw new IllegalArgumentException("未知参数: " + args[i]);
            }
        }
        if (store == null || passwordEnv == null) {
            throw new IllegalArgumentException("inspect 需要 --store 和 --password-env");
        }

        TrustStoreConfig.Builder builder = TrustStoreConfig.builder(
                Path.of(store), PasswordSuppliers.fromEnv(passwordEnv));
        if (pins != null) {
            builder.anchorPinFile(Path.of(pins));
        }
        TrustStoreConfig config = builder.build();

        // 先单独展示格式探针结果，便于运维确认完整性机制
        byte[] raw = Files.readAllBytes(config.trustStorePath());
        TrustStoreFormat format = TrustStoreFormat.detect(raw);
        System.out.println("文件:            " + store);
        System.out.println("文件 SHA-256:    " + Digests.sha256Hex(raw));
        System.out.println("识别格式:        " + format.name() + "（按内容魔数识别）");
        if (format == TrustStoreFormat.PKCS12) {
            Pkcs12IntegrityInspector.MacInfo mac =
                    Pkcs12IntegrityInspector.inspect(raw, config.allowedPkcs12Digests());
            System.out.println("PKCS12 MAC:      存在，摘要算法=" + mac.digestAlgorithm());
        } else {
            System.out.println("完整性机制:      整库 keyed 哈希（非空口令加载时强制校验）");
        }

        TrustStoreLoader loader = new TrustStoreLoader(config, new JulAuditSink());
        TrustAnchorSnapshot snapshot = loader.load();
        System.out.println("加载结果:        通过");
        System.out.println("信任锚数量:      " + snapshot.anchorCount());
        List<X509Certificate> anchors = snapshot.anchors();
        for (int i = 0; i < anchors.size(); i++) {
            X509Certificate c = anchors.get(i);
            System.out.printf("  [%d] subject=%s%n        notBefore=%s notAfter=%s%n        sha256=%s%n",
                    i, c.getSubjectX500Principal(), c.getNotBefore(), c.getNotAfter(),
                    Digests.sha256Hex(c));
        }
        if (pins != null) {
            System.out.println("允许清单:        完全匹配");
        }
    }

    private static void fingerprint(String[] args) throws Exception {
        if (args.length < 3 || !"--cert".equals(args[1])) {
            throw new IllegalArgumentException("fingerprint --cert <cert.pem|cer>");
        }
        Path certPath = Path.of(args[2]);
        byte[] body = Files.readAllBytes(certPath);
        java.security.cert.CertificateFactory cf =
                java.security.cert.CertificateFactory.getInstance("X.509");
        X509Certificate cert =
                (X509Certificate) cf.generateCertificate(new java.io.ByteArrayInputStream(body));
        System.out.println("# subject: " + cert.getSubjectX500Principal());
        System.out.println(Digests.sha256Hex(cert));
    }

    private static void printUsage() {
        System.out.println("""
                用法:
                  inspect --store <信任库路径> --password-env <口令环境变量> [--pins <允许清单>]
                      按生产加载逻辑完整校验信任库并打印信任锚（只读）
                  fingerprint --cert <证书文件>
                      输出证书 SHA-256 指纹，用于维护允许清单

                安全约定:
                  - 口令只从环境变量读取，不接受命令行明文参数
                  - 任何完整性/清单校验失败均以非零退出码返回
                  - 工具不提供写入/修改信任库的功能""");
    }
}
