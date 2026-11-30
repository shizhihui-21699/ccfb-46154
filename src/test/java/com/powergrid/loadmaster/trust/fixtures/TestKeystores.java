package com.powergrid.loadmaster.trust.fixtures;

import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.Enumeration;

/**
 * 测试信任库工厂：生成 JKS / JCEKS / PKCS12，并支持构造攻击样本
 * （篡改字节、无 MAC 的 PFX、私钥条目库等）。
 */
public final class TestKeystores {

    public static final char[] PASSWORD = "changeit-test-pwd".toCharArray();

    private TestKeystores() {
    }

    /** 仅含 trustedCertEntry 的信任库。 */
    public static Path createTrustStore(String type, Path file,
                                        java.util.List<NamedCert> trustedCerts) throws Exception {
        KeyStore ks = KeyStore.getInstance(type);
        ks.load(null, PASSWORD);
        for (NamedCert entry : trustedCerts) {
            ks.setCertificateEntry(entry.alias(), entry.certificate());
        }
        try (java.io.OutputStream out = Files.newOutputStream(file)) {
            ks.store(out, PASSWORD);
        }
        return file;
    }

    public record NamedCert(String alias, X509Certificate certificate) {
    }

    /** 含私钥条目的库（用于验证信任库拒绝 KeyEntry）。 */
    public static Path createKeystoreWithPrivateKey(Path file,
                                                    TestPki.GeneratedCert ca) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, PASSWORD);
        ks.setKeyEntry("server-private", ca.keyPair().getPrivate(), PASSWORD,
                new X509Certificate[] {ca.certificate()});
        try (java.io.OutputStream out = Files.newOutputStream(file)) {
            ks.store(out, PASSWORD);
        }
        return file;
    }

    /** 复制文件并翻转一个证书载荷区域的字节，破坏整库哈希/MAC。 */
    public static Path tamperCopy(Path original, Path tampered) throws Exception {
        byte[] raw = Files.readAllBytes(original);
        // 避开文件头魔数和长度字段，在中后部翻转
        int index = raw.length / 2;
        raw[index] = (byte) (raw[index] ^ 0xFF);
        Files.write(tampered, raw);
        return tampered;
    }

    /**
     * 构造“无 MacData 的 PFX”：完全不加密的 authSafe + 无 MAC。
     *
     * <p>这是 RFC 7292 允许但没有任何完整性保护的形态。注意 JDK 各版本行为不同：
     * 老版本 KeyStore 用 null 口令会静默加载并暴露条目；JDK 21 虽不报错但不枚举条目。
     * 无论 KeyStore 如何表现，本系统都在 ASN.1 结构层（Pkcs12IntegrityInspector）拒绝，
     * 因此自检只确认“文件结构是合法 PFX 且确实没有 macData”，不依赖 KeyStore 的版本行为。</p>
     */
    public static Path createMacLessPfx(Path file, java.util.List<NamedCert> trustedCerts)
            throws Exception {
        org.bouncycastle.pkcs.PKCS12PfxPduBuilder pduBuilder =
                new org.bouncycastle.pkcs.PKCS12PfxPduBuilder();
        for (NamedCert entry : trustedCerts) {
            org.bouncycastle.pkcs.PKCS12SafeBagBuilder bagBuilder =
                    new org.bouncycastle.pkcs.jcajce.JcaPKCS12SafeBagBuilder(entry.certificate());
            bagBuilder.addBagAttribute(
                    org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers.pkcs_9_at_friendlyName,
                    new org.bouncycastle.asn1.DERBMPString(entry.alias()));
            pduBuilder.addData(bagBuilder.build()); // addData = 明文 bag，不加密
        }
        // macCalculatorBuilder 传 null：不生成 MacData
        byte[] macLess = pduBuilder
                .build(null, new char[0])
                .getEncoded();

        // 结构自检：合法 PFX（version=3）且确实无 macData，且标准 ASN.1 解析器能看到证书 bag
        org.bouncycastle.asn1.pkcs.Pfx pfx = org.bouncycastle.asn1.pkcs.Pfx.getInstance(macLess);
        if (pfx.getMacData() != null) {
            throw new IllegalStateException("攻击样本构造失败：PFX 意外包含 macData");
        }
        int bags = 0;
        for (org.bouncycastle.pkcs.PKCS12SafeBag ignored : parseBags(macLess)) {
            bags++;
        }
        if (bags != trustedCerts.size()) {
            throw new IllegalStateException(
                    "攻击样本自检失败：期望 " + trustedCerts.size() + " 个 bag，实际 " + bags);
        }
        Files.write(file, macLess);
        return file;
    }

    private static org.bouncycastle.pkcs.PKCS12SafeBag[] parseBags(byte[] pfxBytes) throws Exception {
        java.util.List<org.bouncycastle.pkcs.PKCS12SafeBag> all = new java.util.ArrayList<>();
        org.bouncycastle.pkcs.PKCS12PfxPdu pdu = new org.bouncycastle.pkcs.PKCS12PfxPdu(pfxBytes);
        for (org.bouncycastle.asn1.pkcs.ContentInfo info : pdu.getContentInfos()) {
            if (info.getContentType().equals(
                    org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers.data)) {
                all.addAll(java.util.Arrays.asList(
                        new org.bouncycastle.pkcs.PKCS12SafeBagFactory(info).getSafeBags()));
            }
        }
        return all.toArray(new org.bouncycastle.pkcs.PKCS12SafeBag[0]);
    }

    /** 用 JDK 自带方式验证“无口令加载被篡改 JKS 不报错”这一原始缺陷（仅测试佐证）。 */
    public static boolean jdkSilentlyLoadsWithNullPassword(Path keystoreFile) throws Exception {
        KeyStore ks = KeyStore.getInstance("JKS");
        try {
            ks.load(Files.newInputStream(keystoreFile), null);
            Enumeration<String> aliases = ks.aliases();
            int count = 0;
            while (aliases.hasMoreElements()) {
                aliases.nextElement();
                count++;
            }
            return count > 0;
        } catch (Exception e) {
            return false;
        }
    }

    public static byte[] readAll(Path path) throws Exception {
        return Files.readAllBytes(path);
    }

    /** 简单 DER 长度编码辅助（测试样本构造用）。 */
    public static byte[] derSequence(byte[]... children) throws Exception {
        ByteArrayOutputStream content = new ByteArrayOutputStream();
        for (byte[] child : children) {
            content.write(child);
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0x30);
        writeDerLength(out, content.size());
        out.write(content.toByteArray());
        return out.toByteArray();
    }

    private static void writeDerLength(ByteArrayOutputStream out, int length) {
        if (length < 128) {
            out.write(length);
        } else {
            byte[] lenBytes = new byte[4];
            int n = 0;
            int v = length;
            while (v > 0) {
                lenBytes[3 - n++] = (byte) (v & 0xFF);
                v >>= 8;
            }
            out.write(0x80 | n);
            out.write(lenBytes, 4 - n, n);
        }
    }
}
