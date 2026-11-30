package com.powergrid.loadmaster.trust.fixtures;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.NameConstraints;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;

/**
 * 测试用微型 PKI：用 BouncyCastle 签发根 CA、中间 CA、电表叶子证书，
 * 支持名称约束、pathLen、过期等各种构造，覆盖生产验证逻辑的每个分支。
 */
public final class TestPki {

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    public record GeneratedCert(KeyPair keyPair, X509Certificate certificate) {
    }

    private static final JcaX509CertificateConverter CONVERTER =
            new JcaX509CertificateConverter().setProvider("BC");

    private TestPki() {
    }

    public static GeneratedCert rootCa(String cn) throws Exception {
        KeyPair kp = rsaKeyPair();
        X509V3Builder builder = newBuilder(cn, kp.getPublic())
                .basicConstraints(true, Integer.MAX_VALUE)
                .keyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign);
        return new GeneratedCert(kp, sign(builder, kp, kp.getPublic()));
    }

    /** 带名称约束的根 CA：只允许向指定 DNS 子树签发。 */
    public static GeneratedCert rootCaWithNameConstraints(String cn, String permittedDns)
            throws Exception {
        KeyPair kp = rsaKeyPair();
        org.bouncycastle.asn1.x509.GeneralSubtree[] permitted =
                new org.bouncycastle.asn1.x509.GeneralSubtree[] {
                        new org.bouncycastle.asn1.x509.GeneralSubtree(
                                new GeneralName(GeneralName.dNSName, permittedDns))
                };
        X509V3Builder builder = newBuilder(cn, kp.getPublic())
                .basicConstraints(true, Integer.MAX_VALUE)
                .keyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign)
                .rawExtension(Extension.nameConstraints, true,
                        new NameConstraints(permitted, null));
        return new GeneratedCert(kp, sign(builder, kp, kp.getPublic()));
    }

    public static GeneratedCert intermediateCa(String cn, GeneratedCert issuer, Integer pathLen)
            throws Exception {
        KeyPair kp = rsaKeyPair();
        X509V3Builder builder = newBuilder(cn, kp.getPublic())
                .issuer(issuer.certificate())
                .basicConstraints(true, pathLen == null ? Integer.MAX_VALUE : pathLen)
                .keyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign);
        return new GeneratedCert(kp, sign(builder, issuer.keyPair(), kp.getPublic()));
    }

    /** 带名称约束的中间 CA：其下叶子必须位于 permittedDns 子树内。 */
    public static GeneratedCert intermediateCaWithNameConstraints(String cn,
                                                                    GeneratedCert issuer,
                                                                    String permittedDns)
            throws Exception {
        KeyPair kp = rsaKeyPair();
        org.bouncycastle.asn1.x509.GeneralSubtree[] permitted =
                new org.bouncycastle.asn1.x509.GeneralSubtree[] {
                        new org.bouncycastle.asn1.x509.GeneralSubtree(
                                new GeneralName(GeneralName.dNSName, permittedDns))
                };
        X509V3Builder builder = newBuilder(cn, kp.getPublic())
                .issuer(issuer.certificate())
                .basicConstraints(true, 0)
                .keyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign)
                .rawExtension(Extension.nameConstraints, true,
                        new NameConstraints(permitted, null));
        return new GeneratedCert(kp, sign(builder, issuer.keyPair(), kp.getPublic()));
    }

    public static GeneratedCert leaf(String cn, GeneratedCert issuer) throws Exception {
        return leaf(cn, issuer, Instant.now().minus(Duration.ofMinutes(5)),
                Instant.now().plus(Duration.ofDays(365)));
    }

    public static GeneratedCert leaf(String cn, GeneratedCert issuer,
                                     Instant notBefore, Instant notAfter) throws Exception {
        KeyPair kp = rsaKeyPair();
        X509V3Builder builder = newBuilder(cn, kp.getPublic())
                .issuer(issuer.certificate())
                .validity(notBefore, notAfter)
                .basicConstraints(false, -1)
                .keyUsage(KeyUsage.digitalSignature | KeyUsage.keyEncipherment)
                .subjectAlternativeName(new GeneralName(GeneralName.dNSName, cn));
        return new GeneratedCert(kp, sign(builder, issuer.keyPair(), kp.getPublic()));
    }

    /** 故意带 CA=true 的“叶子”，用于验证终端实体约束拦截。 */
    public static GeneratedCert leafMarkedAsCa(String cn, GeneratedCert issuer) throws Exception {
        KeyPair kp = rsaKeyPair();
        X509V3Builder builder = newBuilder(cn, kp.getPublic())
                .issuer(issuer.certificate())
                .basicConstraints(true, 0)
                .keyUsage(KeyUsage.digitalSignature);
        return new GeneratedCert(kp, sign(builder, issuer.keyPair(), kp.getPublic()));
    }

    public static KeyPair rsaKeyPair() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA", "BC");
        gen.initialize(2048);
        return gen.generateKeyPair();
    }

    private static X509V3Builder newBuilder(String cn, PublicKey publicKey) {
        return new X509V3Builder("CN=" + cn, publicKey);
    }

    private static X509Certificate sign(X509V3Builder builder,
                                        KeyPair issuerKey,
                                        PublicKey subjectKey) throws Exception {
        JcaX509v3CertificateBuilder certBuilder = builder.build(subjectKey);
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA")
                .setProvider("BC").build(issuerKey.getPrivate());
        return CONVERTER.getCertificate(certBuilder.build(signer));
    }

    /** 带状态的证书构造器，封装 AKI/SKI/序列号等样板。 */
    private static final class X509V3Builder {

        private final String subject;
        private final PublicKey publicKey;
        private X509Certificate issuer;
        private Instant notBefore = Instant.now().minus(Duration.ofMinutes(5));
        private Instant notAfter = Instant.now().plus(Duration.ofDays(3650));
        private BasicConstraints basicConstraints;
        private KeyUsage keyUsage;
        private GeneralNames san;
        private final java.util.List<RawExtension> extras = new java.util.ArrayList<>();
        private BigInteger serial = BigInteger.valueOf(System.nanoTime());

        private record RawExtension(org.bouncycastle.asn1.ASN1ObjectIdentifier oid,
                                    boolean critical,
                                    org.bouncycastle.asn1.ASN1Encodable value) {
        }

        X509V3Builder(String subject, PublicKey publicKey) {
            this.subject = subject;
            this.publicKey = publicKey;
        }

        X509V3Builder issuer(X509Certificate issuerCert) {
            this.issuer = issuerCert;
            return this;
        }

        X509V3Builder validity(Instant start, Instant end) {
            this.notBefore = start;
            this.notAfter = end;
            return this;
        }

        X509V3Builder basicConstraints(boolean ca, int pathLen) {
            this.basicConstraints = ca ? new BasicConstraints(pathLen)
                    : new BasicConstraints(false);
            return this;
        }

        X509V3Builder keyUsage(int usage) {
            this.keyUsage = new KeyUsage(usage);
            return this;
        }

        X509V3Builder subjectAlternativeName(GeneralName name) {
            this.san = new GeneralNames(name);
            return this;
        }

        X509V3Builder rawExtension(org.bouncycastle.asn1.ASN1ObjectIdentifier oid,
                                   boolean critical,
                                   org.bouncycastle.asn1.ASN1Encodable value) {
            extras.add(new RawExtension(oid, critical, value));
            return this;
        }

        JcaX509v3CertificateBuilder build(PublicKey subjectKey) throws Exception {
            X500Name subjectName = new X500Name(subject);
            X500Name issuerName = issuer == null ? subjectName
                    : new X500Name(issuer.getSubjectX500Principal().getName());
            PublicKey issuerPublicKey = issuer == null ? subjectKey : issuer.getPublicKey();

            JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                    issuerName, serial,
                    Date.from(notBefore), Date.from(notAfter),
                    subjectName, subjectKey);

            JcaX509ExtensionUtils extUtils = new JcaX509ExtensionUtils();
            builder.addExtension(Extension.subjectKeyIdentifier, false,
                    extUtils.createSubjectKeyIdentifier(subjectKey));
            builder.addExtension(Extension.authorityKeyIdentifier, false,
                    extUtils.createAuthorityKeyIdentifier(issuerPublicKey));
            if (basicConstraints != null) {
                builder.addExtension(Extension.basicConstraints, true, basicConstraints);
            }
            if (keyUsage != null) {
                builder.addExtension(Extension.keyUsage, true, keyUsage);
            }
            if (san != null) {
                builder.addExtension(Extension.subjectAlternativeName, false, san);
            }
            for (RawExtension raw : extras) {
                builder.addExtension(raw.oid(), raw.critical(), raw.value());
            }
            return builder;
        }
    }
}
