package com.powergrid.loadmaster.trust.validation;

import com.powergrid.loadmaster.trust.audit.JulAuditSink;
import com.powergrid.loadmaster.trust.config.PasswordSuppliers;
import com.powergrid.loadmaster.trust.config.TrustStoreConfig;
import com.powergrid.loadmaster.trust.fixtures.TestKeystores;
import com.powergrid.loadmaster.trust.fixtures.TestPki;
import com.powergrid.loadmaster.trust.keystore.TrustAnchorSnapshot;
import com.powergrid.loadmaster.trust.keystore.TrustStoreFormat;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CertificateChainValidatorTest {

    @TempDir
    Path tempDir;

    private ValidationCache cache;
    private AtomicReference<TrustAnchorSnapshot> snapshotRef;
    private CertificateChainValidator validator;

    @BeforeEach
    void setUp() {
        cache = new ValidationCache(60_000, 10_000);
        snapshotRef = new AtomicReference<>();
        TrustStoreConfig config = TrustStoreConfig
                .builder(tempDir.resolve("unused.jks"),
                        PasswordSuppliers.of(TestKeystores.PASSWORD))
                .watchServiceEnabled(false)
                .build();
        validator = new CertificateChainValidator(
                snapshotRef::get, config, cache, new JulAuditSink());
    }

    private void trust(TestPki.GeneratedCert... roots) {
        List<java.security.cert.X509Certificate> anchors =
                java.util.Arrays.stream(roots).map(TestPki.GeneratedCert::certificate).toList();
        snapshotRef.set(new TrustAnchorSnapshot(anchors, "test-hash",
                TrustStoreFormat.JKS, "test", Instant.now(), 0));
    }

    private List<java.security.cert.X509Certificate> chain(TestPki.GeneratedCert leaf,
                                                           TestPki.GeneratedCert... intermediates) {
        var list = new java.util.ArrayList<java.security.cert.X509Certificate>();
        list.add(leaf.certificate());
        for (TestPki.GeneratedCert im : intermediates) {
            list.add(im.certificate());
        }
        return list;
    }

    @Test
    void trustsValidChainWithIntermediateCa() throws Exception {
        TestPki.GeneratedCert root = TestPki.rootCa("root");
        TestPki.GeneratedCert inter = TestPki.intermediateCa("intermediate", root, 0);
        TestPki.GeneratedCert meter = TestPki.leaf("meter-001.grid.example", inter);
        trust(root);

        CertificateChainValidator.TrustDecision d1 = validator.validate(chain(meter, inter));
        assertTrue(d1.trusted());
        assertFalse(d1.cacheHit());

        // 第二次命中缓存（万级重连场景）
        CertificateChainValidator.TrustDecision d2 = validator.validate(chain(meter, inter));
        assertTrue(d2.trusted());
        assertTrue(d2.cacheHit());
        assertEquals(1, cache.stats().hits());
    }

    @Test
    void rejectsChainUnderUnknownRoot() throws Exception {
        TestPki.GeneratedCert trustedRoot = TestPki.rootCa("trusted-root");
        TestPki.GeneratedCert attackerRoot = TestPki.rootCa("attacker-root");
        TestPki.GeneratedCert inter = TestPki.intermediateCa("attacker-inter", attackerRoot, 0);
        TestPki.GeneratedCert meter = TestPki.leaf("evil-meter", inter);
        trust(trustedRoot);

        assertThrows(java.security.cert.CertPathBuilderException.class,
                () -> validator.validate(chain(meter, inter)));
    }

    @Test
    void rejectsExpiredLeafCertificate() throws Exception {
        TestPki.GeneratedCert root = TestPki.rootCa("root");
        TestPki.GeneratedCert inter = TestPki.intermediateCa("inter", root, 0);
        TestPki.GeneratedCert expired = TestPki.leaf("old-meter", inter,
                Instant.now().minus(Duration.ofDays(30)), Instant.now().minus(Duration.ofDays(1)));
        trust(root);
        assertThrows(java.security.GeneralSecurityException.class,
                () -> validator.validate(chain(expired, inter)));
    }

    @Test
    void rejectsLeafThatCarriesCaBasicConstraints() throws Exception {
        TestPki.GeneratedCert root = TestPki.rootCa("root");
        TestPki.GeneratedCert fakeCaLeaf = TestPki.leafMarkedAsCa("fake-ca", root);
        trust(root);
        java.security.GeneralSecurityException ex = assertThrows(
                java.security.GeneralSecurityException.class,
                () -> validator.validate(chain(fakeCaLeaf)));
        assertTrue(ex.getMessage().contains("CA"), ex.getMessage());
    }

    @Test
    void enforcesNameConstraintsFromIntermediateHierarchy() throws Exception {
        // RFC 5280 语义：nameConstraints 只对路径“之内”的证书强制；
        // 信任锚自身的约束在 Java PKIX 默认参数下不参与校验，因此生产中
        // 名称约束应配置在中间 CA 上。这里构造带约束的中间 CA 验证强制效果。
        TestPki.GeneratedCert root = TestPki.rootCa("nc-hierarchy-root");
        TestPki.GeneratedCert constrainedInter =
                TestPki.intermediateCaWithNameConstraints("nc-inter", root, ".grid.example");

        TestPki.GeneratedCert allowedMeter =
                TestPki.leaf("meter-7.grid.example", constrainedInter);
        TestPki.GeneratedCert forbiddenMeter =
                TestPki.leaf("meter.evil.example", constrainedInter);
        trust(root);

        assertTrue(validator.validate(chain(allowedMeter, constrainedInter)).trusted());
        assertThrows(java.security.GeneralSecurityException.class,
                () -> validator.validate(chain(forbiddenMeter, constrainedInter)));
    }

    @Test
    void enforcesPathLengthConstraint() throws Exception {
        TestPki.GeneratedCert root = TestPki.rootCa("root");
        // 中间 CA pathLen=0：其下不能再有 CA
        TestPki.GeneratedCert interL1 = TestPki.intermediateCa("l1", root, 0);
        TestPki.GeneratedCert interL2 = TestPki.intermediateCa("l2", interL1, 0);
        TestPki.GeneratedCert meter = TestPki.leaf("deep-meter", interL2);
        trust(root);

        assertThrows(java.security.GeneralSecurityException.class,
                () -> validator.validate(chain(meter, interL2, interL1)));
    }

    @Test
    void rejectsEmptyChain() {
        TestPki.GeneratedCert root;
        try {
            root = TestPki.rootCa("root-for-empty");
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
        trust(root);
        assertThrows(java.security.GeneralSecurityException.class,
                () -> validator.validate(List.of()));
    }

    @Test
    void negativeResultIsCachedBrieflyAndRetriedAfterInvalidation() throws Exception {
        TestPki.GeneratedCert root = TestPki.rootCa("root");
        TestPki.GeneratedCert other = TestPki.rootCa("other");
        TestPki.GeneratedCert inter = TestPki.intermediateCa("inter", other, 0);
        TestPki.GeneratedCert meter = TestPki.leaf("meter", inter);
        trust(root);

        // 首次拒绝，进入负缓存
        assertThrows(java.security.GeneralSecurityException.class,
                () -> validator.validate(chain(meter, inter)));
        assertThrows(java.security.GeneralSecurityException.class,
                () -> validator.validate(chain(meter, inter)));
        assertEquals(1, cache.stats().negatives());

        // 锚点重载后缓存清空，链变为可信
        cache.invalidateAll();
        trust(other);
        assertTrue(validator.validate(chain(meter, inter)).trusted());
    }
}
