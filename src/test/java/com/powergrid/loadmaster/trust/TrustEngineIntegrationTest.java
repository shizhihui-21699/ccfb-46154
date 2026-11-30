package com.powergrid.loadmaster.trust;

import com.powergrid.loadmaster.trust.config.PasswordSuppliers;
import com.powergrid.loadmaster.trust.config.TrustStoreConfig;
import com.powergrid.loadmaster.trust.fixtures.TestKeystores;
import com.powergrid.loadmaster.trust.fixtures.TestPki;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class TrustEngineIntegrationTest {

    @TempDir
    Path tempDir;

    private TrustStoreConfig config(Path store) {
        return TrustStoreConfig.builder(store, PasswordSuppliers.of(TestKeystores.PASSWORD))
                .watchServiceEnabled(false)
                .build();
    }

    @Test
    void bootFailsClosedWhenStoreMissing() {
        TrustStoreConfig cfg = config(tempDir.resolve("absent.jks"));
        assertThrows(TrustEngineException.class, () -> TrustEngine.boot(cfg));
    }

    @Test
    void bootSucceedsAndExposesImmutableSnapshotAndTrustManager() throws Exception {
        TestPki.GeneratedCert root = TestPki.rootCa("root");
        Path store = TestKeystores.createTrustStore("JKS", tempDir.resolve("trust.jks"),
                List.of(new TestKeystores.NamedCert("root", root.certificate())));

        try (TrustEngine engine = TrustEngine.boot(config(store))) {
            assertEquals(1, engine.currentSnapshot().anchorCount());
            assertNotNull(engine.trustManager());
            assertNotNull(engine.serverSslContext(null));
            // TrustManager 通告的颁发者必须恰好是受管锚点，绝不含 JDK 公共根
            assertEquals(1, engine.trustManager().getAcceptedIssuers().length);
            assertEquals(root.certificate(), engine.trustManager().getAcceptedIssuers()[0]);
        }
    }

    @Test
    void decideRejectsChainSignedByPublicCaNotInManagedStore() throws Exception {
        // 自建“类公共 CA”根，只存在于 JDK 之外，验证引擎不会从任何默认来源补信任
        TestPki.GeneratedCert publicLike = TestPki.rootCa("public-like-ca");
        TestPki.GeneratedCert meter = TestPki.leaf("public-meter", publicLike);

        TestPki.GeneratedCert managedRoot = TestPki.rootCa("managed-root");
        Path store = TestKeystores.createTrustStore("PKCS12", tempDir.resolve("trust.p12"),
                List.of(new TestKeystores.NamedCert("root", managedRoot.certificate())));

        try (TrustEngine engine = TrustEngine.boot(config(store))) {
            assertThrows(java.security.GeneralSecurityException.class,
                    () -> engine.decide(List.of(meter.certificate())));
        }
    }

    @Test
    void cacheServesRepeatedValidations() throws Exception {
        TestPki.GeneratedCert root = TestPki.rootCa("root");
        TestPki.GeneratedCert inter = TestPki.intermediateCa("inter", root, 0);
        TestPki.GeneratedCert meter = TestPki.leaf("meter", inter);
        Path store = TestKeystores.createTrustStore("JKS", tempDir.resolve("trust.jks"),
                List.of(new TestKeystores.NamedCert("root", root.certificate())));

        try (TrustEngine engine = TrustEngine.boot(config(store))) {
            engine.decide(List.of(meter.certificate(), inter.certificate()));
            engine.decide(List.of(meter.certificate(), inter.certificate()));
            assertEquals(1, engine.cacheStats().hits());
        }
    }
}
