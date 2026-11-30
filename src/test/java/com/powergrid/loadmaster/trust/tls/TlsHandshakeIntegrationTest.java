package com.powergrid.loadmaster.trust.tls;

import com.powergrid.loadmaster.trust.TrustEngine;
import com.powergrid.loadmaster.trust.config.PasswordSuppliers;
import com.powergrid.loadmaster.trust.config.TrustStoreConfig;
import com.powergrid.loadmaster.trust.fixtures.TestKeystores;
import com.powergrid.loadmaster.trust.fixtures.TestPki;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.KeyStore;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 真实 JSSE 双向 TLS 握手端到端测试：
 * 受信电表成功、非信任根电表被拒、热重载后新锚点立即生效。
 */
class TlsHandshakeIntegrationTest {

    @TempDir
    Path tempDir;

    private TrustStoreConfig baseConfig(Path store) {
        return TrustStoreConfig.builder(store, PasswordSuppliers.of(TestKeystores.PASSWORD))
                .watchServiceEnabled(false)
                .reloadIntervalMillis(1_000)
                .validationCacheTtlMillis(30_000)
                .build();
    }

    private KeyManager[] serverKeyManagers(TestPki.GeneratedCert server) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, TestKeystores.PASSWORD);
        ks.setKeyEntry("server", server.keyPair().getPrivate(), TestKeystores.PASSWORD,
                new java.security.cert.X509Certificate[] {server.certificate()});
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, TestKeystores.PASSWORD);
        return kmf.getKeyManagers();
    }

    private SSLContext clientContext(TestPki.GeneratedCert clientLeaf,
                                      TestPki.GeneratedCert[] clientChain,
                                      TestPki.GeneratedCert serverRoot) throws Exception {
        // 客户端身份 KeyManager：KeyEntry 必须带完整链，
        // 否则 JSSE 按服务端 CertificateRequest 的 issuer 选别名时会失败（空证书链）
        KeyStore identity = KeyStore.getInstance("PKCS12");
        identity.load(null, TestKeystores.PASSWORD);
        java.security.cert.X509Certificate[] chainCerts =
                java.util.Arrays.stream(clientChain)
                        .map(TestPki.GeneratedCert::certificate)
                        .toArray(java.security.cert.X509Certificate[]::new);
        identity.setKeyEntry("meter", clientLeaf.keyPair().getPrivate(),
                TestKeystores.PASSWORD, chainCerts);
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(identity, TestKeystores.PASSWORD);

        // 客户端信任主站证书（独立于被测引擎的信任库）
        KeyStore clientTrust = KeyStore.getInstance("PKCS12");
        clientTrust.load(null, TestKeystores.PASSWORD);
        clientTrust.setCertificateEntry("server-root", serverRoot.certificate());
        javax.net.ssl.TrustManagerFactory tmf =
                javax.net.ssl.TrustManagerFactory.getInstance(
                        javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(clientTrust);

        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
        return ctx;
    }

    @Test
    void trustedMeterCompletesHandshakeAndUnknownRootIsRejected() throws Exception {
        // 主站 PKI
        TestPki.GeneratedCert serverRoot = TestPki.rootCa("server-root");
        TestPki.GeneratedCert server = TestPki.leaf("loadmaster.grid.example", serverRoot);

        // 电表 PKI（受信 / 攻击者各一套）
        TestPki.GeneratedCert meterRoot = TestPki.rootCa("meter-root");
        TestPki.GeneratedCert meterInter = TestPki.intermediateCa("meter-inter", meterRoot, 0);
        TestPki.GeneratedCert trustedMeter = TestPki.leaf("meter-trusted", meterInter);
        TestPki.GeneratedCert attackerRoot = TestPki.rootCa("attacker-root");
        TestPki.GeneratedCert attackerMeter = TestPki.leaf("meter-evil", attackerRoot);

        Path trustStore = tempDir.resolve("meter-trust.p12");
        TestKeystores.createTrustStore("PKCS12", trustStore,
                List.of(new TestKeystores.NamedCert("meter-root", meterRoot.certificate())));

        try (TrustEngine engine = TrustEngine.boot(baseConfig(trustStore))) {
            SSLContext serverCtx = engine.serverSslContext(serverKeyManagers(server));

            try (SSLServerSocket serverSocket = createServerSocket(serverCtx)) {
                int port = serverSocket.getLocalPort();
                ExecutorService pool = Executors.newFixedThreadPool(2);
                try {
                    // 1) 受信电表：握手 + 双向数据
                    Future<String> ok = pool.submit(() -> oneClientCall(
                            clientContext(trustedMeter,
                                    new TestPki.GeneratedCert[] {trustedMeter, meterInter},
                                    serverRoot), port, "ping-trusted"));
                    try (SSLSocket accepted = (SSLSocket) acceptQuietly(serverSocket)) {
                        TlsContextFactory.harden(accepted);
                        accepted.startHandshake();
                        String received = new DataInputStream(accepted.getInputStream()).readUTF();
                        new DataOutputStream(accepted.getOutputStream()).writeUTF("pong");
                        assertEquals("ping-trusted", received);
                    }
                    assertEquals("pong", ok.get(10, TimeUnit.SECONDS));

                    // 2) 非信任根电表：握手必须失败
                    Future<?> bad = pool.submit(() -> oneClientCall(
                            clientContext(attackerMeter,
                                    new TestPki.GeneratedCert[] {attackerMeter},
                                    serverRoot), port, "ping-evil"));
                    try (SSLSocket accepted = (SSLSocket) acceptQuietly(serverSocket)) {
                        TlsContextFactory.harden(accepted);
                        assertThrows(javax.net.ssl.SSLHandshakeException.class,
                                accepted::startHandshake);
                    }
                    assertThrows(Exception.class, () -> bad.get(10, TimeUnit.SECONDS));
                    assertTrue(engine.cacheStats().hits() >= 0);
                } finally {
                    pool.shutdownNow();
                }
            }
        }
    }

    @Test
    void newlyTrustedRootTakesEffectAfterHotReloadWithoutRebuildingContext() throws Exception {
        TestPki.GeneratedCert serverRoot = TestPki.rootCa("server-root-2");
        TestPki.GeneratedCert server = TestPki.leaf("loadmaster-2.grid.example", serverRoot);
        TestPki.GeneratedCert oldRoot = TestPki.rootCa("old-meter-root");
        TestPki.GeneratedCert newRoot = TestPki.rootCa("new-meter-root");
        TestPki.GeneratedCert newMeter = TestPki.leaf("new-meter", newRoot);

        Path trustStore = tempDir.resolve("trust.p12");
        TestKeystores.createTrustStore("PKCS12", trustStore,
                List.of(new TestKeystores.NamedCert("root", oldRoot.certificate())));

        try (TrustEngine engine = TrustEngine.boot(baseConfig(trustStore))) {
            SSLContext ctx = engine.serverSslContext(serverKeyManagers(server));
            try (SSLServerSocket serverSocket = createServerSocket(ctx)) {
                int port = serverSocket.getLocalPort();

                // 重载前：新根下的电表被拒
                ExecutorService pool = Executors.newSingleThreadExecutor();
                Future<?> fail = pool.submit(() -> oneClientCall(
                        clientContext(newMeter,
                                new TestPki.GeneratedCert[] {newMeter},
                                serverRoot), port, "hi"));
                try (SSLSocket accepted = (SSLSocket) acceptQuietly(serverSocket)) {
                    TlsContextFactory.harden(accepted);
                    assertThrows(javax.net.ssl.SSLHandshakeException.class,
                            accepted::startHandshake);
                }
                assertThrows(Exception.class, () -> fail.get(10, TimeUnit.SECONDS));

                // 运维替换信任库（新根替换旧根），引擎热重载
                Path v2 = tempDir.resolve("trust-v2.p12");
                TestKeystores.createTrustStore("PKCS12", v2,
                        List.of(new TestKeystores.NamedCert("root", newRoot.certificate())));
                Files.copy(v2, trustStore, StandardCopyOption.REPLACE_EXISTING);
                assertTrue(engine.reloadNow());

                // 同一个 SSLContext，重载后握手立即成功
                Future<String> ok = pool.submit(() -> oneClientCall(
                        clientContext(newMeter,
                                new TestPki.GeneratedCert[] {newMeter},
                                serverRoot), port, "hi-again"));
                try (SSLSocket accepted = (SSLSocket) acceptQuietly(serverSocket)) {
                    TlsContextFactory.harden(accepted);
                    accepted.startHandshake();
                    String received = new DataInputStream(accepted.getInputStream()).readUTF();
                    new DataOutputStream(accepted.getOutputStream()).writeUTF("pong-2");
                    assertEquals("hi-again", received);
                }
                assertEquals("pong-2", ok.get(10, TimeUnit.SECONDS));
                pool.shutdownNow();
            }
        }
    }

    private SSLServerSocket createServerSocket(SSLContext ctx) throws Exception {
        SSLServerSocket socket = (SSLServerSocket) ctx.getServerSocketFactory()
                .createServerSocket(0);
        TlsContextFactory.harden(socket);
        // 测试机高负载时 accept 可能需要等待调度，给足余量并在调用侧重试
        socket.setSoTimeout(30_000);
        return socket;
    }

    /** 带一次超时重试的 accept，消除线程池调度抖动导致的偶发测试失败。 */
    private SSLSocket acceptQuietly(SSLServerSocket serverSocket) throws Exception {
        try {
            return (SSLSocket) serverSocket.accept();
        } catch (java.net.SocketTimeoutException e) {
            return (SSLSocket) serverSocket.accept();
        }
    }

    private String oneClientCall(SSLContext clientCtx, int port, String message) throws Exception {
        try (SSLSocket s = (SSLSocket) clientCtx.getSocketFactory()
                .createSocket("127.0.0.1", port)) {
            s.startHandshake();
            DataOutputStream out = new DataOutputStream(s.getOutputStream());
            out.writeUTF(message);
            return new DataInputStream(s.getInputStream()).readUTF();
        }
    }
}
