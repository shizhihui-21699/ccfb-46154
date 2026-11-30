package com.powergrid.loadmaster.trust.tls;

import com.powergrid.loadmaster.trust.TrustEngineException;

import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLSessionContext;
import javax.net.ssl.SSLSocket;
import java.security.GeneralSecurityException;
import java.util.List;

/**
 * 构建主站服务端 {@link SSLContext}，并集中约束协议/密码套件/客户端认证。
 *
 * <h2>万级重连的性能要点</h2>
 * <ul>
 *   <li>整个主站只构建一次 SSLContext、一个 TrustManager 实例，所有 acceptor/worker 共享；
 *       信任锚变化通过快照引用切换，<b>不</b>重建 Context（重建会清空会话票据/缓存并引发抖动）；</li>
 *   <li>调大 JSSE 会话缓存（ssl.SessionCacheSize），TLS 1.3 会话恢复走 PSK、1.2 走 session ID，
 *       重连时跳过完整证书链验证和非对称运算，握手开销下降一个量级；</li>
 *   <li>证书链验证结果在 {@link com.powergrid.loadmaster.trust.validation.ValidationCache}
 *       中再缓存一层，未命中会话恢复的重连也不重复跑 PKIX。</li>
 * </ul>
 */
public final class TlsContextFactory {

    /** 禁用所有遗留协议；TLS 1.3 优先，1.2 作为兼容下限。 */
    public static final List<String> DEFAULT_PROTOCOLS = List.of("TLSv1.3", "TLSv1.2");

    /**
     * 只保留前向安全、AEAD/现代套件的白名单。SSLParameters 中显式设置，
     * 不依赖 jdk.tls.client.protocols 等全局属性，避免与其它组件互相污染。
     */
    public static final List<String> DEFAULT_CIPHER_SUITES = List.of(
            "TLS_AES_256_GCM_SHA384",
            "TLS_AES_128_GCM_SHA256",
            "TLS_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
    );

    private static final int SESSION_CACHE_SIZE = 200_000;
    private static final int SESSION_TIMEOUT_SECONDS = 86_400;

    private TlsContextFactory() {
    }

    /**
     * 创建服务端 SSLContext。
     *
     * @param keyManagers 主站自身证书链的 KeyManager（双向 TLS 必需）；可为 null 仅用于测试
     * @param trustManager 受管锚点 TrustManager
     */
    public static SSLContext createServerContext(KeyManager[] keyManagers,
                                                  AnchorX509TrustManager trustManager) {
        try {
            SSLContext context = SSLContext.getInstance("TLSv1.3");
            context.init(keyManagers, new javax.net.ssl.TrustManager[] {trustManager}, null);
            tuneSessionCache(context);
            return context;
        } catch (GeneralSecurityException e) {
            throw new TrustEngineException("初始化服务端 SSLContext 失败", e);
        }
    }

    /** 对服务端 socket 统一施加安全参数与强制客户端认证。 */
    public static void harden(SSLServerSocket socket) {
        SSLParameters params = socket.getSSLParameters();
        params.setProtocols(DEFAULT_PROTOCOLS.toArray(String[]::new));
        params.setCipherSuites(filterSupported(socket.getSupportedCipherSuites()));
        params.setNeedClientAuth(true);
        params.setWantClientAuth(false);
        // 不允许重协商降级
        params.setUseCipherSuitesOrder(true);
        socket.setSSLParameters(params);
        socket.setNeedClientAuth(true);
    }

    /** 对 accepted 的客户端连接施加同一套参数（阻塞式 SSLSocket 场景）。 */
    public static void harden(SSLSocket socket) {
        SSLParameters params = socket.getSSLParameters();
        params.setProtocols(DEFAULT_PROTOCOLS.toArray(String[]::new));
        params.setCipherSuites(filterSupported(socket.getSupportedCipherSuites()));
        params.setNeedClientAuth(true);
        params.setWantClientAuth(false);
        params.setUseCipherSuitesOrder(true);
        socket.setSSLParameters(params);
        socket.setNeedClientAuth(true);
    }

    /** NIO/Netty 场景通过 SSLEngine 接入时使用同一套参数。 */
    public static void harden(SSLEngine engine) {
        SSLParameters params = engine.getSSLParameters();
        params.setProtocols(DEFAULT_PROTOCOLS.toArray(String[]::new));
        params.setCipherSuites(filterSupported(engine.getSupportedCipherSuites()));
        params.setNeedClientAuth(true);
        params.setWantClientAuth(false);
        params.setUseCipherSuitesOrder(true);
        engine.setSSLParameters(params);
        engine.setNeedClientAuth(true);
    }

    private static String[] filterSupported(String[] supported) {
        return DEFAULT_CIPHER_SUITES.stream()
                .filter(List.of(supported)::contains)
                .toArray(String[]::new);
    }

    /**
     * 通过 {@link SSLSessionContext} 标准 API 调大会话缓存以支撑集中重连。
     * 不使用非标准的 {@code javax.net.ssl.*} 系统属性——那些属性在现代 JDK 上不受保证。
     * TLS 1.3 会话票据（PSK 恢复）在 JDK 17+ 默认启用。
     * 设置作用于当前上下文，因此每次创建 Context 都会生效。
     */
    private static void tuneSessionCache(SSLContext context) {
        SSLSessionContext serverSessions = context.getServerSessionContext();
        serverSessions.setSessionCacheSize(SESSION_CACHE_SIZE);
        serverSessions.setSessionTimeout(SESSION_TIMEOUT_SECONDS);
    }
}
