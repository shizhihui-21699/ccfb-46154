package com.powergrid.loadmaster.trust.tls;

import com.powergrid.loadmaster.trust.audit.AuditEvent;
import com.powergrid.loadmaster.trust.audit.AuditSink;
import com.powergrid.loadmaster.trust.keystore.TrustAnchorSnapshot;
import com.powergrid.loadmaster.trust.validation.CertificateChainValidator;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.X509ExtendedTrustManager;
import java.net.Socket;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.List;
import java.util.function.Supplier;

/**
 * 主站服务端使用的自定义 TrustManager。
 *
 * <ul>
 *   <li>客户端认证（电表侧）走 {@link CertificateChainValidator} 的显式锚点 PKIX 验证；</li>
 *   <li>继承 {@link X509ExtendedTrustManager} 而非普通 X509TrustManager，使 JSSE 在 SSLEngine
 *       （NIO/Netty 场景）下也能正确传递引擎上下文，且不会因算法约束退化；</li>
 *   <li>{@code getAcceptedIssuers()} 返回当前快照锚点：证书请求消息据此告诉电表该发哪张链，
 *       同时绝不包含 JDK cacerts 的公共根；</li>
 *   <li>服务端自身对外发起连接的信任决策不在这里承担——主站作为服务端，
 *       checkServerTrusted 直接拒绝，防止该 TrustManager 被误用到客户端模式后信任一切。</li>
 * </ul>
 */
public final class AnchorX509TrustManager extends X509ExtendedTrustManager {

    private final Supplier<TrustAnchorSnapshot> snapshotSupplier;
    private final CertificateChainValidator validator;
    private final AuditSink auditSink;

    public AnchorX509TrustManager(Supplier<TrustAnchorSnapshot> snapshotSupplier,
                                  CertificateChainValidator validator,
                                  AuditSink auditSink) {
        this.snapshotSupplier = snapshotSupplier;
        this.validator = validator;
        this.auditSink = auditSink;
    }

    @Override
    public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
        checkClientTrusted(chain, authType, (SSLEngine) null);
    }

    @Override
    public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket)
            throws CertificateException {
        checkClientTrusted(chain, authType, (SSLEngine) null);
    }

    @Override
    public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine)
            throws CertificateException {
        if (chain == null || chain.length == 0) {
            throw new CertificateException("电表未提供客户端证书");
        }
        List<X509Certificate> presented = Arrays.asList(chain);
        try {
            validator.validate(presented);
        } catch (CertificateException e) {
            throw e;
        } catch (Exception e) {
            auditSink.emit(AuditEvent.of(AuditEvent.Level.WARN,
                    AuditEvent.EventType.CERTIFICATE_REJECTED,
                    "客户端证书验证异常: " + e.getClass().getSimpleName() + " - " + e.getMessage(),
                    java.util.Map.of(
                            "leaf", chain[0].getSubjectX500Principal().getName(),
                            "authType", String.valueOf(authType))));
            throw new CertificateException("客户端证书验证失败: " + e.getMessage(), e);
        }
    }

    @Override
    public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
        throw new CertificateException(
                "AnchorX509TrustManager 仅用于服务端客户端认证，禁止用于信任远端服务器");
    }

    @Override
    public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket)
            throws CertificateException {
        checkServerTrusted(chain, authType);
    }

    @Override
    public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine)
            throws CertificateException {
        checkServerTrusted(chain, authType);
    }

    /**
     * 返回当前快照的信任锚副本。JSSE 在 TLS 证书请求阶段使用；
     * 每次调用取最新 volatile 快照，重载后立即生效且无需重建 SSLContext。
     */
    @Override
    public X509Certificate[] getAcceptedIssuers() {
        TrustAnchorSnapshot snapshot = snapshotSupplier.get();
        return snapshot.anchors().toArray(new X509Certificate[0]);
    }
}
