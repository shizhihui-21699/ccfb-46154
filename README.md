# 省级电力负荷管理主站 — 受管信任引擎

面向几十万智能电表终端 mTLS 接入的信任库加载与证书信任决策组件。生产代码**零外部依赖**（仅 JDK 17+），
BouncyCastle 只出现在测试夹具中。

## 要解决的原始缺陷

| 红队利用点 | 根因 | 本组件的对策 |
|---|---|---|
| 往信任库加根证书长期不被发现 | 加载信任库未传口令，JKS/JCEKS 的整库 keyed 哈希不校验 | 入口强制非空口令；篡改文件在 `KeyStore.load` 阶段即失败（测试 `tamperedJksIsDetectedBecausePasswordForcesHashCheck` 同时佐证 JDK 无口令加载会静默放行） |
| 无 MAC 的 PKCS12 被静默接受 | RFC 7292 的 MacData 是可选字段，KeyStore API 不区分“校验过”和“没东西可校验” | 自写 ASN.1 解析器在 KeyStore 之前强制检查 MacData 存在且摘要算法在强算法白名单内（`Pkcs12IntegrityInspector`） |
| 信任库缺失后退回公共根 | 默认 `TrustManagerFactory` 隐式连接 JDK cacerts | 从不使用默认 TrustManager；信任锚只来自显式快照，经 `PKIXBuilderParameters(anchors, selector)` 传入；文件缺失即拒绝启动 |
| 拿到口令后仍可加根 | 单一完整性机制只防“不知道口令的人” | 锚点 SHA-256 允许清单（pin list）完全匹配，多一个少一个都拒绝并告警 |

## 模块结构

```
asn1/      手写最小 DER/BER 读取器（支持 BER 不定长），无第三方依赖
keystore/  格式魔数识别、PKCS12 探针、加载器、锚点快照、允许清单
config/    不可变配置与口令供应器（env / 0400 文件，禁止命令行明文）
validation/ RFC 5280 PKIX 验证器 + 有界 TTL 验证缓存
reload/    WatchService + 定时轮询双通道热重载，先校验后原子切换
tls/       X509ExtendedTrustManager 与 TLS 加固工厂
audit/     结构化安全事件（接 SIEM 的扩展点）
cli/       只读运维检查工具
```

## 快速开始

```bash
# 构建与测试（64 个测试，含真实 JSSE mTLS 握手端到端用例）
JAVA_HOME=<jdk17+> gradle test
JAVA_HOME=<jdk17+> gradle installDist

# 运维检查（只读，口令只走环境变量）
export TRUSTSTORE_PASSWORD='...'
bin/load-master-trust-engine inspect \
    --store /etc/loadmaster/meter-trust.p12 \
    --password-env TRUSTSTORE_PASSWORD \
    --pins /etc/loadmaster/anchor-pins.txt

# 生成允许清单条目
bin/load-master-trust-engine fingerprint --cert meter-ca.cer
```

任何完整性/清单校验失败均以退出码 1 返回，适合放进配置管理的变更流水线门禁。

## 业务接入

```java
TrustStoreConfig config = TrustStoreConfig.builder(
        Path.of("/etc/loadmaster/meter-trust.p12"),
        PasswordSuppliers.fromEnv("TRUSTSTORE_PASSWORD"))
    .anchorPinFile(Path.of("/etc/loadmaster/anchor-pins.txt"))
    .reloadIntervalMillis(10_000)
    .validationCacheMaxEntries(200_000)
    .build();

// boot 失败会直接抛异常——主站必须拒绝启动，不得 catch 后继续监听
try (TrustEngine engine = TrustEngine.boot(config)) {
    SSLContext sslContext = engine.serverSslContext(serverKeyManagers);
    // SSLContext 全进程单例；信任锚热重载只换快照引用，不重建上下文
}
```

NIO/Netty 场景用 `TlsContextFactory.harden(SSLEngine)` 施加同一套协议、套件与强制客户端认证参数。

## 设计约束

- 信任库只允许 `trustedCertEntry`，私钥/密钥条目直接拒绝；锚点必须带 CA 基本约束。
- TLS 下限 TLS 1.2，仅前向安全 AEAD 套件白名单，强制客户端证书。
- 名称约束、pathLen、KeyUsage 等中间机构约束由 PKIX 算法原生强制，另有显式二次检查。
  注意 RFC 5280 语义：**信任锚自身证书上的 nameConstraints 默认不参与校验，约束应放在中间 CA 上**。
- 验证缓存键为整条链 DER 的 SHA-256；TTL 不跨越叶子证书 notAfter；锚点重载即全量失效。
- 热重载失败保留旧快照继续服务并发 SECURITY 告警，绝不让坏文件中断在网终端。

详见 [SECURITY.md](SECURITY.md)。
