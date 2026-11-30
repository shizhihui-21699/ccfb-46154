package com.powergrid.loadmaster.trust;

/**
 * 配置错误或运行环境不满足安全前提：空口令、信任库文件缺失、未知格式等。
 * 与 {@link TrustStoreIntegrityException} 一样拒绝启动/拒绝切换，绝不回退默认信任。
 */
public class TrustStoreConfigurationException extends TrustEngineException {

    private static final long serialVersionUID = 1L;

    public TrustStoreConfigurationException(String message) {
        super(message);
    }

    public TrustStoreConfigurationException(String message, Throwable cause) {
        super(message, cause);
    }
}
