package com.powergrid.loadmaster.trust;

/**
 * 信任库完整性校验失败：口令错误、整库 MAC/哈希不匹配、PFX 缺少 macData、
 * 锚点允许清单不匹配、文件被篡改等。属于必须 fail-closed 的安全事件。
 */
public class TrustStoreIntegrityException extends TrustEngineException {

    private static final long serialVersionUID = 1L;

    public TrustStoreIntegrityException(String message) {
        super(message);
    }

    public TrustStoreIntegrityException(String message, Throwable cause) {
        super(message, cause);
    }
}
