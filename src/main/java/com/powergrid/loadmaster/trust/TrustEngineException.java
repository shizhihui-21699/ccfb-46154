package com.powergrid.loadmaster.trust;

/**
 * 信任引擎所有受检故障的统一非受检父类。
 * 信任决策路径上的故障一律抛出，禁止吞掉后继续放行。
 */
public class TrustEngineException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public TrustEngineException(String message) {
        super(message);
    }

    public TrustEngineException(String message, Throwable cause) {
        super(message, cause);
    }
}
