package com.powergrid.loadmaster.trust.audit;

/**
 * 审计输出接口。默认实现走 JUL（{@link JulAuditSink}），
 * 生产主站可实现该接口转发到统一日志/SIEM。
 */
@FunctionalInterface
public interface AuditSink {

    void emit(AuditEvent event);
}
