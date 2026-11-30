package com.powergrid.loadmaster.trust.audit;

import java.time.Instant;
import java.util.Map;

/**
 * 安全审计事件。信任引擎的每一次加载/重载/拒绝都必须留痕，
 * 供主站接入 SIEM/日志平台做入侵检测（红队加根证书这类事件即使被阻断也要告警）。
 */
public record AuditEvent(
        Instant timestamp,
        Level level,
        EventType type,
        String message,
        Map<String, String> attributes) {

    public enum Level {
        INFO, WARN, ERROR, SECURITY
    }

    public enum EventType {
        TRUSTSTORE_LOADED,
        TRUSTSTORE_RELOAD_SUCCEEDED,
        TRUSTSTORE_RELOAD_FAILED,
        TRUSTSTORE_MISSING,
        INTEGRITY_CHECK_FAILED,
        FORMAT_REJECTED,
        ANCHOR_PIN_MISMATCH,
        ANCHORS_CHANGED,
        ZERO_ANCHORS_REJECTED,
        CERTIFICATE_REJECTED
    }

    public static AuditEvent of(Level level, EventType type, String message, Map<String, String> attributes) {
        return new AuditEvent(Instant.now(), level, type, message, Map.copyOf(attributes));
    }
}
