package com.powergrid.loadmaster.trust.audit;

import java.util.logging.Level;
import java.util.logging.Logger;

/** 基于 java.util.logging 的默认审计输出，零外部依赖。SECURITY 级别单独 logger 便于采集。 */
public final class JulAuditSink implements AuditSink {

    private static final Logger SECURITY_LOGGER =
            Logger.getLogger("com.powergrid.loadmaster.trust.security");
    private static final Logger LOGGER =
            Logger.getLogger("com.powergrid.loadmaster.trust");

    @Override
    public void emit(AuditEvent event) {
        Logger target = event.level() == AuditEvent.Level.SECURITY ? SECURITY_LOGGER : LOGGER;
        Level julLevel = switch (event.level()) {
            case ERROR, SECURITY -> Level.WARNING;
            case WARN -> Level.WARNING;
            case INFO -> Level.INFO;
        };
        target.log(julLevel, "[{0}] {1} attrs={2}",
                new Object[] {event.type(), event.message(), event.attributes()});
    }
}
