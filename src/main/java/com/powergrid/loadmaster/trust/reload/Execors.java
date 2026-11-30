package com.powergrid.loadmaster.trust.reload;

import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadFactory;

/** 内部小工具：集中创建守护线程池，避免线程泄漏阻止 JVM 退出。 */
final class Execors {

    private Execors() {
    }

    static ScheduledExecutorService newSingleThreadScheduledExecutor(ThreadFactory factory) {
        return Executors.newSingleThreadScheduledExecutor(factory);
    }
}
