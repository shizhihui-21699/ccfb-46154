package com.powergrid.loadmaster.trust.reload;

import com.powergrid.loadmaster.trust.audit.JulAuditSink;
import com.powergrid.loadmaster.trust.config.PasswordSuppliers;
import com.powergrid.loadmaster.trust.config.TrustStoreConfig;
import com.powergrid.loadmaster.trust.fixtures.TestKeystores;
import com.powergrid.loadmaster.trust.fixtures.TestPki;
import com.powergrid.loadmaster.trust.keystore.TrustStoreLoader;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 轮询兜底通道测试（关闭 WatchService，只依赖调度器），
 * 验证 NFS/网络挂载丢事件场景下替换文件仍能被发现并原子切换。
 */
class ScheduledReloadTest {

    @TempDir
    Path tempDir;

    @Test
    void scheduledPollingPicksUpReplacementWithoutWatchService() throws Exception {
        TestPki.GeneratedCert root1 = TestPki.rootCa("poll-root-1");
        TestPki.GeneratedCert root2 = TestPki.rootCa("poll-root-2");
        Path store = tempDir.resolve("trust.p12");
        TestKeystores.createTrustStore("PKCS12", store,
                List.of(new TestKeystores.NamedCert("root", root1.certificate())));

        TrustStoreConfig config = TrustStoreConfig.builder(store,
                        PasswordSuppliers.of(TestKeystores.PASSWORD))
                .watchServiceEnabled(false)
                .reloadIntervalMillis(1_000)
                .build();
        AtomicInteger swaps = new AtomicInteger();
        ReloadableTrustStore holder = new ReloadableTrustStore(
                new TrustStoreLoader(config, new JulAuditSink()),
                config, new JulAuditSink(), s -> swaps.incrementAndGet());
        holder.start();
        assertEquals(1, holder.currentSnapshot().anchorCount());

        // 原子替换为含两个锚点的新库
        Path v2 = tempDir.resolve("v2.p12");
        TestKeystores.createTrustStore("PKCS12", v2, List.of(
                new TestKeystores.NamedCert("r1", root1.certificate()),
                new TestKeystores.NamedCert("r2", root2.certificate())));
        Files.copy(v2, store, StandardCopyOption.REPLACE_EXISTING);

        // 等待至多 5 个轮询周期，调度器必须自动发现并切换
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(8);
        while (System.nanoTime() < deadline
                && holder.currentSnapshot().anchorCount() != 2) {
            Thread.sleep(200);
        }
        assertEquals(2, holder.currentSnapshot().anchorCount(), "轮询未在预期时间内发现替换");
        assertEquals(1, swaps.get());
        assertTrue(holder.generation() >= 1);
        holder.close();
    }

    @Test
    void schedulerKeepsServingOldSnapshotWhenReplacementIsCorrupt() throws Exception {
        TestPki.GeneratedCert root = TestPki.rootCa("poll-good-root");
        Path store = tempDir.resolve("trust.jks");
        TestKeystores.createTrustStore("JKS", store,
                List.of(new TestKeystores.NamedCert("root", root.certificate())));

        TrustStoreConfig config = TrustStoreConfig.builder(store,
                        PasswordSuppliers.of(TestKeystores.PASSWORD))
                .watchServiceEnabled(false)
                .reloadIntervalMillis(1_000)
                .build();
        ReloadableTrustStore holder = new ReloadableTrustStore(
                new TrustStoreLoader(config, new JulAuditSink()),
                config, new JulAuditSink(), null);
        holder.start();
        String goodHash = holder.currentSnapshot().fileHashHex();

        Path tampered = TestKeystores.tamperCopy(store, tempDir.resolve("bad.jks"));
        Files.copy(tampered, store, StandardCopyOption.REPLACE_EXISTING);

        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(6);
        while (System.nanoTime() < deadline && holder.generation() == 0) {
            Thread.sleep(200);
        }
        // 坏文件被尝试过（generation 不增加即说明一直被拒），旧快照不变
        assertEquals(0, holder.generation());
        assertEquals(goodHash, holder.currentSnapshot().fileHashHex());
        assertEquals(1, holder.currentSnapshot().anchorCount());
        holder.close();
    }
}
