package com.powergrid.loadmaster.trust.reload;

import com.powergrid.loadmaster.trust.TrustEngineException;
import com.powergrid.loadmaster.trust.audit.AuditEvent;
import com.powergrid.loadmaster.trust.audit.AuditSink;
import com.powergrid.loadmaster.trust.config.TrustStoreConfig;
import com.powergrid.loadmaster.trust.keystore.TrustAnchorSnapshot;
import com.powergrid.loadmaster.trust.keystore.TrustStoreLoader;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardWatchEventKinds;
import java.nio.file.WatchKey;
import java.nio.file.WatchService;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;

/**
 * 可热重载的信任库持有器。
 *
 * <h2>替换文件时的正确性保证</h2>
 * <ul>
 *   <li>检测通道双通道：{@link WatchService} 事件 + 定时轮询 mtime/size 兜底
 *       （网络挂载/NFS 上 WatchService 可能丢事件）。</li>
 *   <li>事件去抖：替换常产生 MODIFY+MODIFY 连发或原子 rename，等待写入静默后再加载，
 *       避免读到半写文件（加载器本身也做全量原子读 + 哈希，双保险）。</li>
 *   <li>先校验后切换：新快照完整通过加载器全部检查后，才用 volatile 引用原子替换；
 *       任何失败都保留旧快照继续服务，并发出 SECURITY 告警——绝不让坏文件中断在网终端。</li>
 *   <li>重载串行化：{@link ReentrantLock} 保证同一时刻只有一次加载，避免抖动风暴。</li>
 *   <li>握手热路径无锁读：{@link #currentSnapshot()} 只做一次 volatile 读。</li>
 * </ul>
 */
public final class ReloadableTrustStore implements AutoCloseable {

    private final TrustStoreLoader loader;
    private final TrustStoreConfig config;
    private final AuditSink auditSink;
    private final Consumer<TrustAnchorSnapshot> onSwap;
    private final AtomicReference<TrustAnchorSnapshot> snapshotRef = new AtomicReference<>();
    private final ReentrantLock reloadLock = new ReentrantLock();
    private final AtomicLong lastSeenSignature = new AtomicLong(-1);
    private final AtomicLong reloadGeneration = new AtomicLong(0);

    private ScheduledExecutorService scheduler;
    private WatchService watchService;
    private Thread watchThread;
    private volatile boolean closed;

    public ReloadableTrustStore(TrustStoreLoader loader,
                                TrustStoreConfig config,
                                AuditSink auditSink,
                                Consumer<TrustAnchorSnapshot> onSwap) {
        this.loader = loader;
        this.config = config;
        this.auditSink = auditSink;
        this.onSwap = onSwap;
    }

    /** 首次加载：严格 fail-closed，失败直接向上抛，主站不得启动。 */
    public TrustAnchorSnapshot start() {
        TrustAnchorSnapshot initial = loader.load();
        snapshotRef.set(initial);
        lastSeenSignature.set(fileSignature());
        startWatchers();
        return initial;
    }

    public TrustAnchorSnapshot currentSnapshot() {
        TrustAnchorSnapshot s = snapshotRef.get();
        if (s == null) {
            throw new TrustEngineException("信任库尚未成功加载");
        }
        return s;
    }

    public long generation() {
        return reloadGeneration.get();
    }

    /**
     * 手动触发一次重载（也供管理接口/JMX 调用）。
     *
     * @return true=快照已切换；false=文件无变化或校验失败保留旧快照
     */
    public boolean reload() {
        if (closed) {
            return false;
        }
        reloadLock.lock();
        try {
            long signature = fileSignatureQuietly();
            TrustAnchorSnapshot current = snapshotRef.get();
            // 内容指纹未变（mtime+size+存在性）直接跳过，省掉一次完整加载
            if (current != null && signature == lastSeenSignature.get()) {
                return false;
            }
            try {
                TrustAnchorSnapshot candidate = loader.load();
                TrustAnchorSnapshot previous = snapshotRef.get();
                TrustAnchorSnapshot.AnchorDiff diff =
                        previous == null ? new TrustAnchorSnapshot.AnchorDiff(
                                candidate.anchors().stream()
                                        .map(TrustAnchorSnapshot.TrustAnchorKey::of)
                                        .collect(java.util.stream.Collectors.toUnmodifiableSet()),
                                Set.of())
                                : candidate.diffAgainst(previous);

                snapshotRef.set(candidate);
                lastSeenSignature.set(signature);
                reloadGeneration.incrementAndGet();
                if (!diff.unchanged()) {
                    auditSink.emit(AuditEvent.of(AuditEvent.Level.SECURITY,
                            AuditEvent.EventType.ANCHORS_CHANGED,
                            "信任锚集合发生变化",
                            Map.of("diff", diff.toString(),
                                    "newFileHash", candidate.fileHashHex(),
                                    "generation", String.valueOf(reloadGeneration.get()))));
                } else {
                    auditSink.emit(AuditEvent.of(AuditEvent.Level.INFO,
                            AuditEvent.EventType.TRUSTSTORE_RELOAD_SUCCEEDED,
                            "信任库文件变化但锚点集合不变，已平滑切换",
                            Map.of("newFileHash", candidate.fileHashHex(),
                                    "generation", String.valueOf(reloadGeneration.get()))));
                }
                if (onSwap != null) {
                    onSwap.accept(candidate);
                }
                return true;
            } catch (RuntimeException e) {
                // 坏文件：保留旧快照继续服务，安全告警，等待管理员修复
                auditSink.emit(AuditEvent.of(AuditEvent.Level.ERROR,
                        AuditEvent.EventType.TRUSTSTORE_RELOAD_FAILED,
                        "重载失败，继续使用上一个有效快照: " + e.getClass().getSimpleName()
                                + " - " + e.getMessage(),
                        Map.of("path", config.trustStorePath().toString(),
                                "activeFileHash",
                                current == null ? "none" : current.fileHashHex())));
                return false;
            }
        } finally {
            reloadLock.unlock();
        }
    }

    private void startWatchers() {
        ThreadFactory tf = r -> {
            Thread t = new Thread(r, "truststore-reload");
            t.setDaemon(true);
            return t;
        };
        scheduler = Execors.newSingleThreadScheduledExecutor(tf);
        // 轮询兜底：WatchService 不可用或网络文件系统丢事件时仍能发现替换
        scheduler.scheduleWithFixedDelay(this::reload,
                config.reloadIntervalMillis(), config.reloadIntervalMillis(), TimeUnit.MILLISECONDS);

        if (config.watchServiceEnabled()) {
            tryStartWatchService();
        }
    }

    private void tryStartWatchService() {
        Path path = config.trustStorePath();
        Path dir = path.toAbsolutePath().getParent();
        if (dir == null || !Files.isDirectory(dir)) {
            auditSink.emit(AuditEvent.of(AuditEvent.Level.WARN,
                    AuditEvent.EventType.TRUSTSTORE_RELOAD_FAILED,
                    "信任库所在目录不存在，WatchService 未启用，仅依赖轮询",
                    Map.of("dir", String.valueOf(dir))));
            return;
        }
        try {
            watchService = dir.getFileSystem().newWatchService();
            dir.register(watchService,
                    StandardWatchEventKinds.ENTRY_MODIFY,
                    StandardWatchEventKinds.ENTRY_CREATE);
            watchThread = new Thread(this::watchLoop, "truststore-watch");
            watchThread.setDaemon(true);
            watchThread.start();
        } catch (IOException | UnsupportedOperationException e) {
            auditSink.emit(AuditEvent.of(AuditEvent.Level.WARN,
                    AuditEvent.EventType.TRUSTSTORE_RELOAD_FAILED,
                    "WatchService 不可用，降级为纯轮询模式: " + e.getClass().getSimpleName(),
                    Map.of("dir", dir.toString())));
        }
    }

    private void watchLoop() {
        while (!closed) {
            final WatchKey key;
            try {
                key = watchService.take();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            } catch (Exception e) {
                if (closed) {
                    return;
                }
                continue;
            }
            boolean relevant = key.pollEvents().stream().anyMatch(ev -> {
                Object ctx = ev.context();
                return ctx instanceof Path p
                        && p.getFileName().equals(config.trustStorePath().getFileName());
            });
            key.reset();
            if (!relevant || closed) {
                continue;
            }
            // 去抖：给原子替换/连续写入留出静默窗口，实际加载由调度器统一串行执行
            try {
                Thread.sleep(Math.min(500, config.reloadIntervalMillis() / 4));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
            scheduler.execute(this::reload);
        }
    }

    /** mtime+size 组合签名；同毫秒等尺寸替换概率极低，且还有文件哈希校验兜底。 */
    private long fileSignature() {
        long s = fileSignatureQuietly();
        if (s == Long.MIN_VALUE) {
            throw new TrustEngineException("信任库文件在加载后消失: " + config.trustStorePath());
        }
        return s;
    }

    private long fileSignatureQuietly() {
        try {
            Path p = config.trustStorePath();
            if (!Files.isRegularFile(p)) {
                return Long.MIN_VALUE;
            }
            long mtime = Files.getLastModifiedTime(p).toMillis();
            long size = Files.size(p);
            return mtime * 100_000_000L + (size % 100_000_000L);
        } catch (IOException e) {
            return Long.MIN_VALUE;
        }
    }

    @Override
    public void close() {
        closed = true;
        if (watchThread != null) {
            watchThread.interrupt();
        }
        if (watchService != null) {
            try {
                watchService.close();
            } catch (IOException ignored) {
                // 关闭路径，忽略
            }
        }
        if (scheduler != null) {
            scheduler.shutdownNow();
        }
    }
}
