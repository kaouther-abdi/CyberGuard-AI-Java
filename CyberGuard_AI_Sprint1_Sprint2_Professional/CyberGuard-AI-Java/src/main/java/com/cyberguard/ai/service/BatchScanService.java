package com.cyberguard.ai.service;

import com.cyberguard.ai.model.BatchInput;
import com.cyberguard.ai.model.ItemStatus;
import com.cyberguard.ai.model.ScanResult;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionHandler;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReferenceArray;

/**
 * Scans many URLs / messages at the same time with a ThreadPoolExecutor.
 *
 * start() returns immediately with a {@link BatchRun}; the UI never blocks. Each item has its own state
 * (QUEUED, RUNNING, DONE, FAILED, CANCELLED) that is moved with compare-and-set, so an item reaches exactly ONE
 * terminal state even when cancel() races with a worker. Counters are atomic, history is a thread-safe service.
 */
public class BatchScanService {
    private static final AtomicInteger BATCH_IDS = new AtomicInteger();

    private final ThreatAnalysisService analyzer;
    private final HistoryService history;

    public BatchScanService(ThreatAnalysisService analyzer, HistoryService history) {
        this.analyzer = analyzer;
        this.history = history;
    }

    public BatchRun start(List<BatchInput> inputs, PoolConfig config, BatchListener listener) {
        BatchRun run = new BatchRun(List.copyOf(inputs), config.normalized(), listener == null ? new BatchListener() {} : listener);
        run.launch();
        return run;
    }

    public record BatchReport(int total, int done, int failed, int cancelled, int safe, int elevated, long elapsedMs,
                              boolean cancelRequested, PoolConfig config, List<ScanResult> results) {
        public int processed() { return done + failed + cancelled; }
    }

    /** Handle of one running batch. */
    public final class BatchRun {
        private final List<BatchInput> inputs;
        private final PoolConfig config;
        private final BatchListener listener;
        private final int total;
        private final int id = BATCH_IDS.incrementAndGet();

        private final AtomicReferenceArray<ItemStatus> status;
        private final AtomicReferenceArray<ScanResult> results;
        private final AtomicBoolean cancelRequested = new AtomicBoolean(false);
        private final AtomicInteger finished = new AtomicInteger(), done = new AtomicInteger(), failed = new AtomicInteger(),
                cancelled = new AtomicInteger(), safe = new AtomicInteger(), elevated = new AtomicInteger();
        private final Object notifyLock = new Object(); // serializes listener callbacks -> progress is monotonic
        private final CompletableFuture<BatchReport> completion = new CompletableFuture<>();
        private final ThreadPoolExecutor pool;
        private final long startNanos = System.nanoTime();

        private BatchRun(List<BatchInput> inputs, PoolConfig config, BatchListener listener) {
            this.inputs = inputs;
            this.config = config;
            this.listener = listener;
            this.total = inputs.size();
            this.status = new AtomicReferenceArray<>(total);
            this.results = new AtomicReferenceArray<>(total);
            for (int i = 0; i < total; i++) status.set(i, ItemStatus.QUEUED);

            BlockingQueue<Runnable> queue = config.queueCapacity() > 0
                    ? new ArrayBlockingQueue<>(config.queueCapacity()) : new LinkedBlockingQueue<>();
            AtomicInteger n = new AtomicInteger();
            // When queue AND threads are full, the submitter waits (back-pressure) instead of dropping work.
            RejectedExecutionHandler waitForRoom = (r, ex) -> {
                try {
                    while (!ex.isShutdown() && !cancelRequested.get()) {
                        if (ex.getQueue().offer(r, 50, TimeUnit.MILLISECONDS)) return;
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            };
            this.pool = new ThreadPoolExecutor(config.coreThreads(), config.maxThreads(), 30, TimeUnit.SECONDS, queue,
                    r -> {
                        Thread t = new Thread(r, "cg-batch" + id + "-worker-" + n.incrementAndGet());
                        t.setDaemon(true);
                        return t;
                    }, waitForRoom);
        }

        private void launch() {
            if (total == 0) {
                finishBatch();
                return;
            }
            // Separate submitter thread: start() must never block, even when the queue is bounded and full.
            Thread submitter = new Thread(() -> {
                for (int i = 0; i < total && !cancelRequested.get(); i++) {
                    final int index = i;
                    pool.execute(() -> runItem(index));
                }
            }, "cg-batch" + id + "-submitter");
            submitter.setDaemon(true);
            submitter.start();
        }

        private void runItem(int i) {
            if (!status.compareAndSet(i, ItemStatus.QUEUED, ItemStatus.RUNNING)) return; // cancelled while waiting
            notifyItem(i, ItemStatus.RUNNING, null, null);
            try {
                ScanResult r = ItemScanner.scan(analyzer, inputs.get(i), config.latencyMs());
                history.add(r);
                results.set(i, r);
                if (r.score() < 35) safe.incrementAndGet(); else elevated.incrementAndGet();
                done.incrementAndGet();
                terminal(i, ItemStatus.DONE, r, null);
            } catch (InterruptedException e) { // cancel(): the pool interrupted us during the simulated latency
                cancelled.incrementAndGet();
                terminal(i, ItemStatus.CANCELLED, null, null);
            } catch (Throwable t) {
                failed.incrementAndGet();
                terminal(i, ItemStatus.FAILED, null, String.valueOf(t));
            }
        }

        /** Non-blocking. Queued items become CANCELLED at once; running items are interrupted. */
        public void cancel() {
            if (!cancelRequested.compareAndSet(false, true)) return;
            for (int i = 0; i < total; i++) {
                if (status.compareAndSet(i, ItemStatus.QUEUED, ItemStatus.CANCELLED)) {
                    cancelled.incrementAndGet();
                    terminal(i, ItemStatus.CANCELLED, null, null);
                }
            }
            pool.shutdownNow(); // drops queued tasks (already cancelled above) and interrupts running ones
        }

        private void terminal(int i, ItemStatus s, ScanResult r, String error) {
            boolean last;
            synchronized (notifyLock) {
                status.set(i, s);
                safeCall(() -> listener.onItemChanged(i, s, r, error));
                int n = finished.incrementAndGet();
                safeCall(() -> listener.onProgress(n, total));
                last = n == total;
            }
            if (last) finishBatch();
        }

        private void notifyItem(int i, ItemStatus s, ScanResult r, String error) {
            synchronized (notifyLock) {
                safeCall(() -> listener.onItemChanged(i, s, r, error));
            }
        }

        private void safeCall(Runnable r) {
            try { r.run(); } catch (RuntimeException ignored) { /* a broken listener must not break the batch */ }
        }

        private void finishBatch() {
            pool.shutdown();
            List<ScanResult> list = new ArrayList<>();
            for (int i = 0; i < total; i++) if (results.get(i) != null) list.add(results.get(i));
            completion.complete(new BatchReport(total, done.get(), failed.get(), cancelled.get(), safe.get(), elevated.get(),
                    (System.nanoTime() - startNanos) / 1_000_000, cancelRequested.get(), config, List.copyOf(list)));
        }

        public CompletableFuture<BatchReport> completion() { return completion; }
        public BatchReport await() { return completion.join(); }
        public boolean isCancelRequested() { return cancelRequested.get(); }
        public boolean isFinished() { return completion.isDone(); }
        public int total() { return total; }
        public int finishedCount() { return finished.get(); }
        public ItemStatus statusOf(int i) { return status.get(i); }
        public PoolConfig config() { return config; }
    }
}
