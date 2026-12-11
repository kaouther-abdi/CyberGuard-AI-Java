package com.cyberguard.ai.service;

import com.cyberguard.ai.model.BatchInput;
import com.cyberguard.ai.model.ItemStatus;
import com.cyberguard.ai.model.ScanResult;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class BatchScanServiceTest {
    @TempDir Path dir;

    private final ThreatAnalysisService analyzer = new ThreatAnalysisService();

    private static List<BatchInput> inputs(int n) {
        List<BatchInput> list = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            list.add(switch (i % 3) {
                case 0 -> new BatchInput(BatchInput.Kind.URL, "https://www.example.com/p" + i);
                case 1 -> new BatchInput(BatchInput.Kind.URL, "http://192.168.1.4/login/verify-password?x=" + i);
                default -> new BatchInput(BatchInput.Kind.MESSAGE, "URGENT your account suspended, send your password " + i);
            });
        }
        return list;
    }

    /** Records every callback so tests can check ordering and exactly-once semantics. */
    private static class Recorder implements BatchListener {
        final List<Integer> progress = Collections.synchronizedList(new ArrayList<>());
        final int[] terminalCount;
        final AtomicInteger running = new AtomicInteger();
        Recorder(int n) { terminalCount = new int[n]; }
        @Override public synchronized void onItemChanged(int i, ItemStatus s, ScanResult r, String e) {
            if (s == ItemStatus.RUNNING) running.incrementAndGet();
            if (s.isTerminal()) terminalCount[i]++;
        }
        @Override public void onProgress(int finished, int total) { progress.add(finished); }
    }

    // --- different numbers of inputs x different pool configurations (Sprint 2, requirement 3) ---
    @ParameterizedTest(name = "{0} items, core={1}, max={2}, queue={3}, latency={4}ms")
    @CsvSource({
            "0,   2, 2, 0,   0",
            "1,   1, 1, 0,   0",
            "10,  2, 2, 0,   0",
            "100, 4, 8, 10,  0",
            "250, 8, 8, 0,   0",
            "500, 16,16,50,  0",
            "100, 1, 1, 0,   1",
            "100, 8, 8, 5,   2",
            "40,  3, 6, 2,   5",
    })
    void everyItemIsProcessedExactlyOnce(int items, int core, int max, int queue, long latency) {
        HistoryService history = new HistoryService(dir.resolve("h-" + System.nanoTime() + ".tsv"));
        Recorder rec = new Recorder(items);
        var run = new BatchScanService(analyzer, history).start(inputs(items), new PoolConfig(core, max, queue, latency), rec);
        var report = run.await();

        assertEquals(items, report.total());
        assertEquals(items, report.done());
        assertEquals(0, report.failed());
        assertEquals(0, report.cancelled());
        assertEquals(items, report.results().size());
        assertEquals(report.done(), report.safe() + report.elevated(), "atomic counters add up");
        assertEquals(items, history.size(), "one history record per scanned item");
        assertEquals(0, history.writeFailures());
        for (int i = 0; i < items; i++) assertEquals(1, rec.terminalCount[i], "item " + i + " finished exactly once");
        // progress callbacks are strictly increasing 1..total
        List<Integer> expected = new ArrayList<>();
        for (int i = 1; i <= items; i++) expected.add(i);
        assertEquals(expected, rec.progress);
        for (int i = 0; i < items; i++) assertEquals(ItemStatus.DONE, run.statusOf(i));
    }

    @Test void resultsMatchTheSequentialAnalysis() {
        var list = inputs(60);
        var report = new BatchScanService(analyzer, new HistoryService(dir.resolve("a.tsv"))).start(list, PoolConfig.fixed(6), null).await();
        long expectedElevated = list.stream().filter(in -> (in.kind() == BatchInput.Kind.URL ? analyzer.scanUrl(in.text()) : analyzer.scanMessage(in.text())).score() >= 35).count();
        assertEquals(expectedElevated, report.elevated());
        assertEquals(60, report.safe() + report.elevated());
    }

    @Test void urlsAndMessagesAreBothScanned() {
        var report = new BatchScanService(analyzer, new HistoryService(dir.resolve("m.tsv"))).start(inputs(30), PoolConfig.fixed(4), null).await();
        assertTrue(report.results().stream().anyMatch(r -> r.type().equals("URL")));
        assertTrue(report.results().stream().anyMatch(r -> r.type().equals("MESSAGE")));
    }

    // --- non-blocking cancellation ---
    @Test void cancelIsNonBlockingAndEveryItemEndsInOneTerminalState() throws Exception {
        HistoryService history = new HistoryService(dir.resolve("c.tsv"));
        int n = 300;
        Recorder rec = new Recorder(n);
        var run = new BatchScanService(analyzer, history).start(inputs(n), new PoolConfig(2, 2, 0, 50), rec); // ~7.5 s if not cancelled
        Thread.sleep(150);

        long t = System.nanoTime();
        run.cancel();
        long cancelMs = (System.nanoTime() - t) / 1_000_000;
        assertTrue(cancelMs < 500, "cancel() must return immediately, took " + cancelMs + " ms");

        var report = run.completion().get(5, TimeUnit.SECONDS); // finishes long before the 7.5 s a full run needs
        assertTrue(report.cancelRequested());
        assertTrue(report.cancelled() > 0);
        assertTrue(report.done() > 0, "some work finished before the cancel");
        assertEquals(n, report.done() + report.failed() + report.cancelled(), "no item lost, none counted twice");
        assertEquals(report.done(), history.size(), "history holds exactly the completed scans");
        for (int i = 0; i < n; i++) assertEquals(1, rec.terminalCount[i]);
        assertEquals(n, rec.progress.size());
        assertEquals(n, rec.progress.get(n - 1));
    }

    @Test void cancelRightAfterStartAndTwiceIsSafe() throws Exception {
        var run = new BatchScanService(analyzer, new HistoryService(dir.resolve("d.tsv"))).start(inputs(100), new PoolConfig(4, 4, 0, 20), null);
        run.cancel();
        run.cancel();
        var report = run.completion().get(5, TimeUnit.SECONDS);
        assertEquals(100, report.done() + report.cancelled() + report.failed());
    }

    @Test void boundedQueueWithSlowTasksDoesNotDeadlock() throws Exception {
        var run = new BatchScanService(analyzer, new HistoryService(dir.resolve("q.tsv"))).start(inputs(60), new PoolConfig(1, 2, 2, 5), null);
        var report = run.completion().get(10, TimeUnit.SECONDS);
        assertEquals(60, report.done());
    }

    @Test void startReturnsBeforeTheWorkIsFinished() {
        long t = System.nanoTime();
        var run = new BatchScanService(analyzer, new HistoryService(dir.resolve("s.tsv"))).start(inputs(50), new PoolConfig(1, 1, 0, 40), null);
        long ms = (System.nanoTime() - t) / 1_000_000;
        assertTrue(ms < 500, "start() took " + ms + " ms");
        assertFalse(run.isFinished());
        run.cancel();
        run.await();
    }

    @Test void poolConfigIsNormalized() {
        var c = new PoolConfig(0, 0, -5, -1).normalized();
        assertEquals(1, c.coreThreads());
        assertEquals(1, c.maxThreads());
        assertEquals(0, c.queueCapacity());
        assertEquals(0, c.latencyMs());
        assertEquals(4, new PoolConfig(4, 99, 0, 0).normalized().maxThreads(), "unbounded queue: max is forced to core");
        assertEquals(10, new PoolConfig(4, 10, 20, 0).normalized().maxThreads());
        assertEquals(64, new PoolConfig(500, 500, 5, 0).normalized().coreThreads());
    }
}
