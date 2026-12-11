package com.cyberguard.ai.service;

import com.cyberguard.ai.model.BatchInput;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.concurrent.Future;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BooleanSupplier;

/**
 * Compares sequential scanning with a ThreadPoolExecutor for several pool sizes.
 *
 * Fair measurement rules: (1) a warm-up pass first, so JIT compilation does not favour the later run;
 * (2) every configuration is repeated and the MEDIAN is kept; (3) both modes do exactly the same work, including the
 * same simulated latency; (4) the flagged counts of both modes must be identical (correctness check).
 */
public class BenchmarkService {
    private final ThreatAnalysisService analyzer = new ThreatAnalysisService();

    public interface Progress { void update(int step, int totalSteps); }

    public record Row(int workers, double sequentialMs, double parallelMs, double speedup,
                      long sequentialFlagged, long parallelFlagged) {
        public boolean consistent() { return sequentialFlagged == parallelFlagged; }
    }

    public record Report(int records, long latencyMs, int repeats, List<Row> rows) {}

    public Report sweep(int records, long latencyMs, int[] workerCounts, int repeats, Progress progress, BooleanSupplier cancelled)
            throws Exception {
        int n = Math.max(50, Math.min(10_000, records));
        long lat = Math.max(0, Math.min(50, latencyMs));
        int reps = Math.max(1, Math.min(9, repeats));
        int[] workers = Arrays.stream(workerCounts).map(w -> Math.max(1, Math.min(64, w))).distinct().sorted().toArray();
        List<BatchInput> data = dataset(n);

        warmUp();
        int steps = reps * (1 + workers.length), step = 0;
        List<Double> seqTimes = new ArrayList<>();
        List<List<Double>> parTimes = new ArrayList<>();
        for (int w = 0; w < workers.length; w++) parTimes.add(new ArrayList<>());
        long seqFlagged = 0;
        long[] parFlagged = new long[workers.length];

        for (int rep = 0; rep < reps; rep++) {
            check(cancelled);
            long t = System.nanoTime();
            seqFlagged = runSequential(data, lat, cancelled);
            seqTimes.add((System.nanoTime() - t) / 1e6);
            if (progress != null) progress.update(++step, steps);
            for (int w = 0; w < workers.length; w++) {
                check(cancelled);
                t = System.nanoTime();
                parFlagged[w] = runParallel(data, lat, workers[w], cancelled);
                parTimes.get(w).add((System.nanoTime() - t) / 1e6);
                if (progress != null) progress.update(++step, steps);
            }
        }
        double seq = median(seqTimes);
        List<Row> rows = new ArrayList<>();
        for (int w = 0; w < workers.length; w++) {
            double par = median(parTimes.get(w));
            rows.add(new Row(workers[w], seq, par, seq / Math.max(0.01, par), seqFlagged, parFlagged[w]));
        }
        return new Report(n, lat, reps, List.copyOf(rows));
    }

    private long runSequential(List<BatchInput> data, long lat, BooleanSupplier cancelled) throws Exception {
        long flagged = 0;
        for (BatchInput in : data) {
            check(cancelled);
            if (ItemScanner.scan(analyzer, in, lat).score() >= 35) flagged++;
        }
        return flagged;
    }

    private long runParallel(List<BatchInput> data, long lat, int workers, BooleanSupplier cancelled) throws Exception {
        AtomicLong flagged = new AtomicLong();
        ThreadPoolExecutor pool = new ThreadPoolExecutor(workers, workers, 0, TimeUnit.MILLISECONDS, new LinkedBlockingQueue<>());
        try {
            List<Future<?>> fs = new ArrayList<>(data.size());
            for (BatchInput in : data) {
                fs.add(pool.submit(() -> {
                    if (ItemScanner.scan(analyzer, in, lat).score() >= 35) flagged.incrementAndGet();
                    return null;
                }));
            }
            for (Future<?> f : fs) {
                check(cancelled);
                f.get();
            }
        } finally {
            pool.shutdownNow();
        }
        return flagged.get();
    }

    private void warmUp() throws Exception {
        for (BatchInput in : dataset(2000)) analyzer.scanUrl(in.text());
    }

    static List<BatchInput> dataset(int n) {
        List<BatchInput> data = new ArrayList<>(n);
        for (int i = 0; i < n; i++) {
            data.add(switch (i % 5) {
                case 0 -> new BatchInput(BatchInput.Kind.URL, "https://www.example.com/docs?ref=" + i);
                case 1 -> new BatchInput(BatchInput.Kind.URL, "http://192.168.1.10/login/verify?ref=" + i);
                case 2 -> new BatchInput(BatchInput.Kind.URL, "https://paypal.secure-verify-account.xyz/login?ref=" + i);
                case 3 -> new BatchInput(BatchInput.Kind.MESSAGE, "URGENT: your account is suspended, click here and send your password " + i);
                default -> new BatchInput(BatchInput.Kind.URL, "https://developer.mozilla.org/security?ref=" + i);
            });
        }
        return data;
    }

    private static void check(BooleanSupplier cancelled) {
        if (cancelled != null && cancelled.getAsBoolean()) throw new CancellationException("Benchmark cancelled");
    }

    private static double median(List<Double> v) {
        List<Double> s = new ArrayList<>(v);
        s.sort(null);
        int m = s.size() / 2;
        return s.size() % 2 == 1 ? s.get(m) : (s.get(m - 1) + s.get(m)) / 2.0;
    }
}
