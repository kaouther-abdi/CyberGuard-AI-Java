package com.cyberguard.ai.service;

import com.cyberguard.ai.model.ScanResult;

import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Base64;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Thread-safe scan history (newest first), persisted to a TSV file.
 *
 * Thread safety: every access to the in-memory list AND to the file is guarded by one lock, so records and file
 * always stay in the same order. Each scan is appended as ONE line (O(1)); the old version rewrote the whole file
 * on every scan from many threads at once, which corrupted it. Writes use FileOutputStream (not interruptible),
 * so cancelling a worker thread can never break a write in progress.
 */
public class HistoryService {
    private static final int FIELDS = 7;

    private final Path file;
    private final ReentrantLock lock = new ReentrantLock();
    private final ArrayDeque<ScanResult> records = new ArrayDeque<>(); // guarded by lock, newest first
    private final AtomicInteger writeFailures = new AtomicInteger();
    private final AtomicInteger skippedLines = new AtomicInteger();

    public HistoryService() {
        this(Path.of(System.getProperty("user.home"), ".cyberguard-ai", "history.tsv"));
    }

    public HistoryService(Path file) {
        this.file = file;
        try {
            Path parent = file.toAbsolutePath().getParent();
            if (parent != null) Files.createDirectories(parent);
            if (Files.exists(file)) load();
        } catch (IOException e) {
            writeFailures.incrementAndGet();
        }
    }

    private void load() throws IOException {
        for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) { // oldest -> newest
            try {
                String[] p = line.split("\t", -1);
                if (p.length != FIELDS) throw new IllegalArgumentException("bad field count");
                records.addFirst(new ScanResult(dec(p[0]), dec(p[1]), Integer.parseInt(p[2]), dec(p[3]), dec(p[4]),
                        p[5].isBlank() ? null : p[5], Instant.parse(p[6])));
            } catch (RuntimeException e) {
                skippedLines.incrementAndGet(); // never let one damaged line hide the rest
            }
        }
    }

    public void add(ScanResult r) {
        lock.lock();
        try {
            records.addFirst(r);
            append(r);
        } finally {
            lock.unlock();
        }
    }

    /** Newest first. Returns a snapshot, safe to use from any thread. */
    public List<ScanResult> all() {
        lock.lock();
        try {
            return List.copyOf(records);
        } finally {
            lock.unlock();
        }
    }

    public int size() {
        lock.lock();
        try {
            return records.size();
        } finally {
            lock.unlock();
        }
    }

    public void clear() {
        lock.lock();
        try {
            records.clear();
            Files.write(file, new byte[0]);
        } catch (IOException e) {
            writeFailures.incrementAndGet();
        } finally {
            lock.unlock();
        }
    }

    /** Number of records that could not be written to disk (they stay in memory). */
    public int writeFailures() { return writeFailures.get(); }

    /** Number of damaged lines ignored while loading. */
    public int skippedLines() { return skippedLines.get(); }

    public Path file() { return file; }

    private void append(ScanResult r) {
        String line = enc(r.type()) + "\t" + enc(r.input()) + "\t" + r.score() + "\t" + enc(r.classification()) + "\t"
                + enc(r.summary()) + "\t" + Objects.toString(r.sha256(), "") + "\t" + r.scannedAt() + "\n";
        try (FileOutputStream out = new FileOutputStream(file.toFile(), true)) {
            out.write(line.getBytes(StandardCharsets.UTF_8));
        } catch (IOException e) {
            writeFailures.incrementAndGet();
        }
    }

    private static String enc(String s) {
        return Base64.getEncoder().encodeToString(Objects.toString(s, "").getBytes(StandardCharsets.UTF_8));
    }

    private static String dec(String s) {
        return new String(Base64.getDecoder().decode(s), StandardCharsets.UTF_8);
    }
}
