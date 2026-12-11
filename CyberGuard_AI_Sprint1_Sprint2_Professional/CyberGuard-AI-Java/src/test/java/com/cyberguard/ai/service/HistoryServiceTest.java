package com.cyberguard.ai.service;

import com.cyberguard.ai.model.ScanResult;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class HistoryServiceTest {
    @TempDir Path dir;

    private static ScanResult r(int i) {
        return new ScanResult("URL", "http://example.com/" + i, i % 100, "SAFE", "none", i % 2 == 0 ? null : "abc" + i, Instant.now());
    }

    @Test void concurrentAddsAreAllKeptInMemoryAndOnDisk() throws Exception {
        Path file = dir.resolve("history.tsv");
        HistoryService h = new HistoryService(file);
        int threads = 16, perThread = 50;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch go = new CountDownLatch(1);
        for (int t = 0; t < threads; t++) {
            final int base = t * perThread;
            pool.execute(() -> {
                try { go.await(); } catch (InterruptedException e) { return; }
                for (int i = 0; i < perThread; i++) h.add(r(base + i));
            });
        }
        go.countDown();
        pool.shutdown();
        assertTrue(pool.awaitTermination(30, TimeUnit.SECONDS));

        int expected = threads * perThread;
        assertEquals(expected, h.size());
        assertEquals(0, h.writeFailures());
        assertEquals(expected, Files.readAllLines(file).size(), "one intact line per record");

        HistoryService reloaded = new HistoryService(file);
        assertEquals(expected, reloaded.size(), "history survives a restart");
        assertEquals(0, reloaded.skippedLines());
    }

    @Test void newestFirstAndRoundTripWithSpecialCharacters() {
        Path file = dir.resolve("h.tsv");
        HistoryService h = new HistoryService(file);
        h.add(new ScanResult("MESSAGE", "line1\nline2\twith tab and عربي", 10, "LOW RISK", "a; b", null, Instant.parse("2026-01-01T00:00:00Z")));
        h.add(r(2));
        HistoryService again = new HistoryService(file);
        assertEquals(2, again.size());
        assertEquals("http://example.com/2", again.all().get(0).input());
        assertEquals("line1\nline2\twith tab and عربي", again.all().get(1).input());
        assertNull(again.all().get(1).sha256());
    }

    @Test void damagedLineDoesNotHideTheRest() throws Exception {
        Path file = dir.resolve("h.tsv");
        HistoryService h = new HistoryService(file);
        h.add(r(1));
        Files.writeString(file, "garbage line\n", java.nio.file.StandardOpenOption.APPEND);
        h.add(r(2));
        HistoryService again = new HistoryService(file);
        assertEquals(2, again.size());
        assertEquals(1, again.skippedLines());
    }

    @Test void clearEmptiesMemoryAndFile() throws Exception {
        Path file = dir.resolve("h.tsv");
        HistoryService h = new HistoryService(file);
        h.add(r(1));
        h.clear();
        assertEquals(0, h.size());
        assertEquals(0, Files.size(file));
    }
}
