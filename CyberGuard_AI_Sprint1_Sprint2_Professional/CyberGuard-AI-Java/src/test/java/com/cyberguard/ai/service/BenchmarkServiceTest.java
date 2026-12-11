package com.cyberguard.ai.service;

import org.junit.jupiter.api.Test;

import java.util.concurrent.CancellationException;

import static org.junit.jupiter.api.Assertions.*;

class BenchmarkServiceTest {
    @Test void sweepGivesConsistentResultsForEveryPoolSize() throws Exception {
        var report = new BenchmarkService().sweep(100, 4, new int[]{4, 1, 2, 2}, 1, null, null);
        assertEquals(3, report.rows().size(), "duplicates removed");
        assertEquals(1, report.rows().get(0).workers(), "sorted by pool size");
        for (var row : report.rows()) assertTrue(row.consistent(), "parallel and sequential flag the same items");
        var four = report.rows().get(2);
        assertEquals(4, four.workers());
        assertTrue(four.speedup() > 1.2, "I/O-like work must speed up with 4 threads, got " + four.speedup());
    }

    @Test void sweepCanBeCancelled() {
        assertThrows(CancellationException.class, () -> new BenchmarkService().sweep(500, 5, new int[]{1, 2}, 3, null, () -> true));
    }
}
