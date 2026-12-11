package com.cyberguard.ai.service;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class ThreatAnalysisServiceTest {
    private final ThreatAnalysisService service = new ThreatAnalysisService();

    @Test void safeUrlHasLowRisk() { assertTrue(service.scanUrl("https://www.example.com").score() < 35); }
    @Test void suspiciousUrlIsFlagged() { assertTrue(service.scanUrl("http://192.168.1.4/login/verify-password").score() >= 35); }
    @Test void phishingMessageIsFlagged() { assertTrue(service.scanMessage("URGENT your account suspended, click here and send your password OTP").score() >= 35); }
    @Test void classificationBoundaries() { assertEquals("CRITICAL", RiskScorer.classify(80)); assertEquals("SAFE", RiskScorer.classify(0)); }
    @Test void emptyInputIsNotReportedAsSafe() {
        assertEquals("NOT VERIFIED", service.scanUrl("").classification());
        assertEquals("NOT VERIFIED", service.scanMessage(null).classification());
    }
    @Test void malformedAndUnsupportedUrlsAreNotReportedAsSafe() {
        assertEquals("NOT VERIFIED", service.scanUrl("https://").classification());
        assertEquals("NOT VERIFIED", service.scanUrl("ftp://example.com/file").classification());
    }
    @Test void messageWithRiskyUrlGetsExtraScore() {
        assertTrue(service.scanMessage("see http://192.168.0.9/login").score() > service.scanMessage("see https://www.example.com").score());
    }

    /** The service is shared by all worker threads: results must be identical when called concurrently. */
    @Test void sameResultFromManyThreads() throws Exception {
        int expected = service.scanUrl("http://192.168.1.4/login/verify-password").score();
        var pool = java.util.concurrent.Executors.newFixedThreadPool(8);
        try {
            var futures = new java.util.ArrayList<java.util.concurrent.Future<Integer>>();
            for (int i = 0; i < 400; i++) futures.add(pool.submit(() -> service.scanUrl("http://192.168.1.4/login/verify-password").score()));
            for (var f : futures) assertEquals(expected, f.get());
        } finally { pool.shutdownNow(); }
    }
}
