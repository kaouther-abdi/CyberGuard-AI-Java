package com.cyberguard.ai.service;

import com.cyberguard.ai.model.BatchInput;
import com.cyberguard.ai.model.ScanResult;

/** Scans one batch item. The optional latency is interruptible, so cancellation is responsive. */
public final class ItemScanner {
    private ItemScanner() {}

    public static ScanResult scan(ThreatAnalysisService analyzer, BatchInput in, long latencyMs) throws InterruptedException {
        if (latencyMs > 0) Thread.sleep(latencyMs);
        return in.kind() == BatchInput.Kind.URL ? analyzer.scanUrl(in.text()) : analyzer.scanMessage(in.text());
    }
}
