package com.cyberguard.ai.model;

/** Life cycle of one batch item. QUEUED -> RUNNING -> DONE | FAILED | CANCELLED (QUEUED -> CANCELLED is also possible). */
public enum ItemStatus {
    QUEUED, RUNNING, DONE, FAILED, CANCELLED;

    public boolean isTerminal() { return this == DONE || this == FAILED || this == CANCELLED; }
}
