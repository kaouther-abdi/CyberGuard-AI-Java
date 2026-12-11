package com.cyberguard.ai.service;

import com.cyberguard.ai.model.ItemStatus;
import com.cyberguard.ai.model.ScanResult;

/**
 * Callbacks of a running batch. They are called from worker threads (or from the thread that calls cancel()),
 * serialized by the batch, so a UI must hop to its own thread (Platform.runLater).
 */
public interface BatchListener {
    /** An item changed state. result is set for DONE, error for FAILED. */
    default void onItemChanged(int index, ItemStatus status, ScanResult result, String error) {}

    /** finished = number of items that reached a terminal state; strictly increasing, 1..total. */
    default void onProgress(int finished, int total) {}
}
