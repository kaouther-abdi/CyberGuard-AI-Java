package com.cyberguard.ai.service;

/**
 * Thread pool configuration for a batch.
 *
 * @param coreThreads   threads always kept in the pool (1..64)
 * @param maxThreads    upper bound of threads; only used when the queue is bounded (queueCapacity &gt; 0)
 * @param queueCapacity size of the waiting queue; 0 = unbounded queue (then maxThreads is forced to coreThreads)
 * @param latencyMs     simulated per-item latency (reputation lookup / network delay), 0..5000 ms
 */
public record PoolConfig(int coreThreads, int maxThreads, int queueCapacity, long latencyMs) {

    public static PoolConfig fixed(int threads) { return new PoolConfig(threads, threads, 0, 0).normalized(); }

    public PoolConfig normalized() {
        int core = Math.max(1, Math.min(64, coreThreads));
        int queue = Math.max(0, Math.min(100_000, queueCapacity));
        int max = queue == 0 ? core : Math.max(core, Math.min(64, maxThreads));
        long lat = Math.max(0, Math.min(5000, latencyMs));
        return new PoolConfig(core, max, queue, lat);
    }

    public String describe() {
        return "core=" + coreThreads + ", max=" + maxThreads + ", queue=" + (queueCapacity == 0 ? "unbounded" : queueCapacity)
                + ", latency=" + latencyMs + " ms";
    }
}
