# Sprint 2 — Multi-threaded Threat Detection: where each requirement lives

| # | Requirement | Where | How to see/test it |
|---|---|---|---|
| 1 | ExecutorService / ThreadPoolExecutor | `service/BatchScanService.java` (`ThreadPoolExecutor` with core, max, bounded/unbounded queue, back-pressure handler); `service/BenchmarkService.java` | App → **Batch Scanner**, paste mixed inputs or use **Import CSV**, then press *Start batch* |
| 2 | Thread safety / shared resources | `HistoryService` (one `ReentrantLock` for list + file, append-only writes); `BatchRun` (`AtomicInteger` counters, `AtomicReferenceArray` item states with compare-and-set, serialized listener callbacks); `ThreatAnalysisService` (stateless, pre-compiled `Pattern`s) | `HistoryServiceTest.concurrentAddsAreAllKeptInMemoryAndOnDisk` |
| 3 | Tests with different inputs and pool configurations | `src/test/java/.../BatchScanServiceTest` (9 size/config combinations: 0..500 items, 1..16 threads, bounded/unbounded queue, 0..5 ms latency); App → **Performance Lab** (several pool sizes, median of repeats) | `.\mvnw.cmd clean test` |
| 4 | Debug concurrency / performance issues | See "Bugs found and fixed" below | — |
| 5 | UI: real-time progress per item, non-blocking cancel | `app/CyberGuardApplication.java`, `app/BatchRow.java`: table with Status + Progress bar per line, overall bar, Cancel; single scans are also cancellable | Batch Scanner: set latency 100 ms, 60 lines, press Cancel mid-run |
| 6 | Report / documentation support | `SPRINT1_NOTES.md`, this file and `README.md` map requirements to implementation and verification steps | Use these technical notes as supporting material; the separate Project Report guideline was not included in the supplied files |

## Bugs found and fixed (useful material for the report)

1. **History file corrupted under concurrency.** The old `save()` rewrote the whole file from several threads at once
   (300 URLs, 8 workers -> 301 lines, 1 malformed; on Windows a locking error was likely). Fix: one lock + append one line per scan.
   Side effect: 300 scans went from ~1.1 s to ~0.24 s (no more O(n^2) rewriting).
2. **History never reloaded.** `save()` wrote the two characters `\` `t` as separator while `load()` split on a real tab -> 0 records after restart. Fixed (real tab, tolerant loader).
3. **Failures were silent.** `catch (ExecutionException ignored)` hid exceptions, so progress could stop below 100 %. Now every item ends in exactly one of DONE / FAILED / CANCELLED and the progress callback is strictly increasing 1..total.
4. **Cancel could not cancel an older batch** (a second *Start* replaced the cancel flag) and could return before workers stopped. Now one batch at a time, `cancel()` is non-blocking, queued items turn CANCELLED immediately, running ones are interrupted.
5. **Messages could not be batch-scanned**, only URLs. Now both (Auto-detect / URLs only / Messages only).
6. **Misleading benchmark** (no warm-up, sequential run first: a 1-thread pool showed a 1.64x "speed-up"). Now: warm-up, median of N runs, identical work (including latency) in both modes, correctness check (flagged counts must match).
7. **Test file was in `src/main/java`** (JUnit is test-scoped -> compile error). Moved to `src/test/java`.

## Reading the benchmark (for the report)

* With latency 0 the work is a few microseconds of CPU: thread hand-off costs about as much as the work, so speed-up stays near 1x or lower.
* With latency > 0 (simulated network/reputation lookup) work is I/O-like and speed-up grows with the pool size until it reaches the number of items in flight.
* `Max threads` only matters with a bounded queue: a `ThreadPoolExecutor` starts threads beyond *core* only when the queue is full.
* Run it on your own machine and use your numbers; results depend on the number of cores.

## Commands (PowerShell, inside the `CyberGuard-AI-Java` folder)

```powershell
.\mvnw.cmd clean test     # 34 test cases (including parameterized invocations)
.\mvnw.cmd javafx:run     # start the app
```
