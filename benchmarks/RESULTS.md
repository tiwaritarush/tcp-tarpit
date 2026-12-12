# TCP Tarpit | Offline benchmark

**The original timeout left 64 workers and 512 SQLite rows active after a full batch expired. The revised timeout left zero of either.** The revised implementation then completed 100 full batches with no stale rows, remaining states or pending timers at the end of any batch.

These tests measure Python bookkeeping and local persistence. They do not measure live network throughput, real scanner slowdown or detection accuracy.

## Lifecycle and cleanup

| Measurement | Original | Revised |
| --- | ---: | ---: |
| Simulated states per batch | 512 | 512 |
| Scheduled slow responses at start | 64 | 64 |
| States after expiry | 0 | 0 |
| Unfinished scheduled responses after expiry | 64 | 0 |
| SQLite entries still open after expiry | 512 | 0 |

The fixture inserts records in an in-memory SQLite database and advances a simulated clock beyond the idle timeout. The original worker pool runs with network I/O disabled. The harness stops the leftover threads after taking the measurement. The revised benchmark calls the same timer function the background loop uses. A separate test exercises idle expiry on a running timer thread.

The extended check repeated this scenario **100 times for 51,200 simulated connection states**. Median cleanup time was 0.457 ms per 512-state batch and p95 was 0.535 ms. This is time inside the cleanup function, excluding setup, the scheduler's polling interval and file I/O. The original version skipped database and worker cleanup, so its shorter partial cleanup time is not comparable. We did not run 100 batches of the leaking implementation.

## Detector timing

Each timed pass starts with a fresh detector. Values are medians of five passes after a short warm-up. We compared hashes of the ordered classification decisions before and after the change.

| Input | Original | Revised | Same decisions? |
| --- | ---: | ---: | --- |
| 50,000 events cycling through 1,024 sources and 10 configured ports | 23.529 ms | 18.070 ms | Yes |
| 8,192 distinct sources against a 4,096-entry limit | 1,001.124 ms | 3.370 ms | Yes |

The first workload took **23.2% less time** in this run. The second deliberately stresses eviction. The original loop searched every tracked source whenever a new source arrived at capacity. The new version removes the least recently active source directly. The difference on that workload should not be extrapolated to ordinary traffic. Eviction choices can differ under other workload patterns.

A separate repeated-input test delivered 50,000 events for one source and port directly to the detector inside a simulated five-second window. The old history retained 50,000 timestamp pairs. The new history kept one timestamp. Peak traced Python allocations during that loop were 4,685,296 and 384 bytes respectively, excluding the existing detector and interpreter. This is a stress test of bookkeeping, not a measure of total process memory or accepted traffic.

The test suite also compared 50,000 seeded events against a simple reference implementation of the window rule. Agreement verifies the implementation of that rule. It cannot establish how accurately the rule identifies real users.

## File-backed replay

A second script exercised the handler, detector, timer and a real temporary SQLite file. Five runs of 1,920 simulated connections each produced **6,400 normal closes and 3,200 expirations**. Every one of the 9,600 rows received a final status. No row was left open. Each run used a fresh database.

| Measurement | Result |
| --- | ---: |
| Median of per-run median admission times | 9.679 ms |
| Range of per-run p95 admission times | 10.632 to 13.652 ms |
| Total elapsed time per run | 29.730 to 33.513 s |

Admission covers two synthetic handler events, classification, the initial SQLite commit and scheduling. Batch cleanup is included only in total elapsed time. Packet parsing, network sends and the kernel queue are excluded. Slow storage can delay event processing. The shared timer also processes due work serially, so a slow send may delay later tasks.

## Reproduction

Measured on Linux under WSL, Python 3.14.7, with one machine and synthetic inputs. Timings will vary with CPU load, virtualization and storage. The baseline is [commit f6327c2](https://github.com/tiwaritarush/tcp-tarpit/commit/f6327c20d4069414e1e4e8958c8cca35712c8e05). Both scripts use only the Python standard library and the project source. They do not require administrator privileges.

From the revised project root, use a separate checkout of the baseline for the first command. The checkout must be trusted because the harness imports its Python modules.

```sh
python benchmarks/measure.py --source ../tcp-tarpit-original
python benchmarks/measure.py
python benchmarks/replay.py
```

Raw results are available for the [original implementation](before.json), [revised implementation](after.json) and [file-backed replay](replay.json). The existing demo video predates the changes.
