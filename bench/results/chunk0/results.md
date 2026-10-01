# Chunk 0 results: harness and workloads

Sep 30, 2026. Recorded with the commit that adds this file.

**Machine:** Apple M4 (Mac16,10), 4 performance + 6 efficiency cores, 32 GB, macOS 26.5.2, Rust 1.97.1, release profile. This is a developer laptop, not the pinned C3 benchmark machine, and it was under other load during the runs (load average around 7). Numbers here set a baseline for the harness itself; they are not system results.

**Workload version:** generator v1, log format v1.

## Gates

| Gate | Result | Evidence |
| --- | --- | --- |
| Same seed and version give byte-identical logs on two machines | **Pass**: macOS arm64 (debug and release, locally and in CI) and Linux x86_64 (CI) | `workload/tests/workload.rs::golden_log_digests`: 10 profiles checked against checked-in SHA-256 digests |
| Replay runner detects a single injected bit flip at the correct height | **Pass** | `replay/tests/replay.rs::bit_flip_is_detected_at_the_correct_height`: about 4,000 flips (every bit of 11 entries, including 8 that start a block, plus 1,000 random), each checked against an independent oracle for the first affected height |
| Load generator reproduces a target rate within 1% for 10 minutes | **Pass**: see below | `loadgen/tests/gates.rs::reproduces_target_rate_within_one_percent` with `LOADGEN_GATE_SECS=600` |
| Load generator records latencies correctly under a deliberate stall | **Pass** | `loadgen/tests/gates.rs::stall_is_not_hidden_by_coordinated_omission` |

The bit-flip gate was itself checked by planting a bug in the runner: reporting an error without first closing the block it ends. The first version of the test missed it, because flips in block-starting entries only covered the 8-byte delta. The test now flips every bit of a sample of block-starting entries, and it catches the planted bug.

### 10-minute rate gate

20,000 requests/s for 600 s against the null target:

```
requests  scheduled=12000000 sent=12000000 completed=12000000
rate      nominal=20000.0/s achieved=20000.0/s error=-0.000%
send lag  n=12000000 p50=0.0us p90=0.0us p99=6.0us p99.9=2658.3us max=49840.1us
```

The rate is exact over 12M requests, and 99% of sends go out within 6 µs of their intended time. The tail (p99.9 of 2.7 ms, and one 50 ms stall) came from other load on the laptop descheduling the sending thread. Such delays are recorded as send lag and count toward latency, which is the point of an open-loop generator. On the benchmark machines, the tail should be checked with the generator pinned to dedicated cores.

### Stall gate

The first CI run failed this gate on the macOS runner. The generator was right, but the test's bounds assumed the mock server behaved exactly as configured. On the runner, the mock's 1 s stall lasted about 1.1 s (sleep overshoot), and its per-request time differed from the local machine. The test now checks the generator against what the mock actually did: the mock records when it really resumed, and how fast it drained the backlog while hot. The model then predicts p99, p90 and the number of requests over 0.5 s within 3–5%. It passes locally, and with every core saturated by background load.

The original run:

5,000 requests/s for 4 s against a 20 µs mock server that stalls for 1 s at t = 2 s:

```
rate      nominal=5000.0/s achieved=5001.3/s error=+0.025%
send lag  n=20000 p50=0.0us p90=0.0us p99=11.7us p99.9=220.0us max=1011.2us
latency   n=20000 p50=25.4us p90=649592.8us p99=973078.5us p99.9=1005584.4us max=1009254.4us
```

That run predates the achieved-rate fix below, which is why it shows a small rate error. The request queued i-th behind the stall has latency 1 s − i × (200 µs − s), with s ≈ 25 µs of effective service time. That predicts p90 ≈ 0.65 s, p99 ≈ 0.965 s and about 2,860 requests over 0.5 s. The run measured 0.650 s, 0.973 s and 2,830. A closed-loop generator would have recorded one slow request.

## Measurements

### Stage tracing overhead

| Benchmark | Time per event |
| --- | --- |
| `record` with the monotonic clock | 19.1 ns |
| Clock read alone (`Instant::now`) | 20.3 ns |
| `record` with a manual clock | 0.85 ns |
| `vtob trace-bench`, 10M events | 20.5 ns |

Recording costs under 1 ns; the clock read is essentially all of the cost. At 1M traced events per second that is about 2% of one core. On Linux, `Instant::now` goes through the vDSO and should cost about the same. If it turns out to matter on the C3 machines, a TSC-based clock is the next step.

### Harness throughput ceilings

| Operation | Throughput |
| --- | --- |
| Generate (mixed profile) | 7.5M entries/s |
| Encode a log | 18.9M entries/s |
| Decode a log | 15.6M entries/s |
| Replay 1.44M entries (1,000 blocks) through the echo stage | 1.44M entries in 0.18 s, about 8M entries/s |
| Load generator, null target | Holds 1M requests/s with 0.000% rate error; p99 send lag 0.1 µs, p99.9 21 µs |

These are far above what the system under test will need in early chunks, so the harness should not limit later measurements. The 1M-entry replay log (100 s of the mixed profile at 10k arrivals/s) is 49.8 MB.

### Load generator send lag

At 100k requests/s, one run showed a p99 send lag of 6.3 ms. Three repeats showed p99 under 1 µs, so the first result was interference from other load on the laptop. On the benchmark machines, the load generator should run on dedicated cores.

Two fixes came out of this:

- The first send overslept the lead-in by about 1 ms, which shortened the measured span and inflated the achieved rate by a constant 0.034%. The generator now spins for the last 3 ms before a send instead of 1 ms, and the achieved rate is measured from the intended first send time.
- After the fix, the rate error is 0.000% at 100k/s and 1M/s over 3 s.

## Not done yet

- **Fuzzing:** the definition of done asks for 1 CPU-hour per new fuzz target (`workload_log`, `trace`, `fault_plan`). CI runs each for 2 minutes. The full run needs `cargo-fuzz` installed locally or a longer CI job.
- **Benchmark regression check:** `scripts/bench-compare.py` runs on pull requests. It has not run yet, because nothing has been compared against a base.
