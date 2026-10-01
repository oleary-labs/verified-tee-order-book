# Chunk 2 results: matching core

Oct 1, 2026. Recorded with the commit that adds this file.

**Machine:** Apple M4 (Mac16,10), macOS 26.5.2, Rust 1.97.1, release profile with overflow checks on. Single core. macOS's monotonic clock ticks every 41.7 ns, so sub-microsecond percentiles below are coarse.

## Gates

| Gate | Result | Evidence |
| --- | --- | --- |
| Differential test: every event and the book's contents match a naive reference book across millions of operations | **Pass** | `book/tests/differential.rs`: 1.2M random operations over four fee schedules (two seeds with shallow books, two growing to about 19k resting orders), plus every workload profile through the shared corpus. Events compared after every operation, full book contents every 997. |
| Invariants: never crossed, quantity conserved per order, time priority, fees never pay out more than they collect | **Pass** | `book/tests/invariants.rs`: `check_invariants` after every one of 60k operations (links, level totals, time priority, index, slab accounting), per-order conservation from the event stream, and 200k random fee computations |
| Pathological workloads: bounded memory, no quadratic behavior at 10×, 100× and 1000× depth | **Pass** | `book/tests/pathological.rs`: per-fill sweep cost and per-cancel cost flat from depth 100 to 10,000 (one level and one order per level); slab stays at the peak live count under 500k place/cancel churn; a 100k-order CancelAll |
| Determinism | **Pass** | `book/tests/determinism.rs`: the mixed workload's event stream is pinned by digest |

Two bugs were caught on the way, both by tests:

- **Fee overflow.** `notional × bps` overflowed `u128` for notionals near 2^128, and release builds wrapped silently. Fees are now computed as `(n / 10⁴)·bps + ⌈(n mod 10⁴)·bps / 10⁴⌉`, prices and quantities are capped at 2^62, and the workspace's release profile now keeps overflow checks on.
- **A dead test branch.** A generator change reused a match arm, so large orders (50–500 lots) were never generated. Clippy flagged the unreachable pattern.

## Measurements

### Throughput and latency per operation (`vtob book-bench`, 30 s of each profile at 20k arrivals/s)

| Profile | Ops | Fills | Peak book | Throughput | p50 / p99 / p99.9 (all ops) |
| --- | --- | --- | --- | --- | --- |
| mixed | 859k | 399k | 2,843 | 5.5M ops/s | 0.1 / 0.7 / 4.5 µs |
| market-maker | 1.18M | 115k | 640 | 8.4M ops/s | 0.1 / 0.2 / 0.7 µs |
| taker | 773k | 239k | 15 | 17.1M ops/s | <0.1 / 0.1 / 0.2 µs |
| deep-levels | 772k | 62k | 16,280 | 6.8M ops/s | 0.1 / 0.2 / 0.5 µs |
| single-level | 860k | 423k | 294 | 9.2M ops/s | <0.1 / 0.4 / 0.7 µs |
| cancel-all-storm | 1.10M | 465k | 1,798 | 5.1M ops/s | 0.1 / 0.7 / 8.1 µs |

Throughput includes the per-operation timing overhead. The budget was at least 1M operations/s on one core, so matching is 5–17× under budget and won't be the bottleneck; crypto pre-validation will. Maximums of tens to a few hundred microseconds appear in every profile, including for simple cancels, so they are OS scheduling rather than the book.

Per operation type in the mixed profile (p50 / p99 / p99.9):

| Operation | Latency |
| --- | --- |
| Place, rests | 0.1 / 0.4 / 5.0 µs |
| Place, fills | 0.2 / 1.2 / 9.5 µs |
| Cancel | <0.1 / 0.3 / 0.8 µs |
| CancelAll | 0.5 / 4.8 / 9.5 µs |

### Microbenchmarks (criterion)

| Benchmark | Time |
| --- | --- |
| Place a passive order and cancel it (10k orders per side) | 125 ns |
| IOC taking one fill | 46 ns |
| Sweep of 1,000 orders over 50 levels | 48 µs (48 ns per fill) |
| Replay: mixed / market-maker / deep-levels | 8.8 / 10.0 / 8.0M ops/s |

### Scaling (`book/tests/pathological.rs`)

| Depth | Sweep, one level | Sweep, one order per level | Cancel from a deep level |
| --- | --- | --- | --- |
| 100 orders | 118 ns/fill | 75 ns/fill | — |
| 1,000 | 159 | 90 | 94 ns |
| 10,000 | 80 | 100 | 77 |
| 100,000 | — | — | 94 |

### Memory

121 bytes per resting order with 1M orders over 2,000 levels, and 129 bytes over 200,000 levels, counted by a global allocator: the slab node plus the order-index entry, plus per-level overhead. A million resting orders fit in about 130 MB.
