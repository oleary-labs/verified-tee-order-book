# Chunk 6 results: ingress, ordering and data availability

Oct 2, 2026. Recorded with the commit that adds this file.

**Machine:** Apple M4 (Mac16,10), macOS 26.5.2, Rust 1.97.1, release profile.

**Approach.** The sequencer, notary store and light client are sans-IO components with unit tests. The `sim` crate runs them together in a deterministic discrete-event simulation: the sequencer, 4 notaries, 2 TD replicas, an archive, and clients submitting an adversarial corpus of 418 real HPKE envelopes. Faults come from a seeded RNG: message drops, delays and reordering, crash/restart windows, a censoring sequencer, an equivocating sequencer, and a faulty proposer.

Consensus is *modeled*: each round the proposer builds a block, notaries vote after their availability check with real Ed25519 signatures, and the block is decided at more than two-thirds. Malachite's own safety under asynchrony is chunk 12. TD pre-validation is memoized per transaction, because the corpus's keys are fixed at genesis; chunk 5 showed real crypto produces the same inputs.

## Gates

| Gate | Result | Evidence |
| --- | --- | --- |
| Invalid blocks discarded; TD resumes on a valid one | **Pass** | `lightclient` tests: insufficient power, wrong height, prev hash, notary set or time, forged and unsorted signatures, a foreign set |
| Invalid batches rejected | **Pass** | `notary` and `lightclient` tests: bad signature, bad data, broken chain, gaps, wrong order, wrong reference, too many batches from one notary |
| Availability | **Pass** | Simulation: no finalized reference to a batch that no up notary held, across all runs |
| Durability | **Pass** | A notary down for 1.8 s (longer than the sequencer's 0.5 s buffer) recovers from peers; a TD restarted from scratch replays to the tip from notaries and the archive (6-block retention) |
| Forced inclusion | **Pass** | A sequencer censoring 10 accounts and a proposer omitting notary batches: every censored transaction finalized within f + 1 heights of being batched by a notary |
| Offline proposer | **Pass** | A notary down for 2.2 s: the worst block gap is 600 ms (200 ms target plus 400 ms propose timeout) |
| Receipts | **Pass** | Every receipt names the exact finalized position; when the conflicting batch is the one finalized, holders of the other's receipts get verifiable evidence |
| Equivocation | **Pass** | Detected, evidence gossiped and verified by all 4 notaries, no sequencer batch at or after it finalized, clients get through via notaries |
| Crash recovery | **Pass** | Three sequencer crashes: no receipted transaction lost, no sequence number reused; the file log survives a torn final write |
| Degraded mode | **Pass** | Sequencer down for good: blocks keep finalizing, transactions go through notaries |
| Simulation | **Pass** | **10,000 seeded runs** with random faults: 375,660 decided heights, 4,225 failed rounds recovered, no TD divergence, no halt, nothing unavailable finalized, every transaction finalized. About 2 minutes on 10 cores. CI runs 2,000. |

### Bugs and requirements the simulation found

Each of these failed a gate first. The ones that apply to the real system are now requirements in the design doc.

1. **Commit before propose or validate.** The first consensus model let a proposer that hadn't yet committed h − 1 re-propose its batches, and lagging notaries accepted it. Both TDs refused the finalized block (`BrokenProducerChain`, the light client working as intended) and stalled. Malachite orders these correctly; the model now does too, and the doc states it as an integration requirement.
2. **Notary batch cap per producer.** A total cap filled in producer order starved every notary but the first when the sequencer was unusable, so censored and fallback clients never got through.
3. **Fetch from the proposer, retry within the round.** Fetching only from the sequencer and an arbitrary peer (possibly a crashed one) made rounds fail.
4. **Chain gap repair.** Under heavy drops, notaries held gaps in producer chains that no proposal could get past. One run decided 19 heights in 7.5 s instead of 37, and lost a transaction. Notaries now fetch missing slots by `(producer, seq)`.
5. **Notary sync with archive fallback.** A notary that didn't vote never fetched the block's batches, breaking durability; peers had sometimes already archived them.
6. **TD fetch storm.** Re-requesting every missing batch on each arriving batch: 8.5 million fetches in one run, and one seed took 195 s. Deduplicated with a retry interval: 385 fetches, and the full 10,000-run gate went from hours to 2 minutes.
7. **Quadratic receipts.** Sequencer throughput was 2k tx/s; building the Merkle levels once per batch gives 1.7M tx/s.

The simulator also needed attribution fixes for byte-identical replays, which were bookkeeping, not protocol, issues.

## Measurements

### CPU costs (`vtob ordering-bench`, one core)

| Operation | Cost |
| --- | --- |
| Sequencer: admit, cut, sign, `data_root` and receipts (113-byte channel orders, 3,000-tx batches) | 1.7M tx/s (1.8 ms per batch) |
| Durable log append + fsync, ~340 KB batch | 3.9 ms p50, 6.8 ms p99 (macOS APFS) |
| Notary: verify and store a 3,000-tx batch | 0.68 ms |
| Notary: availability check, 11-batch proposal | 0.3 µs |
| Light client: certificate, 1 / 4 / 16 / 100 notaries | 0.04 / 0.07 / 0.18 / 0.99 ms |

Certificate verification meets the plan's budget of at most 1 ms at 100 notaries. Receipts wait for the durable write by design, so fsync latency adds directly to receipt latency; it should be re-measured on the deployment's disks (Linux NVMe `fdatasync` is typically well under a millisecond).

### Modeled latency (`vtob sim-latency`; 20 seeds each)

| Setting | Receipt p50 / p99 | Final p50 / p99 / p99.9 |
| --- | --- | --- |
| 10 ms batches, 200 ms blocks, 2 ms RTT | 10.8 / 13.7 ms | 108 / 210 / 216 ms |
| 20 ms batches, 200 ms blocks, 2 ms RTT | 15.2 / 23.7 ms | 109 / 214 / 226 ms |
| 50 ms batches, 200 ms blocks, 2 ms RTT | 28.6 / 53.4 ms | 123 / 237 / 246 ms |
| 20 ms batches, 200 ms blocks, 50 ms RTT | 63.2 / 71.6 ms | 195 / 316 / 322 ms |
| 20 ms batches, 500 ms blocks, 2 ms RTT | 15.3 / 23.6 ms | 264 / 517 / 523 ms |
| 20 ms batches, 500 ms blocks, 50 ms RTT | 63.2 / 71.6 ms | 351 / 595 / 616 ms |
| One notary offline, propose timeout 300 ms | 15.2 / 23.6 ms | 145 / 498 / 514 ms |
| One notary offline, propose timeout 500 ms | 15.3 / 23.6 ms | 171 / 684 / 695 ms |
| One notary offline, propose timeout 3 s | 15.2 / 23.6 ms | 2,490 / 3,184 / 3,195 ms |

The model omits Malachite's processing overheads, so it is optimistic next to the prototype's measured 200–300 ms p50 and 380–700 ms p99. The relative effects are what to take from it:
- 200 ms blocks beat 500 ms by about 150 ms p50.
- The batch interval adds about half its length.
- The propose timeout dominates tail latency whenever a notary is down. At Malachite's 3 s default, even the median exceeds 2 s, which supports setting it to about 300 ms.
