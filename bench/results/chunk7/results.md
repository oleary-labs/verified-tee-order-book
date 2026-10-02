# Chunk 7 results: commitments, snapshots and replicas

Oct 2, 2026. Recorded with the commit that adds this file.

**Machine:** Apple M4 (Mac16,10), 10 cores, 32 GB, macOS 26.5.2, Rust 1.97.1, release profile.

**Approach.** The new `td-node` crate's `Replica` is the TD pipeline as a sans-IO component:
1. Verify the block and its batches with the light client.
2. Pre-validate (real crypto, or a memo in simulation).
3. `apply`.
4. Commit into `state_root`.
5. Sign a `BlockCommitment`.

It also:
- keeps a snapshot image up to date from each block's change set;
- seals encrypted snapshots;
- recovers from the newest snapshot that verifies.

The `td-node` tests drive it with a certified chain of real HPKE and order-channel envelopes. The `sim` crate now runs three replicas of it alongside the chunk 6 sequencer and notaries. In the simulation, replicas:
- exchange signed commitments to detect divergence;
- write snapshots to shared storage that can corrupt them;
- restart from snapshots;
- answer a probe client through a router that fails over.

`vtob recovery-bench` measures snapshot and recovery costs at 100k to 10M live orders.

## Gates

| Gate | Result | Evidence |
| --- | --- | --- |
| Kill tests | **Pass** | 18 kills across the five named crash points: `td.apply` (mid-apply), `td.commit` (mid-hash), `snapshot.write` (torn write), `snapshot.sync` and `snapshot.rename`. Snapshots go to a file store (temp file, fsync, rename). Some late kills land while order channels are open. Every restart resumes from the newest snapshot, replays, and reproduces the reference commitments byte for byte. |
| Stale and corrupt snapshots | **Pass** | An old snapshot restores and replays forward correctly. Each of the following is refused, and recovery falls back to the next snapshot: a flipped bit, a truncated file, an empty file, a header spliced from another snapshot, a tampered commitment in the header, or a silently corrupted disk write. With every snapshot damaged, recovery starts from genesis. A wrong snapshot key, wrong chain, wrong blinding key, or a snapshot that doesn't match the trusted commitment is refused. At the state level, all 11 image mutations are refused: value, version, dropped, duplicated or extra leaf, trailing byte, channel keys, notary set, namespace, and so on. |
| Divergence injection | **Pass** | One replica rejects an input the others accept at one height. In `td-node`, the divergence is detected at exactly that height and nothing is signed past it. In simulation, all three replicas halt at that height, and none signs more than one block past it (commitments are still in flight). |
| Simulation | **Pass** | **10,000 seeded runs**: 375,649 decided heights, three replicas, all chunk 6 faults. 0–2 replica crash windows per run, each restart restoring from a snapshot. In a third of runs, up to 60% of snapshot writes are corrupted. No divergence, every replica caught up, no stale answer to a client. About 3 minutes on 10 cores. CI runs 2,000. |
| Serving rule | **Pass** | `td-node`: a restored replica refuses clients until it reaches the latest certified height, and a halted one always refuses. Simulation: a replica restored from a snapshot 5 blocks stale, while it is the only one up, doesn't answer until caught up. With the rule removed, this gate fails (it answers 6 blocks behind). |

### What the chunk changed or found

1. **The book's priority counter wasn't committed.** Each market's next time-priority number lived only in memory, so a snapshot couldn't be verified against `state_root`. A replica restored with the wrong value would have assigned different priorities, diverging at the next order. The market leaf now commits it. The global leaf now exists from the first block, so the set of leaves is a function of the state alone. The state golden was re-pinned.
2. **Snapshots are verified, not trusted.** A snapshot is the state in committed form: every leaf with the height it was last written at (the blinding version), plus the two secrets the tree doesn't commit to (channel keys, and the full notary set, of which only the hash is committed). Restore rebuilds the state from leaves alone and recomputes every blinded value hash and the root. It must match the commitment's `state_root`, and the rebuilt state must re-encode to exactly the committed leaves. Only the secrets rely on the AEAD alone.
3. **The image is maintained off the apply thread.** A snapshot image updated from each block's change set costs 4–15 ms per 20k-input block on a worker thread. `apply` never pauses to snapshot.
4. **A restarted replica must ask before it serves.** A replica restored from a stale snapshot believes it is caught up, because it has heard of no later block. It must learn the latest decided height from a notary before serving. This is now a requirement.
5. **Light client checkpoints.** The light client's state goes into snapshots. Its record of accepted block hashes (used to detect a second certificate for an old height) was unbounded; it now keeps 1,024 heights.
6. **Divergence is checked on results, not identity.** Replicas compare height, block, outcomes, state and market data. The code measurement and the commitment chain are left out, so replicas running different approved builds during a blue/green upgrade are still compared.
7. **Snapshot export slows `apply` at 10M live orders.** See measurements.
8. **Fuzzing found an overflow in restore.** CI's first run of the new `snapshot_restore` target found that lock amounts in a malformed image could overflow when summed per account, panicking a restarting replica. Restore now uses checked sums and refuses the image; a regression test covers it. A further 5 minutes of coverage-guided fuzzing locally (2.9M inputs) found nothing.

## Measurements

### Recovery and snapshots (`vtob recovery-bench`, 8 threads)

Each run has 8 markets with non-crossing books, and one account per 100 orders. Steady-state blocks hold 20,000 inputs, half cancels of the oldest orders and half new orders. That is 100k inputs/s at 200 ms blocks.

| Live orders | 100k | 1M | 3M | 10M |
| --- | --- | --- | --- | --- |
| State leaves | 105k | 1.05M | 3.15M | 10.5M |
| Snapshot size (76 B/leaf) | 7.9 MB | 79 MB | 238 MB | 793 MB |
| Export + seal | < 0.01 s | 0.05 s | 0.22 s | 2.1 s |
| Restore, before replay | **0.07 s** | **0.75 s** | **2.3 s** | **10.2 s** |
| – open (decrypt) | 0.01 | 0.05 | 0.16 | 1.05 |
| – rebuild tree (hash every leaf) | 0.02 | 0.27 | 0.83 | 3.07 |
| – rebuild state | 0.03 | 0.35 | 1.05 | 4.66 |
| – re-encode check | 0.01 | 0.07 | 0.24 | 1.35 |
| Replay, apply + commit per block | 30 ms | 56 ms | 67 ms | 103 ms |
| Replay rate | 33.6 blocks/s | 17.8 | 15.0 | 9.7 |
| Image upkeep per block (worker) | 3.6 ms | 7.1 ms | 7.9 ms | 14.8 ms |
| `apply` + commit while a snapshot seals | +2% | +3% (max 80 ms) | +0% (max 152 ms) | **+61% (max 696 ms)** |

Peak resident memory across the whole run was 8.8 GB, at 10M orders.

**Time to caught up.** Static replay overstates recovery, because new blocks keep arriving while a replica replays. The table below shows time to caught up with the snapshot N blocks old, while blocks of 20k inputs keep arriving every 200 ms.

| Live orders | N = 100 (20 s) | N = 300 (60 s) | N = 1,000 (200 s) |
| --- | --- | --- | --- |
| 100k | 3.6 s | 10.6 s | 35.0 s |
| 1M | **8.9 s** | **24.5 s** | 79.2 s |
| 3M | 13.5 s | 33.6 s | 103.9 s |
| 10M | 42.4 s | 85.1 s | 234.6 s |

- **The recovery budget (≤ 30 s at 1M live orders) is met for snapshots up to about 350 blocks (70 s) old under full load.** Snapshotting every 150 blocks (30 s) gives about 13 s worst case at 1M orders, for 79 MB written every 30 s.
- **Restoring the snapshot is the small part.** Under load, recovery is dominated by replay, and replay is bounded by serial `apply` plus commit. At 10M live orders a replica replays only about 2× faster than blocks arrive, so it catches up slowly. That argues for frequent snapshots at large books, and for profiling the commit, which costs 65 ms per block at 10M leaves.
- **Replay here excludes pre-validation**, because the bench's inputs are already validated. In a pipelined node, pre-validation of the next block runs in parallel with `apply`; a 20k channel-order block takes about 16 ms on 8 cores. So it doesn't lower the replay rate if cores are free.
- **Snapshot export slows `apply` at 10M orders.** The slowdown is concentrated in the roughly 2 seconds the snapshot takes. It is not CPU contention: sealing on 2 threads instead of 8 made it worse (+106%), because the export ran longer. Encoding the image straight into one buffer instead of 21 million small allocations cut it from +106% to +46–61%. What remains looks like memory bandwidth and cache pressure from walking several gigabytes of state on a laptop. Options, if it matters on production hardware:
  - incremental (delta) snapshots;
  - a persistent map with cheap clones;
  - pinning the snapshot worker away from the apply core.

### Failover (simulation)

When the serving replica goes down, clients see a **140 ms** gap: a 100 ms query timeout, a 10 ms reconnect (RA-TLS handshake and quote check), and probe granularity. These are modeled parameters, not measurements. Handoff needs no coordination: every replica that passes the serving rule is equivalent, and the router picks the first one.

## Not done in this chunk

- **The node is a library, not a networked process.** The replica is sans-IO and sequential: pre-validation of block h+1 waits for `apply(h)`. A process with real networking and the pipelined threads (pre-validation pool, apply thread, commit worker, snapshot worker) arrives with client sessions (chunk 8) and end-to-end performance (chunk 10). The key-context activation question (h+1 or h+2) is decided there; it is still open.
- **One CPU-hour of fuzzing.** The new `snapshot_restore` target (arbitrary sealed snapshots, arbitrary and mutated state images) gets CI's 2 minutes, like the others. A local smoke run was uninstrumented (no coverage), so it says little.
