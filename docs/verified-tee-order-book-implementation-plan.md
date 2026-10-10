# Verified TEE Order Book — Implementation Plan

Sep 30, 2026 · Paul O'Leary

## Purpose

This plan breaks the [design](verified-tee-order-book-design.md) into implementation chunks. Each chunk has a defined scope, tests, and validation criteria that must hold before the next chunk depends on it. The design's milestones (M1–M6) are still the outer checkpoints; the chunks here are finer-grained steps toward them.

The two things we most need to learn are **how fast** the system is, and **how it fails**. So the plan front-loads the harness that measures both, and every chunk reports numbers and passes robustness tests. Functionality alone is not done.

## Principles

- **Harness before features.** The workload generator, replay runner, benchmark harness and fault-injection tools come first. Every later chunk plugs into them.
- **Two kinds of criteria.**
  - **Gates** are pass/fail: correctness, determinism, and how the system behaves under failure. A chunk is not done until every gate passes.
  - **Measurements** are numbers the chunk must report against a provisional budget. Missing a budget doesn't fail the chunk. It triggers a decision: optimize, redesign, or revise the budget.
- **One workload corpus.** Every chunk runs the same seeded, versioned workloads, so numbers are comparable across chunks and over time.
- **Measure stages, not just totals.** Every stage of the pipeline is timestamped, so a regression can be traced to where it happened.
- **Outside the TEE first.** Chunks 0–8 run on ordinary machines behind the `Quote` and `KeyRelease` traits. TDX arrives in chunk 9, which lets us compare TDX against a non-TDX baseline directly.

## Chunk map

```mermaid
flowchart LR
  C0[0 Harness and workloads] --> C1[1 Types and encoding]
  C1 --> C2[2 Matching core]
  C1 --> C4[4 Merkle tree]
  C1 --> C5[5 Crypto ingress]
  C2 --> C3[3 State machine]
  C4 --> C3
  C5 --> C6[6 Ingress, ordering and availability]
  C3 --> C7[7 Commitments, snapshots, replicas]
  C6 --> C7
  C7 --> C8[8 Market data and sessions]
  C7 --> C9[9 TDX, attestation, KMS]
  C8 --> C85[8.5 Local devnet]
  C85 --> C10
  C8 --> C10[10 End-to-end performance and soak]
  C9 --> C10
  C10 --> C11[11 Upgrades]
  C10 --> C12[12 Malachite]
  C9 --> C13[13 Threshold custody]
```

Chunks 2, 4 and 5 can proceed in parallel once chunk 1 lands.

| Chunk | Design milestone |
| --- | --- |
| 0–4 | M1: Deterministic core |
| 5–6 | M2: Crypto and inputs |
| 7–8, 8.5 | M3: Commitments and replicas |
| 9 | M4: TDX on GCP |
| 10 | M5: Latency and load |
| 11–12 | M6: Malachite, plus upgrades |
| 13 | M7: Threshold custody (replaces the single KMS) |

## Provisional performance budgets

These are starting assumptions to check against, not commitments. Each one is revised once the owning chunk has real numbers.

| Stage | Provisional budget | Owning chunk | Why it matters |
| --- | --- | --- | --- |
| Matching (single market, one core) | ≥ 1M order operations/s | 2 | Should never be the bottleneck |
| `apply` excluding crypto and hashing | ≥ 500k txs/s | 3 | Serial critical path |
| Merkle update | ≤ 0.2 core at 100k leaf changes/s | 4 | Design estimate, about 2 µs per leaf |
| Decrypt and verify an envelope | Measured: 15k/s per core (per-order HPKE), 156k/s per core (order channel) | 5 | Bounds throughput only on the HPKE fallback path |
| Certificate verification | ≤ 1 ms per block with 100 notaries | 6 | Per-block fixed cost |
| Submit to receipt | ≤ one batch interval + 5 ms at p99 | 6 | The client's first ack |
| Submit to finality | Prototype: 200–300 ms p50, 380–700 ms p99 at a 200 ms block target | 6 | The headline latency, before the TD's share |
| Recovery from snapshot | ≤ 30 s at 1M live orders | 7 | Failover window |
| Order-to-ack, order-to-final | Report p50/p99/p99.9 | 10 | The headline number |

**Crypto, not matching, is the expected bottleneck.** Each envelope costs an X25519 decapsulation plus an Ed25519 verification, tens of microseconds together, while a match costs well under a microsecond. Because of this, chunk 5 splits processing into two stages:

1. A **parallel pre-validation stage**. It is stateless: decrypt, decode and verify the signature for every tx in a block, across cores.
2. The **serial `apply` stage**, which runs in block order.

Pre-validation results are indexed by position in the block, so the output is identical regardless of thread scheduling. Every replica pays this cost, so it bounds throughput for the whole system.

## Testing toolkit

| Technique | Used for | Tools |
| --- | --- | --- |
| Property tests | Book and state invariants | `proptest` |
| Differential tests | Book against a naive reference model | Custom `O(n)` reference book |
| Fuzzing | Decoders, envelope handling, `apply` on arbitrary blocks | `cargo-fuzz` (libFuzzer) |
| Golden vectors | Encoding, hashing, signatures, HPKE, Merkle roots | Checked-in fixtures |
| Replay equivalence | Determinism across runs, processes and builds | Replay runner (chunk 0) |
| Deterministic simulation | Sequencer, notaries, replicas and KMS under faults | `turmoil` or `madsim`, seeded |
| Chaos on real infrastructure | Kills, partitions and disk loss on GCP | Scripts plus the fault injector (chunk 0) |
| Soak | Leaks, drift and slow degradation | 24h+ runs (chunk 10) |
| Microbenchmarks | Per-component performance | `criterion`, with CI regression checks |
| End-to-end load | Latency and throughput | Open-loop generator, HDR histograms |

**Deterministic simulation testing** is the main robustness tool for the distributed parts. The sequencer, notaries, replicas, KMS and clients run in one process on a simulated network and clock, with seeded fault schedules: drops, delays, reordering, crashes and restarts. Any failure reproduces exactly from its seed. The approach follows FoundationDB and TigerBeetle.

## Definition of done (every chunk)

- All gates pass in CI.
- Measurements are recorded in `bench/results/<chunk>/` with machine type, commit, workload version and raw histograms.
- Microbenchmarks are wired into CI regression checks with an explicit noise threshold.
- New fuzz targets run for at least 1 CPU-hour with no findings. Their corpora are checked in.
- The design doc is updated for anything the chunk changed or learned.

---

## Chunk 0: Harness and workloads

**Goal.** Build the tools that every later chunk uses to measure and break the system.

**Status.** Built. Gates pass locally; the cross-machine determinism gate is confirmed once CI runs on Linux x86_64. Results are in [`bench/results/chunk0`](../bench/results/chunk0/results.md). The workload log holds abstract order intents (place, cancel, cancel-all, plus a fault marker) rather than wire types, which don't exist until chunk 1. An adapter in chunks 1 and 5 turns intents into signed, encrypted envelopes and realizes each fault.

**Build**

- **Workload generator.** Seeded and versioned; it emits canonical input logs. Profiles:
  - *Market maker*: quote churn, 90%+ cancel/replace.
  - *Taker flow*: market and IOC orders against resting depth.
  - *Mixed*: realistic proportions across many markets and accounts.
  - *Burst*: 10× the base rate for short windows.
  - *Pathological*: everything at one price level, very deep levels, CancelAll storms, one account generating most of the flow, maximum-size blocks.
  - *Adversarial*: invalid signatures, replays, stale nonces, undecryptable envelopes, mixed with valid flow.
- **Replay runner.** Feeds a log through any stage, records a per-height digest of every output, and diffs two runs, reporting the first divergent height.
- **Stage tracing.** Timestamps at ingress, block inclusion, finality, TD receipt, pre-validation, apply, ack, commitment and snapshot, with low enough overhead to leave on during benchmarks.
- **Load generator.** Open-loop, so it doesn't suffer from coordinated omission. It records HDR histograms.
- **Fault injector.** A trait-level hook for dropping, delaying or corrupting I/O and for crashing at named points. Used in simulation and on real machines.
- **CI.** Tests, fuzz smoke runs, and benchmark regression tracking.

**Gates**

- The same seed and workload version produce byte-identical logs on two machines.
- The replay runner detects a single injected bit flip at the correct height.
- The load generator reproduces a target arrival rate within 1% for 10 minutes, and records latencies correctly under a deliberate stall (the coordinated-omission check).

**Measurements**

- Tracing overhead per event, and harness throughput ceilings, so that later results aren't limited by the tooling.

## Chunk 1: Types and canonical encoding

**Goal.** Freeze the wire formats and hashing that every other crate depends on.

**Status.** Built; gates pass. The protocol hash (SHA-256 or BLAKE3) is still open, pending x86 spike numbers. Results are in [`bench/results/chunk1`](../bench/results/chunk1/results.md).

**Build**

- `types`: `Order`, `SignedOrder`, `Envelope`, `Block`, `CommitCertificate`, `FinalizedBlock`, `BlockCommitment`, and the `Tx` variants, including account registration, withdrawals and market config (from the review notes).
- Canonical borsh encoding. Decoding rejects trailing bytes and non-canonical input.
- Domain-separated hashing helpers, behind one swappable protocol-hash alias.
- **Workload adapter:** chunk 0 intents to plaintext `Order`s plus genesis transactions, so chunks 2 and 3 run the shared corpus. Crypto-dependent faults are carried forward for chunk 5.
- **Hash spike:** SHA-256 vs BLAKE3 on our shapes (64-byte nodes, ~113-byte leaves, 60k- and 1M-leaf roots), locally and on CI's x86 runner.

**Gates**

- Golden vectors for every type: encode, decode and hash, under both protocol hashes.
- Byte sizes match the design: 151 bytes per per-order HPKE tx (184 since chunk 13's P-256 KEM), 113 per channel tx, 100 for a padded `SignedOrder`, 142 per batch header.
- Round-trip property test: `decode(encode(x)) == x`, and every successful decode re-encodes to the same bytes.
- Decoder fuzzing: no panics, and no input accepted that doesn't re-encode identically.

**Measurements**

- Encode and decode throughput per type, and encoded sizes, which feed the envelope size class.

## Chunk 2: Matching core

**Goal.** A single-threaded price-time book, correct and fast enough never to be the bottleneck.

**Status.** Built; gates pass. 5–17M operations/s on one core across workload profiles, against a budget of 1M. Results are in [`bench/results/chunk2`](../bench/results/chunk2/results.md).

**Build**

- A `BTreeMap` of price levels per side, with a FIFO over a slab arena at each level. The order index uses a deterministic hasher.
- Limit, Market (with a protection limit), IOC, PostOnly, Cancel and CancelAll. Self-trade prevention by cancelling the taker. Integer tick, lot and fee arithmetic.

**Gates**

- **Differential test.** Across millions of generated operations, every fill and every book state matches a naive reference book.
- **Invariants.** The book is never crossed after an operation. Quantity is conserved: filled plus resting plus cancelled equals submitted. Priority holds: no later order at the same price fills before an earlier one. Fees never credit more than they debit.
- **Pathological workloads.** These finish with bounded memory and no quadratic behavior, confirmed by a scaling test at 10×, 100× and 1000× level depth.

**Measurements**

- Operations/s per order type on a single core; latency distribution per operation, including p99.9, since deep sweeps are the tail.
- Memory per resting order; cancel cost at deep levels.

## Chunk 3: State machine

**Goal.** A pure `apply(state, FinalizedBlock)` with balances, nonces and deterministic rejections, which produces a per-block change set.

**Status.** Built; gates pass. `apply` runs at 0.75–1.4M inputs/s without crypto or hashing, against a budget of 500k. It consumes pre-validated inputs; until chunk 5, a mock pre-validator in `adapter` turns workload orders into inputs. Results are in [`bench/results/chunk3`](../bench/results/chunk3/results.md).

**Build**

- `state` crate: accounts, balances, locked amounts, a nonce window, market config, and a mock light client.
- Recorded rejections for every reason code.
- Change-set output: the final value of every key touched in the block, handed to the Merkle worker in chunk 4.

**Gates**

- **Replay determinism.** A 1M-order mixed workload replayed twice in one process, in two processes, and in two builds (debug and release) gives identical per-height output digests.
- **Invariants.** Balances are conserved across all accounts, including fees. Nonces never go backwards. Every tx produces exactly one recorded outcome.
- **Determinism lint.** A CI check fails the build on `HashMap` with `RandomState`, floats, `SystemTime`, `Instant` or `rand` inside `state`, `book` or `merkle`.
- **Fuzzing.** Arbitrary well-formed blocks never panic `apply`.

**Measurements**

- `apply` throughput excluding crypto and hashing.
- Change-set size per block for each workload profile, which feeds the Merkle budget.

## Chunk 4: Merkle tree

**Goal.** An incremental, history-independent sparse Merkle tree that stays within the hashing budget.

**Status.** Built; gates pass. 0.05 of a core at 100k leaf changes/s, against a budget of 0.2; 156 bytes per leaf. Results are in [`bench/results/chunk4`](../bench/results/chunk4/results.md).

**Build**

- `merkle` crate: a binary sparse Merkle tree with path compression and domain-separated SHA-256. It supports batch updates from change sets, bulk build from sorted leaves, and inclusion and non-inclusion proofs.
- Leaf blinding with a PRF over a test `blinding_key`.
- A commit worker that consumes change sets in height order, pipelined behind `apply`.

**Gates**

- **History independence.** Random update sequences that reach the same final state give the same root, including one maintained incrementally against one bulk-built from the final leaves.
- **Proofs.** Every inclusion proof verifies; proofs for absent keys verify as non-inclusion; proofs against a stale root fail.
- **Blinding.** Leaves with the same value at different keys or versions hash differently.
- **Golden roots** for fixed leaf sets.

**Measurements**

- Update cost per changed leaf, at 10k, 100k and 1M leaves in the tree.
- CPU fraction at 10k, 100k and 1M leaf changes/s, against the 0.2-core budget.
- Bulk-build time at 1M and 10M leaves; memory per leaf.
- Pipeline lag between `apply` finishing a block and its root being ready, at peak workload.
- **Decision point:** if the budget is missed, evaluate the K-block `state_root` knob in the design, or a 16-ary tree.

## Chunk 5: Crypto ingress

**Goal.** Envelope decryption and order verification at the throughput the system needs, with every failure recorded.

**Status.** Built; gates pass. Pre-validation runs at 15k per-order HPKE envelopes/s per core and 156k channel orders/s per core, reaching 697k/s for channel orders on 10 threads. Results are in [`bench/results/chunk5`](../bench/results/chunk5/results.md).

**Build**

- `crypto` crate: HPKE (X25519, HKDF-SHA256, ChaCha20-Poly1305; the KEM became P-256 in chunk 13) with the envelope header in the AAD, and Ed25519 using ZIP-215 via `ed25519-consensus`.
- The parallel pre-validation stage: a thread pool whose results are indexed by position in the block and consumed in order by `apply`.
- A client SDK for encrypting and signing orders.

**Gates**

- **Adversarial workload.** Every tampered, replayed, expired, wrong-epoch and undecryptable input yields the expected rejection code at the expected position.
- **Parallel equals serial.** Pre-validation with 1, 2, 8 and 32 threads produces identical outputs.
- **Test vectors.** HPKE vectors from RFC 9180 and ZIP-215 vectors pass; signatures that single and batch verification disagree on are handled identically everywhere.
- **Fuzzing.** Arbitrary envelope bytes never panic and always produce a recorded rejection.

**Measurements**

- Decrypt and verify throughput per core, and how it scales from 1 to N cores.
- Ed25519 batch verification speed-up at the expected batch sizes.
- **Decision point:** the throughput ceiling for the whole system at a given core count. This number sets the targets for chunk 10.

## Chunk 6: Ingress, ordering and data availability

**Goal.** The ingress and ordering design from the design doc, end to end with a notary set of one: a sequencer that pushes signed batches and issues receipts; a notary that persists batches, enforces the availability and inclusion rules and finalizes blocks of batch references; and a TD-side light client that treats the output exactly like Malachite's. The Malachite prototype's batch-design measurements (see the design doc) are the reference these are compared against.

**Status.** Built; gates pass, including 10,000 seeded runs with random faults (375,660 decided heights, no TD divergence, nothing unavailable finalized, every transaction delivered). Consensus is modeled in the simulator, not run; Malachite arrives in chunk 12. Latency figures are modeled; CPU costs are measured. Results are in [`bench/results/chunk6`](../bench/results/chunk6/results.md).

**Build**

- `types`: blocks carry 42-byte `BatchRef`s (producer, `seq`, batch ID) instead of full headers; signed headers travel with batch data. Size gates updated.
- `sequencer`: ingress API with stateless checks, connection authentication and per-channel rate limits, optional header blinding; batches cut every 20 ms or at 5,000 transactions; signing and hash chaining; a durable batch log; push to every notary; fetch by hash; and receipts (signed header plus Merkle path).
- `notary`:
  - A persistent batch store with a configurable hot-window retention and an archive hook.
  - Asynchronous fetch of missing batches by hash, from peers as well as the sequencer.
  - A direct-submission endpoint that acts as a batch producer.
  - The availability check before voting.
  - The honest-proposer inclusion rule: include every available batch, in chain order.
  - Deterministic order within a block, block production, and a configurable propose timeout.
- The availability and inclusion rules as pure functions of a notary's local view, so the simulation can run them with 4–7 simulated notaries before Malachite arrives in chunk 12.
- `lightclient`: height and hash-chain checks, commit-certificate verification over a pinned notary set, `NotarySetChange` with an explicit activation delay, and batch verification (reference ID, producer signature, chain link, `data_root`).
- TD side: fetch batch data from notaries and verify it against references; pre-validate batches as they arrive; discard invalid blocks and keep waiting; halt only on proof of equivocation.

**Gates**

- **Invalid blocks.** A bad signature, insufficient voting power, the wrong `prev_hash`, a height gap, or a non-monotonic time: each is discarded without advancing state, and the TD resumes when a valid block arrives.
- **Invalid batches.** A bad producer signature, a broken chain link, a `seq` gap, a reference whose ID doesn't match the header, or data that doesn't match `data_root`: notaries and TDs reject the batch, and no finalized block ever references it.
- **Availability.** A notary never votes for a proposal referencing a batch it doesn't hold. In simulation, no finalized block ever references data that no honest notary holds, and a TD never stalls on missing data while one honest holder is reachable.
- **Durability.** A notary offline for longer than the sequencer's buffer recovers every batch it missed from its peers. A TD restored from a snapshot replays to the tip using only data held by notaries.
- **Forced inclusion.** In simulation, a sequencer that drops one client's envelopes, and proposers that omit available batches on their own heights, each fail to censor. Every envelope submitted to an honest notary is finalized within f + 1 heights of reaching honest notaries.
- **Offline proposer.** In simulation, a height whose proposer is offline completes within the propose timeout plus one round.
- **Receipts.** Every receipted envelope is finalized at its receipted position. A sequencer injected to drop or move a receipted envelope produces verifiable evidence.
- **Equivocation.** A sequencer that signs two batches with the same `seq` is detected, the evidence is published, and notaries stop accepting its batches. Two valid certificates for one height halt the TD with evidence recorded.
- **Crash recovery.** Receipts are issued only after a batch is durable. Killing the sequencer or the notary at every named crash point loses no receipted envelope and no finalized block, and never produces two batches with one `seq` or two blocks at one height.
- **Degraded mode.** With the sequencer down, clients fall back to notary endpoints and blocks keep finalizing.
- **Simulation.** Across 10k seeded runs with drops, delays, reordering and crashes among the sequencer, notaries and two TDs, every TD applies the same block sequence.

**Measurements**

- Submit-to-receipt latency (p50/p99) at batch intervals of 10, 20 and 50 ms.
- Submit-to-finality and batch-arrival-to-finality latency (p50/p99/p99.9) at the 200 ms block target, with 500 ms as a reference. Compare against the prototype's 200–300 ms p50 and 380–700 ms p99.
- TD fetch from notaries, and batch arrival to pre-validated in the TD.
- p99 with an offline proposer at propose timeouts of 300 ms, 500 ms and 3 s.
- Sequencer throughput per core and egress per notary; notary storage growth and the cost of retention churn.
- Certificate verification time for notary sets of 1, 4, 16 and 100.
- **Decision points:** the propose timeout, the retention window, and whether availability certificates (via vote extensions) are needed for a tighter inclusion bound.

## Chunk 7: Commitments, snapshots and replicas

**Goal.** Replicas that agree, survive restarts, and catch divergence at the height where it happens.

**Status.** Built; gates pass, including 10,000 seeded simulation runs with three replicas restarting from snapshots (some corrupted). The replica (`td-node`) is a sans-IO library run by tests and the simulator; a networked, pipelined process arrives with chunks 8 and 10. Restore takes 0.75 s at 1M live orders; under full load, a replica whose snapshot is 150 blocks old is caught up in about 13 s. At 10M live orders, writing a snapshot slows `apply` by about half while it runs. Results are in [`bench/results/chunk7`](../bench/results/chunk7/results.md).

**Build**

- `td-node` running outside TDX: the stream-in, pre-validate, apply, commit and sign pipeline, with signed `BlockCommitment`s.
- Encrypted snapshots every N blocks, restore plus replay, and a rule that the TD serves clients only once it has caught up.
- Two or more replicas, a divergence checker, and failover of the serving role.

**Gates**

- **Kill tests.** Killing a replica at every named crash point (mid-apply, mid-hash, mid-snapshot-write), then restoring, reproduces identical commitments.
- **Stale and corrupt snapshots.** An old snapshot restores and replays forward correctly. A corrupted or truncated snapshot is rejected, and the TD falls back to an older snapshot or to genesis.
- **Divergence injection.** A deliberate nondeterminism bug in one replica is detected at the first divergent height, and signing stops.
- **Simulation.** Across 10k seeded runs with crashes, restarts and network faults across the sequencer, the notary and three replicas, there is no divergence and every replica eventually catches up.
- **Serving rule.** A replica restored from a stale snapshot refuses client queries until it reaches the latest certified height.

**Measurements**

- Recovery time (snapshot load, tree rebuild, replay) at 100k, 1M and 10M live orders, for several values of N.
- Snapshot size, and how much snapshot writes slow `apply`, at peak workload.
- Failover time for the serving role, as seen by a client.

## Chunk 8: Market data and client sessions

**Goal.** A public feed that can be verified, and private per-account sessions.

**Status.** Built; gates pass. `apply` produces the feed message and its hash is committed. Clients rebuild the TD's depth exactly, and catch tampering, gaps and relay history loss. No identifier appears in the feed. Sessions run over TLS 1.3 with a mock quote and connection-bound account authentication. The leakage study shows full L2 exposes 90% of orders in thin markets; top 5 levels with bucketed quantities published every second brings that under 6%. Results are in [`bench/results/chunk8`](../bench/results/chunk8/results.md).

**Build**

- A market-data message produced by `apply` (L2 deltas, trades, and a full image every M blocks), with its hash in `BlockCommitment`.
- `feed` relay: fan-out, history, gap fill.
- Per-account sessions over TLS with a mock attestation (real RA-TLS arrives in chunk 9): open orders, balances, fills.

**Gates**

- **Feed consistency.** Feed hashes match across replicas at every height. A client rebuilding the book from a full image plus deltas matches the TD's L2 view exactly.
- **Tamper detection.** A relay that alters a message is caught by checking against commitments.
- **Gap handling.** A subscriber that misses heights detects the gap and recovers from the relay.
- **Privacy.** No per-account or L3 data appears in the feed. This is checked by scanning feed output for identifiers from the workload.

**Measurements**

- Feed size per block for each workload; relay fan-out capacity; latency from block to subscriber.
- A leakage study on thin markets: how often an L2 change reveals a single order, under each mitigation (top N levels, bucketing, every k blocks).

## Chunk 8.5: Local devnet

**Goal.** The whole system running locally as real processes over real sockets, under load and under failure, with a UI to watch and drive it. It pulls forward the networked TD process that chunk 10 needs, and becomes chunk 10's harness.

**Status.** Built; gates pass. `vtob-devnet up` runs the sequencer, 4 notaries, 3 TDs and a relay as separate processes, with a gateway, bots and a web UI. Under bot load, receipts take 18 ms p50 and finality 113–121 ms p50 on localhost, flat from 500 to 5,000 orders/s. SIGKILLing each role in turn loses no receipted order, and every role recovers within a second. Results are in [`bench/results/chunk8.5`](../bench/results/chunk8.5/results.md).

**Build**

- `devnet` crate, one binary (`vtob-devnet`) with two modes:
  - `node --role <sequencer|notary|td|relay>`: one role per process. A length-prefixed borsh transport over TCP, a real clock, and the same sans-IO components the simulator runs.
  - `up`: a launcher that starts every role as a child process (sequencer, 4 notaries, 3 TDs, a feed relay), and hosts the gateway, the UI and trading bots.
- **Devnet consensus:** the simulator's simplified round protocol (rotating proposer, availability check before voting, decide at more than two-thirds of votes, propose timeout), run across 4 notary processes. It is **not BFT-safe under asynchrony**; Malachite replaces it in chunk 12. Notaries persist batches and finalized blocks, and fetch from each other.
- **TD process:** a replica with snapshots to disk, recovery on start, commitment exchange and divergence halt, a feed publisher, and a session server.
- **Dev keys and genesis** from a seed: a mock KMS (static epoch, blinding and snapshot keys), funded dev accounts, markets.
- **Gateway** (in the launcher), custodial for the demo:
  - verifies the feed and rebuilds books;
  - holds dev account keys, submits orders, and proxies sessions;
  - serves a single-page UI over HTTP with server-sent events.
- **UI:**
  - depth ladder and trades per market;
  - order entry and cancel;
  - balances, open orders and fills;
  - node status (heights, commitments, snapshots, serving replica);
  - bot rate control, and kill/restart for any process.
- Bots: market makers and takers around a moving mid, at a configurable rate. Orders are per-order HPKE envelopes; order channels in the devnet come later.

**Gates**

- **Up.** One command starts the network; an order placed through the gateway finalizes, fills, and shows in the feed and the account's session.
- **Agreement under load.** Bots at a sustained rate for several minutes: all TDs sign identical results at every height, and the gateway verifies every feed frame.
- **Kill tests on real processes.** SIGKILL the sequencer, a notary, the serving TD, and the relay, one at a time and during load. Each time, blocks keep finalizing (or resume once the process restarts), every receipted order is finalized, restarted TDs recover from snapshots and catch up, and clients fail over.

**Measurements**

- On localhost under bot load: submit-to-receipt, submit-to-finality and submit-to-fill-visible latency (p50/p99).
- CPU and memory per role.
- Recovery time of each role after a kill.

## Chunk 9: TDX, attestation and KMS

**Goal.** The same `td-node` running inside GCP TDX, receiving keys only when attested.

**Status.** Built; gates pass on GCP. TDs run a locked, reproducible image (Ubuntu 26.04, a UKI booted directly, a dm-verity root, no shells or SSH), built bit-identically on two VMs. A TD's firmware configuration and image are approved only after its event log checks out against the build. The policy accepts Google-endorsed firmware and checks Intel's latest TCB evaluation, with a dated exception for GCP hosts not yet patched to it. Boot to serving is 11.6 s after a restart. TDX costs under 5% on every stage's throughput, but adds about 25 µs to each round trip. Results are in [`bench/results/chunk9`](../bench/results/chunk9/results.md).

**Build**

- A reproducible guest image, with expected MRTD and RTMR values published per build.
- `attest`: configfs-tsm quotes with the output and TLS keys bound in REPORTDATA.
- `kms`: `dcap-qvl` verification, a policy file, and release of the epoch, snapshot and blinding keys.
- Real RA-TLS, including quote verification in the client SDK.

**Gates**

- **Reproducibility.** Two independent builds produce identical measurements, and they match the quote of the running TD.
- **Negative policy tests.** The KMS refuses keys to:
  - a modified binary,
  - a TD with DEBUG enabled,
  - a quote whose TCB status is outside policy,
  - a REPORTDATA mismatch,
  - a replayed quote nonce.
- **Restart in TDX.** Killing a TDX replica and restoring it reproduces identical commitments.
- **Clients.** A client refuses to connect to a TD whose quote fails policy.

**Measurements**

- Boot-to-serving time: boot, attestation, key release, restore and catch-up.
- TDX overhead compared with a non-TDX VM of the same machine type, for each stage from chunks 2–8. TDX-specific costs to watch: memory encryption, and bounce buffering on disk and network I/O.

## Chunk 10: End-to-end performance and soak

**Goal.** The headline numbers, and evidence that they hold up over time and under failures.

**Build**

- The full GCP deployment: a sequencer, notaries, three TDX replicas in two or more zones, the KMS, a relay, and load generators in the same region.
- A matching non-TDX baseline deployment.
- A dashboard that breaks latency down by stage.

**Gates**

- **Soak.** 24 hours under a mixed workload at 70% of measured peak, with no divergence, no memory growth beyond the steady state, and no increase in p99 latency.
- **Chaos during the soak.** Replica kills, sequencer and notary restarts, a zone-level network partition between replicas, and a KMS outage during a replica restart. Every failure is followed by recovery with no divergence. During the KMS outage, the restarting replica waits for keys and never serves.
- **Forced host maintenance.** A GCP maintenance event on a serving replica fails over without the client losing any fills.

**Measurements**

- Order-to-ack and order-to-final latency at p50, p99 and p99.9, across a sweep of offered load up to saturation. Reported for TDX and for the non-TDX baseline.
- Maximum sustainable throughput, and which stage saturates first.
- Latency for each workload profile, especially burst and market maker.
- **Decision point:** set real performance targets from these numbers to replace the provisional budgets.

## Chunk 11: Upgrades

**Goal.** Code upgrades with no gap in commitments.

**Build**

- A switch height announced in a finalized block. Shadow-mode boot of the new measurement. KMS policy that releases the snapshot and blinding keys to approved successor measurements.
- A deterministic state migration applied at the switch height (tested with a deliberate format change).

**Gates**

- A blue/green switch under load: no gap in commitments, and no client-visible errors beyond reconnecting.
- A historical replay across the switch, using each version for its own height range, reproduces every commitment.
- The new measurement cannot get keys before policy approves it. The old measurement stops signing after the switch height.

**Measurements**

- Switchover latency spike, and time spent in shadow mode catching up.

## Chunk 12: Malachite

**Goal.** Replace the single notary with a real notary set, without changing `state` or `book`.

**Build**

- A small Malachite notary set producing the same `FinalizedBlock` type. `lightclient` reuses Malachite's certificate verification.

**Gates**

- There is no diff to `state`, `book` or `merkle`.
- The availability and inclusion rules from chunk 6 hold with real Malachite: its validity check rejects values whose batches aren't local, and batch acks travel on vote extensions or a separate channel.
- Notary-set rotation is verified by the TD across several changes.
- Simulation and chaos: replicas stay consistent when notaries crash or partition, as long as more than two-thirds of voting power is up.

**Measurements**

- Latency from ingress to finality at 4 and 7 notaries, compared with a single notary. The change in end-to-end latency from chunk 10.

## Chunk 13: Threshold custody

**Goal.** Replace the single KMS with a custody set: custodians in TEEs that generate a fresh key per epoch by DKG, agree on it through the announcement chain, and release shares only to attested TDs. Design: [KMS node design](research-kms-node-design.md) and the [custody doc](verified-tee-order-book-custody.md).

**Status.** In progress (`crates/kms-node`, `contracts/`, `crates/devnet`). Built:

- the epoch state machine and FROST DKG with complaints and reruns ([step 1](../bench/results/kms-step1/results.md));
- the ECDSA identity, re-keyed on restart with an operator ticket and an attestation, and emergency epochs ([step 2](../bench/results/kms-step2/results.md));
- the announcement chain and registry checkpoints ([chain](../bench/results/kms-chain/results.md)).
- in the local devnet: four custodians, release to TDs with operator tickets, P-256 client envelopes, links in blocks, a key schedule every replica derives from them, and epochs rolling over ([step 3a](../bench/results/kms-step3a/results.md)).

**Build** (remaining, in order)

- On GCP TDX (step 3b): custodians and TDs with real quotes. The local devnet already runs four custodians, release, t-of-n output-key registration, links in blocks, a key schedule in state and epoch rollover ([step 3a](../bench/results/kms-step3a/results.md)).
- Snapshot and blinding keys derived per epoch, with re-blinding at a deterministic boundary height and snapshots per epoch (deferred from 3a; the devnet keeps them fixed).
- TD operator slots (a release needs a listed operator's ticket for the TD's output key), and accepted providers in the policy, starting with GCP host provenance.
- Sequencing DKG round-1 packages through the notaries (links already are).
- The `kms-node` binary: TLS between custodians, registry reads with peer-agreed headers and storage proofs, the policy in the registry contract.
- A locked custodian TEE image, reusing `deploy/image`.
- The client SDK's chain verifier, with the freshness rule and the grace window.
- Retention and replay: resharing retired epochs to t_hist, and published replay authorizations.

**Gates**

- **Simulation** (passing): every epoch gets a key that t holders reconstruct; honest custodians agree; faulty members are excluded or tolerated; restarts re-key; unauthorized re-keys stay out; a fleet-wide upgrade crosses into an emergency epoch; every link verifies from the genesis pin.
- **Simulation soak:** thousands of epochs of random faults, restarts, upgrades and emergencies.
- **Custodian soak testnet:** seven production custodians on Sepolia for about four days with compressed epochs, driven by a harness that plays TDs, clients and notaries and runs a chaos schedule. No safety violations; every epoch ready or extended by the rules; recovery from each chaos event within a set number of epochs.
- **Devnet:** TDs boot and serve from released shares; a TD failing policy gets nothing; a TD without a valid operator ticket gets nothing; replicas accept outputs only from t-registered keys.

**Measurements**

- DKG cost per custodian against n (step 1: about 1 s at n = 100).
- Release latency at TD boot, against the single KMS today.
- Checkpoint gas (about 24k per ECDSA signer now) and re-key gas with a real quote.
- Over the soak: readiness time per epoch, reruns, memory.

---

## Open questions for the plan

- [x] Simulation framework: a custom discrete-event simulator (`sim` crate) over sans-IO components. `turmoil` and `madsim` are built around tokio; a custom one stays fully deterministic and replays any failure from its seed.
- [ ] Machine types for benchmarks: pin one C3 size for all comparisons.
- [ ] Workload realism: is there real order flow (anonymized) we can model the profiles on?
- [ ] Where benchmark results live over time: files in the repo, or a small time-series store.
