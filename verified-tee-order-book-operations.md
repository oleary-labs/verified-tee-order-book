# Verified TEE Order Book — Operations

How the system is deployed, sized and run. The [design doc](verified-tee-order-book-design.md) explains what the system is and why it is correct; this doc holds the numbers and procedures an operator needs, and links back for the reasoning. Figures marked *measured* come from the benchmarks in [`bench/results/`](bench/results/); everything else is an estimate to be replaced as measurements arrive.

Status: started during the chunk 6 operational review. Sections marked **TBD** are placeholders for topics still to discuss.

## Topology

One deployment runs every market on shared infrastructure:

| Component | Count | Role | Holds secrets? |
| --- | --- | --- | --- |
| Sequencer | 1 (more instances later, see design doc open questions) | Admits transactions, cuts signed batches every 20 ms, issues receipts, pushes batches to notaries | Its batch-signing key |
| Notaries | 4 for the PoC; 7 is the next measured size | Malachite BFT over batch references; store batches; serve them to TDs and peers; accept direct submissions for forced inclusion | Notary signing keys |
| TD replicas | 2 or more, in different zones | Pre-validate, `apply`, commit state, sign `BlockCommitment`s; one serves client sessions, the others verify | Epoch, snapshot and blinding keys (from the KMS); output and TLS keys (generated at boot) |
| KMS | 1 for the PoC; an attestor quorum later | Verifies TD quotes and releases keys by policy | Every epoch key |
| Market-data relays | Any number, untrusted | Fan out the verifiable public feed | None |
| Object storage | 1 bucket or equivalent | Archived batches and encrypted snapshots | None (contents are encrypted or public) |

**Many markets, one stack.** Markets do not get their own sequencer, notaries or TDs. Every market's orders flow through the same batches, the same block stream and the same `apply`, because balances, nonces, channels and (later) margin are shared across markets: one totally ordered log is what lets a single account trade several markets against one balance. A market is a row of configuration in the state tree (`MarketConfig`), not a deployment. The cost is that every component's load is the sum over all markets; see Capacity.

## Capacity

**Where the limits are** (details in the design doc, Throughput limits):

- Consensus cost scales with blocks per second, not transactions: a proposal carries 42-byte batch references. The block-time target (200 ms) sets the consensus load.
- The ordering layer's first limit is **sequencer egress**: every batch goes to every notary. With 113-byte channel envelopes, 1 Gbps supports about 276k tx/s with 4 notaries and 158k with 7. Production NICs (10 Gbps or more) move this past 1M tx/s.
- The **system ceiling is the TD's serial `apply`**: one thread for all markets, 0.75–1.4M inputs/s *measured*, so roughly 1M tx/s. Adding markets does not add `apply` threads.
- The Malachite prototype's 110–150k tx/s figures were test-rig limits (the old full-transaction design, then a shared laptop CPU), not protocol limits.

**Per-transaction costs** (*measured*, one Apple M4 core; x86 CI is about 2× slower for crypto):

| Where | Work | Throughput per core |
| --- | --- | --- |
| Sequencer | Admission, batching, signing, data root, receipts | 1.7M tx/s |
| Notary | Header signature, data root recomputation | About 4M tx/s |
| Notary | Certificate verification | 0.99 ms per certificate at 100 notaries |
| TD pre-validation | Channel order (AEAD + Ed25519 batch verify) | 156k tx/s |
| TD pre-validation | Per-order HPKE fallback | 15k tx/s |
| TD `apply` | Stateful checks and matching | 0.75–1.4M inputs/s (single thread) |
| TD Merkle commit | Per changed leaf, own thread | About 0.3 of a core at 1M changes/s |

## Sizing

Starting points per role, at a target of 100k tx/s (95% channel orders). Replace with measured figures from real hardware.

| Role | CPU | Network | Disk |
| --- | --- | --- | --- |
| Sequencer | 2–4 cores (one producer thread plus networking) | Egress about 90 Mbps × notary count | Durable batch log, fsync per batch: low-latency persistent disk |
| Notary | 2–4 cores | About 90 Mbps in, plus serving TD replicas and peers | About 11 MB/s written; about 1 TB/day; a 24–72 hour hot window is 1–3 TB |
| TD replica | 2 for `apply` and commit, plus 1 pre-validation core per ~150k tx/s (x86: per ~75k) | About 90 Mbps in | Snapshots only, written to object storage |
| Object storage | — | — | About 1 TB/day per copy of the archive |

TD replicas run on GCP confidential VMs with Intel TDX (C3 family). Confirm zone availability before choosing regions. TDX VMs cannot be live-migrated, so host maintenance restarts them; see Restarts.

## Latency budget

Modeled in the chunk 6 simulator at a 200 ms block target, from client submission to finality: about 109 ms p50 and 216 ms p99 with all notaries up. The prototype measured 200–300 ms p50 submission-to-decision at the same target.

| Stage | Typical |
| --- | --- |
| Wait for the batch cut | Half the batch interval (10 ms at 20 ms batches) |
| Sequencer durable log | One fsync (about 4 ms on macOS; measure on deployment disks) |
| Wait for the next proposal | Half the block interval |
| Consensus | About 1.5 round trips between notaries |
| TD `apply` of a block | About 20–40 ms for 30k transactions; pre-validation overlaps batch arrival |

The latency drivers an operator controls are notary placement (round-trip time), the propose timeout, and disk fsync latency at the sequencer.

**Failure cost.** With one of four notaries offline, its turns as proposer stall until the propose timeout. Modeled: a 300 ms timeout gives 145 ms p50 and 498 ms p99; Malachite's 3 s default gives about 2.5 s p50. Set the propose timeout to about 300 ms.

## Markets

**TBD:** listing and delisting procedure, expected market count, per-market parameter guidance.

What exists today:

- A market is created by an `AdminTx` carrying a `MarketConfig`: base and quote assets, tick size, lot size, maker and taker fees (maker may be negative, a rebate), and status. Admin transactions are signed by the admin key pinned at genesis and carry a strictly increasing `seq`.
- A config is immutable after creation except for its status, because existing locks depend on its sizes and fees. Changing tick, lot or fees means a new market ID.
- Status is `Active`, `CancelOnly` (cancels only) or `Halted` (nothing).
- `MarketId` is a `u16`, so at most 65,536 markets per deployment.
- Disclosure policy for public market data is configurable per market (top N levels, quantity bucketing, publishing every k blocks).

Open:

- **Delisting with resting orders.** `CancelOnly` lets owners cancel, but there is no admin action that cancels remaining orders and releases their locks. A delisted market's leftover orders would hold funds indefinitely.
- **Per-market load.** All markets share `apply`; one very busy market slows every other. Whether per-market rate limits are needed at the sequencer is open.

## Restarts and upgrades

Procedures are in the design doc (Persistence, restarts and upgrades; Replicas, replay and recovery). Operator summary:

- **TD restart** (maintenance or crash): move the serving role to a caught-up replica, let clients reconnect and re-attest, then the restarted TD attests, receives keys, restores the latest snapshot, replays to the head, and rejoins as a verifier. Recovery time is snapshot load plus tree rebuild plus replay of up to N blocks; to be measured in chunk 7.
- **Code upgrade** (blue/green): announce the new measurement and a switch height H in a finalized block; boot new TDs early in shadow mode; they take over signing at H.
- **Notary restart:** a notary that was down catches up by fetching missing batches from peers, falling back to the archive. It cannot vote on a block until it holds every referenced batch.
- **Sequencer restart:** recovers its sequence number and chain head from its durable log. Receipts are only issued for logged batches, so none are lost.

**TBD:** snapshot interval N, KMS availability requirements, key rotation cadence, notary-set changes.

## Monitoring

**TBD**, to be filled in with chunk 7. Candidate signals:

- Sequencer: batch cut lag, log fsync latency, admission rejections by reason, egress utilization.
- Notaries: rounds that needed a propose timeout, batch fetches on miss, hot-window disk usage, decision latency.
- TD replicas: pre-validation backlog, `apply` time per block, commit lag, height behind the head, commitment mismatches between replicas (page immediately: halt signing).
- End to end: submission-to-finality p50 and p99, from client-side probes.

## Failure runbooks

**TBD.** To cover: sequencer down (clients fall back to direct submission to notaries), notary down or withholding data, TD replica divergence, KMS unavailable during a restart, Intel TCB status downgrade.

## Data retention

- **Notaries:** 24–72 hour hot window (proposed), longer than the TD snapshot interval so any replica can restore and replay from notaries.
- **Archive:** older batches in object storage, addressed by content hash; finalized blocks make them self-verifying. About 1 TB/day at 100k tx/s; encrypted data doesn't compress.
- **Snapshots:** encrypted, in object storage. Retention **TBD** (at least the hot window).
