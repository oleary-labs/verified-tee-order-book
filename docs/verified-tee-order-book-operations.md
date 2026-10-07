# Verified TEE Order Book — Operations

How the system is deployed, sized and run. The [design doc](verified-tee-order-book-design.md) explains what the system is and why it is correct; this doc holds the numbers and procedures an operator needs, and links back for the reasoning. Figures marked *measured* come from the benchmarks in [`bench/results/`](../bench/results/); everything else is an estimate to be replaced as measurements arrive.

Status: started during the chunk 6 operational review; restarts, snapshots, monitoring and the divergence runbook updated with chunk 7. Sections marked **TBD** are placeholders for topics still to discuss.

## Topology

One deployment runs every market on shared infrastructure:

| Component | Count | Role | Holds secrets? |
| --- | --- | --- | --- |
| Sequencer | 1 (more instances later, see design doc open questions) | Admits transactions, cuts signed batches every 20 ms, issues receipts, pushes batches to notaries | Its batch-signing key |
| Notaries | 4 for the PoC; 7 is the next measured size | Malachite BFT over batch references; store batches; serve them to TDs and peers; accept direct submissions for forced inclusion | Notary signing keys |
| TD replicas | 2 or more, in different zones | Pre-validate, `apply`, commit state, sign `BlockCommitment`s; one serves client sessions, the others verify | Epoch, snapshot and blinding keys (from the KMS); output and TLS keys (generated at boot) |
| KMS | 1 for the PoC; an attestor quorum later | Verifies TD quotes and releases keys by policy | Every epoch key |
| Market-data relays | Any number, untrusted | Fan out the verifiable public feed; keep recent history for gap fill and a starting image for late joiners | None |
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
| TD replica | 2 for `apply` and commit, 1 for the snapshot worker, plus 1 pre-validation core per ~150k tx/s (x86: per ~75k) | About 90 Mbps in | Snapshots only, written to object storage: about 76 bytes per state leaf (79 MB at 1M live orders) every snapshot interval |
| Object storage | — | — | About 1 TB/day per copy of the archive |

**Market-data relays.** The feed is about 55 KB per block at 20k orders/s (under 0.5 MB/s per subscriber, even in bursts). On a laptop, one relay pushed 5 frames/s to 500 subscribers at 7.7 ms p50 latency, with about 9× headroom. Add relays to add subscribers. Keep at least one image interval (50 blocks) of history, so a subscriber can fill gaps without restarting.

TD memory is dominated by state: in chunk 7's benchmark, peak resident memory was about 1.7 GB at 1M live orders and 8.8 GB at 10M, including the snapshot worker's copy of the state and a restore.

TD replicas run on GCP confidential VMs with Intel TDX (C3 family). Confirm zone availability before choosing regions: in us-central1, zone f had no C3 capacity, and later no e2 capacity either. TDX VMs cannot be live-migrated, so host maintenance restarts them; see Restarts.

**Measured on GCP (chunk 9, c3-standard-4):**
- TDX costs under 5% throughput on every stage, and nothing on disk or network throughput.
- It adds about 25 µs to each round trip: TCP to a peer VM p50 65 µs against 41 µs, and a single-client session query 2× slower.
- The c3-standard-4 runs `apply` at 0.38–0.40M inputs/s and replays 5.5 blocks/s at 1M live orders (20k-input blocks), about half the Apple M4 figures used above.

Size TD VMs from the GCP numbers.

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

- **TD restart** (maintenance or crash): the router moves the serving role to a caught-up replica; clients see about a query timeout plus a reconnect (140 ms modeled). The restarted TD:
  1. attests and receives keys;
  2. restores the newest snapshot that verifies (older ones, then genesis, if it doesn't);
  3. asks notaries for the latest decided height;
  4. replays to the head, and rejoins as a verifier.

  It serves no client until it is caught up. On GCP (chunk 9, the locked TD image, a light devnet load), a VM reset took:

  | Phase | Time |
  | --- | --- |
  | Boot (kernel, dm-verity initrd, userspace) | 8.1 s |
  | Quote, with collateral cached on the data disk | 46 ms |
  | Key release | 13 ms |
  | Snapshot restore | 11 ms |
  | Catch-up to serving | 3.5 s after the service started |

  Measured under 100k inputs/s of new blocks (Apple M4):

  | Live orders | Restore | Caught up, snapshot 150 blocks (30 s) old |
  | --- | --- | --- |
  | 1M | 0.75 s | about 13 s |
  | 10M | 10.2 s | about 55 s |
- **Code upgrade** (blue/green): announce the new measurement and a switch height H in a finalized block; boot new TDs early in shadow mode; they take over signing at H.
- **Notary restart:** a notary that was down catches up by fetching missing batches from peers, falling back to the archive. It cannot vote on a block until it holds every referenced batch.
- **Sequencer restart:** recovers its sequence number and chain head from its durable log. Receipts are only issued for logged batches, so none are lost.

**Snapshot interval:** every 150 blocks (30 s) proposed. Shorter intervals shorten catch-up roughly in proportion and cost one snapshot write each. At 10M live orders, a snapshot write slowed `apply` by about half for the 2 s it took on a laptop; check this on production hardware before choosing an interval for very large books.

**New TD image** (chunk 9). Release flow on the testnet:

1. `image.yml` builds the image on two VMs and fails unless both builds are identical.
2. `deploy.yml` recreates the TD VMs from it, keeping their data disks.
3. The KMS refuses the new TDs ("Image") until `approve.yml` has checked their evidence against the build and recorded the image in `approved.json`.

Commit `approved.json` after each approval. A TD restarted by maintenance onto a host with a firmware build we haven't seen needs the same approval for its RTMR0; its MRTD is accepted by Google's endorsement.

**TBD:** KMS availability requirements, key rotation cadence, notary-set changes.

## Monitoring

Signals, with what chunk 7 adds marked as such. Thresholds are **TBD** until real deployments give baselines.

- **Sequencer:** batch cut lag, log fsync latency, admission rejections by reason, egress utilization.
- **Notaries:** rounds that needed a propose timeout, batch fetches on miss, hot-window disk usage, decision latency.
- **TD replicas:** pre-validation backlog, `apply` time per block, commit lag, height behind the head. TDs on the locked image have no shell: their logs (boot timings, catch-up progress every 5 s while behind, KMS refusals) are on the serial console, read with `gcloud compute instances get-serial-port-output`.
- **Attestation (chunk 9):** KMS refusals by reason (an unapproved image or RTMR0, a TCB status, an advisory), each TD's TCB status and evaluation number, and collateral age. **Alert before the dated OutOfDate exception expires** (November 9, 2026 on the testnet): after it, unpatched hosts' TDs get no keys at their next boot.
- **Divergence (chunk 7): page immediately.** A replica halted with `Divergence { height }`, or any two replicas signed different results for one height. Every replica stops signing; nothing further is committed until an operator resolves it (see runbooks).
- **Snapshots (chunk 7):** age of the newest snapshot, against the interval; write failures; snapshots skipped at restore and why (corruption or a failed decrypt points at storage or key problems).
- **Restarts (chunk 7):** time from restart to caught up. Alert if it exceeds the budget, since that means replay isn't outrunning new blocks.
- **Serving (chunk 7):** which replica serves, failovers, and client query failures.
- **Feed (chunk 8):** relay lag behind the newest commitment, subscriber count per relay, frames refused by subscribers (a relay serving bad data), and how often subscribers restart from an image.
- **Sessions (chunk 8):** connections, authentication failures, `NotCaughtUp` answers, and query latency (it rises while blocks apply).
- **End to end:** submission-to-finality p50 and p99, from client-side probes.

## Failure runbooks

**TD replica divergence** (chunk 7). All replicas halt signing at the first divergent height.
1. Keep them halted; don't restart them blindly.
2. Restore the last snapshot before that height on a fresh TD of each build involved, and replay through the divergent height.
3. The replica whose commitments the fresh replay reproduces is correct; the other has a nondeterminism bug or a fault.
4. Fix or replace it, then resume from the agreed state.

**A notary gone for good** (chunk 9; zone capacity, or a lost VM). Three of four notaries still finalize. TDs fetch only from notaries they are connected to, so they keep up and can replay from genesis (316 blocks in 2.4 s in the chaos test). Restore the fourth notary when the zone allows, from a wiped state: it catches up from its peers. Don't start one with an old chain's state.

**Intel TCB recovery** (chunk 9 handled August 2026's by hand):
1. Raise `min_tcb_evaluation` to the new evaluation number.
2. Check which hosts now rate OutOfDate, and which advisories they miss.
3. If you accept them for a while, add a dated `tcb_out_of_date` exception listing exactly those advisories, with the reason.
4. Watch for Google's patch.

**TBD.** To cover: sequencer down (clients fall back to direct submission to notaries), notary withholding data, KMS unavailable during a restart.

## Data retention

- **Notaries:** 24–72 hour hot window (proposed), longer than the TD snapshot interval so any replica can restore and replay from notaries.
- **Archive:** older batches in object storage, addressed by content hash; finalized blocks make them self-verifying. About 1 TB/day at 100k tx/s; encrypted data doesn't compress.
- **Snapshots:** encrypted, in object storage. Keep at least the last few (recovery falls back past corrupt ones), and keep snapshots at least as long as the notaries' hot window, so a replica can always restore and replay from notaries. Longer retention **TBD**.
