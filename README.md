# Verified TEE Order Book

A private, verifiable limit order book: matching runs deterministically inside Intel TDX trust domains, over encrypted orders that a sequencer batches and a BFT set of notaries finalizes.

- [Design](docs/verified-tee-order-book-design.md)
- [Implementation plan](docs/verified-tee-order-book-implementation-plan.md)
- [Operations](docs/verified-tee-order-book-operations.md)
- [Trust assumptions](docs/verified-tee-order-book-trust.md)
- [Key custody (proposal)](docs/verified-tee-order-book-custody.md)
- [Settlement on Ethereum (proposal)](docs/verified-tee-order-book-settlement.md)
- [Host provenance (proposal)](docs/verified-tee-order-book-provenance.md)
- [Loss of funds: threat model and controls (proposal)](docs/verified-tee-order-book-loss-of-funds.md)
- [Perps risk and realistic load plan](docs/verified-tee-order-book-perps-plan.md)
- [Perps risk transparency and loss absorption](docs/perps-risk-transparency-and-loss-absorption.md)
- [TEE practice: Confidential Space, dstack, ethrex (Oct 16)](docs/research-tee-practice.md)
- [KMS design research (Oct 7)](docs/research-kms-design.md)
- [KMS identity spike: LMS end to end](docs/research-kms-identity-spike.md)
- [KMS node design (draft)](docs/research-kms-node-design.md)
- [Benchmark results](bench/results/)

## Status

Chunks 0–9 are in place:
- the test and measurement harness;
- wire formats and canonical encoding;
- the matching core;
- the state machine;
- the state tree;
- crypto ingress;
- ingress, ordering and data availability, with a deterministic simulator;
- commitments, encrypted snapshots and replicas;
- a verifiable market-data feed and attested per-account sessions;
- a local devnet: every role as its own process, with bots and a web UI;
- TDX on GCP:
    - real attestation and a KMS that releases keys only to approved TDs;
    - a locked, reproducible TD image approved from its boot event log;
    - Google firmware endorsements, and a TCB policy on Intel's latest evaluation.

Perps chunk P1 is in place: perp markets, positions, multi-asset collateral and cross margin in `apply`, with a per-token cap so the vault never owes more of a token than it holds ([results](bench/results/perps-p1/results.md)). P2 adds oracle aggregation: an index from the median of fresh sources, and a mark from the index, a basis EMA and the book, re-derivable from the log ([results](bench/results/perps-p2/results.md)). P3 adds liquidation: an end-of-block pass scans every account with a position or debt and closes the least that restores maintenance, into the book and no worse than the bankruptcy price. Bankrupt accounts are backed by the insurance fund, auto-deleveraged against opposing positions, and their collateral passes to the fund. At 1M accounts with 3M positions, the worst block under a price shock is 68 ms with 5% of accounts liquidatable, on one core ([results](bench/results/perps-p3/results.md)). Owners see their liquidations, ADL, payouts and positions over their attested sessions ([plan](docs/verified-tee-order-book-perps-plan.md#liquidation-outcomes-to-owners)). P4 adds funding: a rate from the book's premium over the index, accrued lazily per position through a cumulative index, paid when a position changes, and counted in margin until then ([results](bench/results/perps-p4/results.md)). P5 adds reduce-only orders, stop and take-profit triggers, TWAP orders, and a per-market speed bump that delays takers but not cancels ([results](bench/results/perps-p5/results.md)). P6 is in progress: nine seeded perps workloads, from realistic flow to everything failing in one block, pass every earlier gate. The liquidation scan and ADL ranking now run on several threads, with identical results at any thread count: at 1M accounts and 3M positions, realistic flow takes about 32 ms a block, and market-wide shocks and bursts 123–273 ms against a 100 ms budget. A TDX run comes next ([progress](bench/results/perps-p6/results.md)).

End-to-end performance and a soak on GCP (chunk 10) are next, after the perps chunks.

## Branches and CI

Day-to-day work happens on `develop`, which has no CI; it lands on `main` at milestones. CI runs on `main` only: Linux tests and a static Linux binary on each push, fuzzing and informational benchmarks weekly, and the macOS cross-check on demand. The testnet deploys from `develop` by default; the TD image and binary are built on GCP VMs (see `deploy/ansible`).

## Local devnet

```sh
cargo run --release -p devnet --bin vtob-devnet -- up --fresh
```

This starts a sequencer, 4 notaries, 3 TD replicas and a feed relay as separate processes on localhost (ports 27000–27050), plus trading bots at 200 orders/s. There are four spot markets and two perps (BTC-PERP and ETH-PERP, settling in USDC), whose oracle quotes the gateway signs every second from the bots' reference prices. The UI is at http://127.0.0.1:27050. From it you can:
- watch books and trades, and each perp's oracle price;
- place and cancel orders as one of four dev accounts, which hold 1,000,000 USDC, so leveraged perp positions can be liquidated;
- see balances, open orders, fills, positions and activity (including liquidations) from that account's attested session;
- shock an asset's price by ±5% or ±10%;
- change the bot rate;
- kill (SIGKILL) and restart any process.

Data and logs go to `target/devnet`. Pass `--duration 60` to run headless for a minute and print latency and node status.

It is a development network:
- its consensus is not BFT-safe (Malachite comes later);
- attestation is mocked locally (on GCP, the TDs attest with real TDX quotes; see `deploy/ansible`);
- the gateway holds the dev accounts' keys.

## Layout

| Path | Contents |
| --- | --- |
| `crates/detrand` | Deterministic PRNG and integer-only distributions, identical on every platform |
| `crates/workload` | Seeded workload generator (10 profiles) and the canonical workload log format |
| `crates/replay` | Replay runner: per-height input and output digests, first-divergence diffing |
| `crates/stagetrace` | Per-stage timestamps and stage-to-stage latency histograms |
| `crates/loadgen` | Open-loop load generator that doesn't suffer from coordinated omission |
| `crates/faults` | Deterministic fault injection: crash points, faulty readers and writers |
| `crates/types` | Wire formats, canonical borsh encoding, domain-separated hashing, ordered Merkle trees |
| `crates/adapter` | Turns workload intents into wire-format orders, genesis transactions and book operations |
| `crates/book` | Matching core: deterministic price-time-priority order book |
| `crates/merkle` | State tree: history-independent sparse Merkle tree, proofs, leaf blinding, commit worker |
| `crates/state` | State machine: `apply(state, block)` with balances, locks, nonces, channels and rejections |
| `crates/crypto` | HPKE envelopes, order channel AEAD, ZIP-215 Ed25519 with batch verification, client SDK |
| `crates/ingress` | Parallel pre-validation: transactions to state machine inputs |
| `crates/sequencer` | Batch producer: admission checks, batching, durable log, receipts |
| `crates/notary` | Notary batch store: verification, equivocation, proposals, availability check, gap repair |
| `crates/lightclient` | TD-side verification of blocks, certificates, notary-set changes and batch data |
| `crates/td-node` | The TD replica: verify, pre-validate, apply, commit and sign; encrypted snapshots and recovery; divergence checks |
| `crates/feed` | Market-data feed outside the TD: verification against commitments, client book rebuilding, relay with history and gap fill |
| `crates/kms-node` | KMS node (in progress): the epoch state machine and DKG (P-256), the ECDSA identity (re-keyed on restart), emergency epochs, the announcement chain and release to TDs, with a multi-node simulation under faults |
| `crates/kms-identity` | KMS node identity (spike): an RFC 8554 LMS signer, the registry message format, the chain-as-counter signing state |
| `crates/attest` | TDX attestation: configfs-tsm quotes, `dcap-qvl` verification against a policy, Google firmware endorsements, event-log replay, a mock for local runs |
| `crates/session` | Per-account sessions over TLS 1.3, attested: balances, open orders, fills |
| `crates/devnet` | Devnet roles as processes over TCP (local or on GCP), custodians (locally) or the single KMS (on GCP), a launcher, a gateway with a web UI, bots, and the image approval tool |
| `contracts` | Foundry: the LMS verifier and KMS registry (spike), tested against the Rust signer through ffi |
| `deploy/image` | The locked TD guest image (mkosi): a UKI with a dm-verity root and no way in |
| `deploy/ansible` | GCP deployment: provisioning, reproducible image builds, deploys, approvals, TDX overhead runs |
| `crates/sim` | Deterministic simulation of ingress, ordering, data availability and TD replicas |
| `crates/harness` | The `vtob` command-line tool |
| `fuzz/` | `cargo-fuzz` targets (nightly) |
| `scripts/bench-compare.py` | Benchmark regression check used by CI |
| `scripts/determinism-lint.sh` | Fails on hash-order iteration, floats, clocks or randomness in consensus crates |
| `scripts/tdx-overhead.sh` | The stage benchmarks, disk and network tests, run on TDX and non-TDX VMs |

## Build and test

```sh
cargo test --workspace --release   # all tests and gates
cargo test -p types -p adapter --features types/blake3   # with BLAKE3 as the protocol hash
cargo bench --workspace            # microbenchmarks
cd fuzz && cargo +nightly fuzz run workload_log
```

The full 10-minute load-generator rate gate:

```sh
LOADGEN_GATE_SECS=600 cargo test --release -p loadgen --test gates reproduces_target_rate -- --nocapture
```

## Using the harness

```sh
cargo build --release
V=target/release/vtob

$V gen --profile market-maker --seed 1 --duration-secs 60 --rate 10000 -o mm.wlog
$V info mm.wlog

# Replay in two processes and compare per-height digests.
$V replay mm.wlog -o a.trace
$V replay mm.wlog -o b.trace
$V diff a.trace b.trace

# Corruption drill: flip one bit and find the first affected height.
$V flip mm.wlog --bit 800000 -o bad.wlog
$V replay bad.wlog -o c.trace; $V diff a.trace c.trace

# Open-loop load: constant rate, or a workload's own arrival times.
$V loadgen --rate 50000 --duration-secs 10
$V loadgen --log mm.wlog --target mock --service-us 20 --stall-at-ms 5000 --stall-ms 1000

# SHA-256 vs BLAKE3 on this machine.
$V hash-spike

# Matching core: per-operation latency on a workload profile.
$V book-bench --profile market-maker

# State tree: update cost, CPU share at change rates, bulk builds.
$V merkle-bench

# State machine: apply and commit cost per block; replay with per-height roots.
$V state-bench --profile mixed

# Crypto: primitive costs and pre-validation throughput by thread count.
$V ingress-bench

# Ordering: CPU costs, and modeled latency from the simulator.
$V ordering-bench
$V sim-latency

# The chunk 6 simulation gates, with 10,000 seeded fault runs.
SIM_RUNS=10000 cargo test --release -p sim --test gates
$V replay mm.wlog --stage state --interval-ms 500 -o state.trace

# Kill test: abort the process on the 3rd write to the log.
VTOB_FAULTS="mode=abort;log.write:nth=3:crash" $V gen -o crash.wlog
```

Profiles: `market-maker`, `taker`, `mixed`, `burst`, `single-level`, `deep-levels`, `cancel-all-storm`, `whale`, `max-blocks`, `adversarial`.
