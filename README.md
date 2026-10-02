# Verified TEE Order Book

A private, verifiable limit order book: matching runs deterministically inside Intel TDX trust domains, over encrypted orders that a sequencer batches and a BFT set of notaries finalizes.

- [Design](verified-tee-order-book-design.md)
- [Implementation plan](verified-tee-order-book-implementation-plan.md)
- [Benchmark results](bench/results/)

## Status

Chunks 0–5 are in place: the test and measurement harness, wire formats and canonical encoding, the matching core, the state machine, the state tree, and crypto ingress. Ingress, ordering and data availability (chunk 6) is next.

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
| `crates/harness` | The `vtob` command-line tool |
| `fuzz/` | `cargo-fuzz` targets (nightly) |
| `scripts/bench-compare.py` | Benchmark regression check used by CI |
| `scripts/determinism-lint.sh` | Fails on hash-order iteration, floats, clocks or randomness in consensus crates |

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
$V replay mm.wlog --stage state --interval-ms 500 -o state.trace

# Kill test: abort the process on the 3rd write to the log.
VTOB_FAULTS="mode=abort;log.write:nth=3:crash" $V gen -o crash.wlog
```

Profiles: `market-maker`, `taker`, `mixed`, `burst`, `single-level`, `deep-levels`, `cancel-all-storm`, `whale`, `max-blocks`, `adversarial`.
