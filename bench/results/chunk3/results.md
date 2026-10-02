# Chunk 3 results: state machine

Oct 1, 2026. Recorded with the commit that adds this file.

**Machine:** Apple M4 (Mac16,10), macOS 26.5.2, Rust 1.97.1, release profile with overflow checks. Single core. Inputs come from the mock pre-validator in `adapter` (plaintext orders; crypto faults mapped to their rejection codes) until chunk 5.

## Gates

| Gate | Result | Evidence |
| --- | --- | --- |
| Replay determinism: a 1M-order mixed workload replayed twice in one process, in two processes, and in two builds gives identical per-height digests | **Pass** | `state/tests/workloads.rs`: 1,002,766 entries (140 blocks of 500 ms) replayed twice in-process, final digest pinned, so the test also checks across machines (macOS arm64 and Linux x86_64 in CI). CI also replays a 15-second adversarial log in two release processes and a debug build and diffs the traces. |
| Invariants: balances conserved including fees, nonces never go backwards, exactly one outcome per input | **Pass** | `State::audit` after every block in every test: per-asset supply equals free + locked across all accounts plus the protocol fee account; locked balances equal the sum of order locks; every lock belongs to a resting order; books pass their own invariants; channel counts match. Applied to all 10 profiles, 1,500 random blocks and every scenario. |
| Every injected fault recorded with its expected code | **Pass** | All 10 profiles: `Sig`, `Decrypt`, `Context` (wrong epoch, unknown market), `Nonce` (stale and replayed), `Expired`, `Book` (unknown-market cancels). Valid entries are accepted or refused by the book. |
| Determinism lint | **Pass** | `scripts/determinism-lint.sh`, run in CI over `types`, `book`, `merkle` and `state` |
| Arbitrary well-formed blocks never panic `apply` | **Pass** | `state/tests/random.rs`: 44,554 random inputs (orders, channel orders, account operations, deposits, admin txs, oracle updates, notary changes, pre-validation rejections; random accounts, nonces, markets, sizes and statuses) with an audit after each of 1,500 blocks. New fuzz target `state_apply` runs in CI. |

Ten hand-checked scenarios (`state/tests/scenarios.rs`) pin exact amounts: a fill with a taker fee and maker rebate settles to the unit; a partial fill keeps the rest locked; a cancel releases the full lock; rejected orders consume their nonce; market status gates places and cancels; the channel lifecycle covers opening, next-block activation, sequence reordering and replay, cancel by `(channel, seq)`, the per-account limit, rotation closing all channels, the lifetime cap, hard expiry and the idle sweep.

### Bugs found on the way

- **Empty balance entries.** A rejected order or withdrawal of an asset the account never held created an all-zero balance entry: state bloat, and it tripped the audit. Rejection paths no longer create entries. (Random test.)
- **Replays of corrupt envelopes.** The adapter modeled a replay of an envelope with a bad signature as a clean envelope with the same order, so it was accepted as a first submission. A real replay is byte-identical, so it fails pre-validation the same way; the adapter now carries the original's crypto fault. (Workload test, adversarial profile.)

## Measurements

### Throughput (`vtob state-bench`, 30 s of each profile at 20k arrivals/s, 500 ms blocks, 8 markets, 1,000 accounts)

| Profile | Inputs per block | Apply only | Commit (hashing) | Worst block: apply / commit | Leaves changed per input |
| --- | --- | --- | --- | --- | --- |
| mixed | 14,356 | 0.75M/s (1.3 µs) | 2.35M/s | 43 / 19 ms | 0.92 |
| market-maker | 19,608 | 1.41M/s (0.7 µs) | 5.90M/s | 15 / 4 ms | 0.64 |
| taker | 12,842 | 1.34M/s (0.7 µs) | 4.85M/s | 19 / 6 ms | 0.88 |
| deep-levels | 12,852 | 0.90M/s (1.1 µs) | 1.74M/s | 21 / 9 ms | 1.08 |
| cancel-all-storm | 18,387 | 0.94M/s (1.1 µs) | 3.39M/s | 60 / 12 ms | 0.85 |
| adversarial | 13,988 | 1.04M/s (1.0 µs) | 3.15M/s | 18 / 9 ms | 0.85 |

The budget was at least 500k inputs/s for `apply` without crypto or hashing; it runs at 0.75–1.4M. Including commit, the 1M-entry determinism replay runs at about 620k entries/s on one thread. In the pipelined design, the commit runs on its own thread.

`apply` costs about 5–10× the bare book per input. The difference is per-input bookkeeping in `BTreeMap`s (balances, locks, the resting-order index, touched leaves) and per-input allocation of event and effect vectors. That's the first place to look if `apply` ever needs to be faster.

### Change sets

Blocks touch 0.6–1.1 state leaves per input, against the design's estimate of 2.5. Writes to the same balances merge within a block: active accounts (Zipf-distributed) trade many times per block, and each of their balances is committed once. Per-block change sets at about 14k inputs per block were 11–14k leaves, with one cancel-all-storm block at 38k.
