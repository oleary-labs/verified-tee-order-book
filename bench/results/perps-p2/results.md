# Perps P2 results: oracle aggregation and the mark price

Dec 2026. Recorded with the commit that adds this file. Plan: [perps plan, chunk P2](../../../docs/verified-tee-order-book-perps-plan.md#chunk-p2-oracle-aggregation-and-mark-price).

**Machine:** Apple M4 (Mac16,10), macOS 26.5.2, Rust 1.97.1, release profile with overflow checks. Single core. Not on TDX.

## What P2 built

- **`OracleConfig` per market:** its sources, the minimum number that must be fresh, age and lag limits, a future-timestamp tolerance, a per-block clamp and the basis-EMA length.
- **Quotes are recorded as they arrive and checked:** the source, the price range, the future tolerance, and that each quote is newer than its source's last.
- **Once per block, after the inputs, against BFT time:**
  - **index:** the median of the fresh sources. With too few fresh, the market is stale and holds its last index.
  - **basis EMA:** an average of (book mid − index).
  - **mark:** the median of the index, the index plus the basis, and the book mid.
- **What reads what:** perps read the mark and collateral reads the index. On a stale mark, only orders that don't add exposure pass.
- **One `Oracle` leaf per market,** restored and cross-checked from snapshots.

## Gates

| Gate | Result | Evidence |
| --- | --- | --- |
| Replay re-derivation: a test recomputes every mark from the logged quotes alone, and replay reproduces them | **Pass** | `state/tests/perps_model.rs` with `tests/oracle_ref`, an aggregator written from the plan's rules. After every input it derives each perp market's index, mark and stale flag from the logged quotes, block times and the book's best prices, and they equal `apply`'s. It also predicts every quote's acceptance and every perp order's outcome. Setup: three sources, two needed fresh; sources lie, send unusable prices, or send late, very old or future-dated quotes; a 3% clamp and an 8-block EMA. Over 3M inputs (`PERPS_MODEL_INPUTS=1000000`, 36 s): 73,881 quotes rejected; 1,130,235 market-blocks stale; 203,391 perp orders refused on a stale mark; 850,593 accepted; 375,498 rejected for margin. All matched. Replay of the mark is covered by `apply`'s determinism and the snapshot replay tests, which now include oracle state. |
| Adversarial sources: a source that lies, freezes or sends future-dated quotes never moves the median beyond the honest sources' range; when every source freezes, the market goes stale; with too few fresh, it's stale and orders that add exposure are refused | **Pass** | `state/tests/oracle.rs`: 20,000 blocks with five sources, two of them adversarial (wild prices, frozen timestamps, future-dated quotes, silence), and honest sources going quiet for 20 blocks in every 500. In every block where honest sources are the fresh majority, the index stays within the fresh honest quotes' range (19,352 blocks). The market is stale only with fewer than three fresh sources, and then holds its index (616 blocks); 9,979 quotes are rejected. Unit tests in `state/src/oracle.rs` cover every source freezing past the maximum age. Refusal on a stale mark is checked in `perps.rs` and by the model. Liquidation on a stale mark is P3's to prevent. |
| Determinism lint | **Pass** | `scripts/determinism-lint.sh` over the new `oracle` module. |

Two scenarios in `state/tests/perps.rs` cover P2's rules from a trader's side:
- a quote and an order in the same block, where the order is checked at the previous mark;
- a stale market refusing added exposure while allowing a reducing order.

### Found on the way

- **End-of-block timing changes what "at the time" means.** A check made after a block, against the new mark, isn't the check `apply` made during the block. The model's spot-lock assertion had to use the marks in force during the block. P3's liquidation check should be specified the same way: against the mark set at the end of the previous block, or after this block's update, but stated explicitly.
- **The random generator stopped producing perp fills** once perp markets needed oracle configs. A probe traced it to spot configs claiming perp market IDs early, and perp markets created inactive. Fixed; it's back to about 390 perp fill sides per run.

## Measurements

### The oracle path (`cargo run --release -p state --example perps_bench`, section 4)

Eight perp markets. Every account holds a position in every market. Each block carries one quote per source per market.

| Accounts | Sources | µs per quote block | µs per quote | µs per empty block (oracle step alone, 8 markets) | Leaves per block |
| --- | --- | --- | --- | --- | --- |
| 1,000 | 3 | 1.63 | 0.055 | 0.32 | 8 |
| 1,000 | 9 | 4.14 | 0.043 | 1.02 | 8 |
| 100,000 | 3 | 1.58 | 0.053 | 0.31 | 8 |
| 100,000 | 9 | 3.99 | 0.043 | 0.93 | 8 |

- **A quote costs about 50 ns. The end-of-block step costs about 40 ns per market with 3 sources, and about 120 ns with 9.**
- **No per-account work:** 1,000 and 100,000 accounts (8,000 and 800,000 open positions) cost the same.
- **One leaf per market per block,** whatever the number of quotes: the plan expected one per mark move.

### Throughput (`vtob state-bench`, 30 s at 20k arrivals/s, 8 markets, 1,000 accounts)

`perps-mixed` now has an oracle config per market with a 30-block basis EMA, so its mark follows the book.

| Blocks | Profile | Apply only | Commit | Worst block: apply / commit | Leaves changed per input |
| --- | --- | --- | --- | --- | --- |
| 500 ms | mixed | 0.94M/s (1.06 µs) | 3.19M/s | 22 / 7 ms | 0.92 |
| 500 ms | perps-mixed | 0.86M/s (1.16 µs) | 3.33M/s | 17 / 5 ms | 0.90 |
| 200 ms | mixed | 0.96M/s (1.05 µs) | 2.25M/s | 7 / 3 ms | 1.12 |
| 200 ms | perps-mixed | 0.85M/s (1.17 µs) | 2.30M/s | 7 / 3 ms | 1.07 |

At 0.85–0.86M inputs/s, against 0.83M in P1, perps-mixed is within run-to-run noise: the oracle step adds about 1 µs to a block of 6–14k inputs. Acceptance (69.9%) and fills (396,662) are still identical to mixed. The accounts' balances are large enough that the moving mark never changes a margin decision.

### Not measured yet

- **Liquidations triggered by a mark move:** P3.
- **Marks in the public feed:** not built (see the plan's open questions).
- **TDX.**
