# Perps P1 results: ledger and cross margin

Dec 12, 2026. Recorded with the commit that adds this file. Plan: [perps plan, chunk P1](../../../docs/verified-tee-order-book-perps-plan.md#chunk-p1-perps-ledger-and-cross-margin).

**Machine:** Apple M4 (Mac16,10), macOS 26.5.2, Rust 1.97.1, release profile with overflow checks. Single core. Inputs come from the mock pre-validator in `adapter`, as in chunk 3. Not on TDX.

## What P1 built

- **Perp markets:** created by a `PerpMarket` admin action with a bracket table. They take no locks.
- **Positions:** P&L is realized at the average entry price, with exact integer accounting.
- **Perps cash:** gains are swept to the settlement balance. Losses past it become debt, backed by the account's other collateral.
- **Multi-asset collateral:** priced by spot-market oracles, less a haircut.
- **Cross margin, evaluated at current marks:**
  - Orders, collateral withdrawals and spot locks of collateral must keep the account's initial margin.
  - An order that doesn't add to the account's worse side always passes.
- **A per-token cap on withdrawals:** no token's withdrawals exceed its deposits, so the vault never owes more of a token than it holds ([settlement: cross-collateral debt](../../../docs/verified-tee-order-book-settlement.md#cross-collateral-debt-and-per-token-solvency)).
- **Leaves and restore:** position, cash and collateral leaves, with snapshot restore.

The mark is a single oracle price until P2. There is no liquidation until P3.

## Gates

| Gate | Result | Evidence |
| --- | --- | --- |
| Reference model: a naive model recomputes every account's equity and requirements from scratch after each input, and `apply`'s state and margin decisions match it exactly | **Pass** | `state/tests/perps_model.rs`, written independently of `state` (its own average-entry arithmetic; requirements in the cumulative-offset form). 3M inputs (3 seeds × 1M, `PERPS_MODEL_INPUTS=1000000`, 36 s). Every account's equity, initial and maintenance requirements and positions match after every input. Every perp order's margin decision and every withdrawal's outcome match the model's prediction made before the input: 1.06M perp orders accepted and 329k rejected for margin; 118k withdrawals accepted, 86k rejected for funds or margin, and 1,655 capped by the vault. 135k spot orders by perps accounts all kept initial margin. |
| Invariants, in `State::audit` | **Pass** | Settlement asset conserved: balances plus cash less entry cost equal deposits less withdrawals. Every other asset conserved as before. Cash never positive. Long open interest equals short and matches the recorded figure. Cached slots and the perp order index match the books and positions. Tracked vault holdings match deposits less withdrawals and never go negative. Run after every block in every state test and all 11 workload profiles. |
| Determinism | **Pass** | Determinism lint over the new code. `perps-mixed` replays through `StateStage` with the audit after every block. Its log digest is pinned in `workload/tests/workload.rs`. |
| Snapshot restore rebuilds the cached state, and a restore test checks it | **Pass** | `state/tests/perps.rs`: restoring at every height of a scenario with positions, debt, resting perp orders, fees and collateral price moves replays every later block with identical outputs and state roots. Images with the wrong open interest, a position in a spot market or a second settlement asset are refused. The random snapshot tests now generate perps state too. |
| Fuzzing: `state_apply` covers perp inputs | **Builds** | Its genesis now has two perp markets and priced collateral. Not run on this machine (no nightly toolchain); the weekly fuzz job runs it. |

Twelve hand-checked scenarios (`state/tests/perps.rs`) pin exact amounts. They cover opening, marking and closing positions; brackets and the worse side; reducing below initial margin; debt backed by BTC, with withdrawals blocked and allowed at the right amounts and a gain paying the debt down; fees through cash; spot locks blocked by perps margin; the settlement doc's vault-cap example; mark and price bounds; and the admin rules.

### Found on the way

- **Cross-collateral debt can leave the vault short of a token.** A winner could withdraw USDC while the matching loss was debt backed by BTC. The vault's planned solvency check would net the debt away and not catch it. Hence the per-token withdrawal cap, written up in the settlement and loss-of-funds docs. (Reference model.)
- **Effect order.** A perp fill emitted its `Position` effects before its `Fill`. (Reference model.)

## Measurements

### Throughput (`vtob state-bench`, 30 s at 20k arrivals/s, 8 markets, 1,000 accounts)

`perps-mixed` is Mixed's exact order flow on perp markets: identical entries (a test enforces this), identical acceptance (69.9%) and identical fills (396,662). So the difference is the perps path's own cost.

| Blocks | Profile | Inputs per block | Apply only | Commit (hashing) | Worst block: apply / commit | Leaves changed per input |
| --- | --- | --- | --- | --- | --- | --- |
| 500 ms | mixed | 14,356 | 0.94M/s (1.06 µs) | 3.23M/s | 16 / 5 ms | 0.92 |
| 500 ms | perps-mixed | 14,356 | 0.83M/s (1.20 µs) | 3.26M/s | 18 / 5 ms | 0.89 |
| 200 ms | mixed | 5,742 | 0.91M/s (1.09 µs) | 2.18M/s | 9 / 4 ms | 1.12 |
| 200 ms | perps-mixed | 5,742 | 0.83M/s (1.20 µs) | 2.27M/s | 8 / 3 ms | 1.07 |

Two runs each at 500 ms agreed to within 1%.

- **Perps cost about 13% more per input in `apply`.** The extra is the margin check on every order, and position and cash updates on fills.
- **Perps touch slightly fewer leaves per input,** because perp orders don't lock balances. Commit costs the same.
- **The budget was at least 250k inputs/s for `apply` with perps; it runs at 830k.** At 200 ms blocks, the worst block takes 8 ms to apply.
- **Mixed itself is faster than chunk 3 recorded** (0.94M/s against 0.75M/s) on the same machine and flow, from changes since chunk 3. The comparison above is like for like.

### Margin check cost (`cargo run --release -p state --example perps_bench`)

Each input is a resting perp bid or its cancel, by random accounts holding open positions.

| Positions per account | µs per input | ns per margin evaluation |
| --- | --- | --- |
| 1 | 0.44 | 46 |
| 10 | 0.59 | 184 |
| 50 | 1.00 | 791 |
| 200 | 2.68 | 3,518 |

| Accounts (1 position each) | µs per input | ns per margin evaluation |
| --- | --- | --- |
| 10,000 | 0.52 | 74 |
| 1,000,000 | 0.83 | 90 |

- **The margin evaluation is linear in the account's own positions,** at about 17 ns each. An account holding positions in 200 markets still runs at about 370k inputs/s on its own orders.
- **The evaluation doesn't depend on the number of accounts:** 74 ns at 10k and 90 ns at 1M. The whole input slows about 60% at 1M accounts, as larger `BTreeMap`s miss cache. Spot sees the same; it's the hot-path work in P6's decision list.
- **Most of the per-position cost is a `BTreeMap` market lookup.** Cheap to cut if it ever matters.

### Not measured yet

- **Mark moves during a run.** The mark is fixed at genesis in `perps-mixed`; oracle streams come in P2 and the P6 profiles.
- **Liquidation:** P3's worst block is the real performance risk.
- **TDX, and hashing on the critical path** with the pipelined commit.
