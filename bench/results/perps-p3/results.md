# Perps P3 progress: liquidation, insurance fund and ADL

Dec 2026. In progress: steps 1–2 of 5 are done. Plan: [perps plan, chunk P3](../../../docs/verified-tee-order-book-perps-plan.md#chunk-p3-liquidation-insurance-fund-and-adl), where the six decisions are recorded.

| Step | What | Status |
| --- | --- | --- |
| 1 | Types and the scan: the liquidation fee, the insurance account, `OrderId::Liquidation`, the per-block cap, the end-of-block scan with the stale skip and ranking | **Done** |
| 2 | Liquidation into the book: cancelling orders, partial closes at the bankruptcy price, the fee, the recheck loop, deferrals | **Done** |
| 3 | Bankruptcy: insurance coverage, collateral passing to the fund, ADL | Next |
| 4 | Gates: the reference model extended to predict liquidations, conservation through bankruptcy, price-shock tests, fuzzing | Partly started (below) |
| 5 | Measurements: scan cost against positions, cost per liquidation, worst blocks under shock and ADL | Not started |

## What steps 1–2 built

The code is in `crates/state/src/liquidate.rs`. Its module comment describes the pass.

- **Types:**
  - `PerpRisk.liquidation_fee_bps`, validated below the first bracket's maintenance rate. It's part of the perp market leaf.
  - `OrderId::Liquidation { seq }`, for closing orders, which never rest.
  - `CancelReason::Liquidation`, for orders cancelled because their owner is being liquidated.
  - `AdminAction::LiquidationCap(u32)`, with a default of 4,096. The cap joins the global leaf only when it differs from the default, so earlier chains encode as before. Snapshot restore tells the three global-leaf encodings apart by length.
  - `INSURANCE_ACCOUNT = AccountId::MAX − 1`, which registration can't reach.
- **`apply`'s order:** channel collection, then the inputs, the oracle step and the liquidation pass. The pass writes its own `BLOCK_LEVEL` outcome record, after the inputs' records.
- **Scan:** every account with a nonzero position or a debt is evaluated exactly at the new marks. Those below maintenance are ranked by shortfall ratio, compared in 256 bits, then by account ID.
- **Waiting:** a position in a stale or inactive market, collateral priced by a stale market, or the cap running out makes an account wait for the next block, with the reason recorded.
- **Liquidating an account:**
  1. Cancel all its orders.
  2. Close the market with the largest maintenance requirement: the least quantity that restores maintenance at the mark (`perp::liquidation_remainder`), as an IOC order no worse than the bankruptcy price net of the taker fee.
  3. Charge the fee and recheck. Repeat until healthy, or until no market can fill.
- **Fixed point:** the makers that closing orders filled against are rechecked, and liquidated in turn.

### Changed from the plan during implementation

**The fee is capped at equity above maintenance, not at all remaining equity.** Working through a case where a close filled 5 ticks below the mark: the uncapped fee took the account's equity to zero. That put its bankruptcy price at the mark, so the remaining position couldn't close into a book below the mark. With the new cap, the fee can't cause another round. Once the account is flat, the cap is still all of its equity.

## Gates so far

| Gate | Result | Evidence |
| --- | --- | --- |
| Hand-checked scenarios | **Pass** | Four in `state/tests/perps.rs`, each also replayed with a snapshot restore at every height: (1) a partial close of 85 of 90 lots at no worse than 889 (the bankruptcy price), leaving equity 235 against 225 of maintenance, with a 765 fee to the fund and the account's resting order cancelled; (2) a fixed point, where a maker that bought at 990 against a mark of 900 is liquidated in the same block; (3) waiting with no liquidity, then while stale, then liquidated once both clear; (4) worst shortfall ratio first, with the cap deferring the rest, and the cap restored from the global leaf. Every effect and amount was worked out by hand first, and all matched on the first run. |
| No missed liquidations | **Pass** | `state/tests/perps_model.rs`: after every block, every account the model finds below maintenance must have a recorded deferral. The model follows liquidation fills, and rebuilds the top of book the oracle step saw. Over 3M inputs (`PERPS_MODEL_INPUTS=1000000`, 49 s): 1,517,819 closing orders, 19,101 of which filled; 12,477 fees; 54,402 orders cancelled; deferrals: 1,572,967 no liquidity, 639,923 stale, 65,203 bankrupt. Positions and margin still match the model exactly for every account after every input. |
| Conservation | **Pass** (without bankruptcy) | `State::audit` every 100 blocks in the model run and every block in `perps.rs`. The fee is a transfer from the account's cash to the insurance account. Bankruptcy coverage is step 3. |
| Determinism lint and fuzz target | **Pass** | `scripts/determinism-lint.sh` covers `liquidate.rs`. The `state_apply` fuzz target builds, with liquidation running in every block (not fuzzed here: no nightly toolchain). |

### Found on the way

- **The model's oracle check needed the pre-liquidation book.** The mark is computed from the book as the inputs left it, and liquidation then changes the book. The model rebuilds that top of book by adding back what liquidation took out: the makers' filled liquidity, and the orders it cancelled.
- **A test assumption broke, not the engine.** The model's check that spot locks keep initial margin evaluates after the block, at the marks in force during it. When the block's liquidation pass then changes the account, that check no longer describes what `apply` decided. It's skipped in those cases: 49 of 134,005.
- **The random workload's book is thin.** Most closing orders find nothing within their bankruptcy price, and those accounts retry every block. That is correct, but each retry costs one closing order against the cap. It's an open question in the plan, for step 5's measurements to settle.
- **Not built:** delivering liquidation outcomes to the owning account. The TD node's per-account outcome path skips block-level records. It's an open question in the plan.
