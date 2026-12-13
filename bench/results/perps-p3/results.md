# Perps P3 progress: liquidation, insurance fund and ADL

Dec 2026. In progress: steps 1–4 of 5 are done. Plan: [perps plan, chunk P3](../../../docs/verified-tee-order-book-perps-plan.md#chunk-p3-liquidation-insurance-fund-and-adl), where the six decisions are recorded.

| Step | What | Status |
| --- | --- | --- |
| 1 | Types and the scan: the liquidation fee, the insurance account, `OrderId::Liquidation`, the per-block cap, the end-of-block scan with the stale skip and ranking | **Done** |
| 2 | Liquidation into the book: cancelling orders, partial closes at the bankruptcy price, the fee, the recheck loop, deferrals | **Done** |
| 3 | Bankruptcy: insurance coverage, collateral passing to the fund, ADL | **Done** |
| 4 | Gates: an exact reference pass, conservation through bankruptcy, price-shock tests, replay and restore, a golden digest | **Done** |
| 5 | Measurements: scan cost against positions, cost per liquidation, worst blocks under shock and ADL | Next |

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

## What step 3 built

- **Bankrupt** means below maintenance with equity ≤ 0.
- **Book first, backed by the fund:** a bankrupt account's closing orders take its whole position, limited to where its equity plus the fund's free balance reaches zero.
- **ADL** for what the book can't take:
  - **Order:** largest maintenance first. Opposing positions are ranked by profit ratio × effective leverage (both in bps, saturating), then account ID.
  - **Price:** the mark when the fund can cover the deficit. Otherwise, the price where the account plus the fund reaches zero, so the opposing holders bear the rest.
  - **Rechecks:** the deleveraged accounts are rechecked like makers.
- **Once flat:** remaining debt takes the account's non-settlement collateral into the fund at the haircut index value, and the fund takes on that much debt. The fund then pays any deficit from its free balance. What's left is bad debt, recorded as a `Bankrupt` deferral.
- **Fund top-ups:** a deposit naming `INSURANCE_ACCOUNT` (settlement asset only).
- **New effects:** `Adl`, `CollateralSeized`, `InsurancePayout`.
- **New accessors:** `State::insurance_fund()` (free balance, its payout capacity) and `State::insurance_debt()`.

### Changed from the plan during implementation

**The fund keeps its free balance and the debt it takes on with collateral separate.** At first the fund paid for seized collateral from its free balance and owed only the rest, and fees and top-ups repaid that debt first. Over 3M model inputs that gave only 30 payouts: the fund's debt grew to millions (the bankrupt accounts' BTC) and absorbed every fee and top-up, so nothing was left to cover deficits, and 7,567 account-blocks of bad debt went uncovered. Now the fund takes on the debt without spending its free balance, and fees and top-ups add to the free balance: 955 payouts and no uncovered bad debt over the same run. The debt waits for the fund's collateral to be converted, which is an open question in the plan.

**The fee is capped at equity above maintenance, not at all remaining equity.** Working through a case where a close filled 5 ticks below the mark: the uncapped fee took the account's equity to zero. That put its bankruptcy price at the mark, so the remaining position couldn't close into a book below the mark. With the new cap, the fee can't cause another round. Once the account is flat, the cap is still all of its equity.

## What step 4 built

- **A reference liquidation pass** (`state/tests/liquidation_ref`), written from the plan's rules rather than from `state`'s code:
  - It copies the state the pass starts from onto its own ledger: positions, balances, cash, resting orders and locks, copies of the books, marks and indexes.
  - It works out every effect the pass should record and every balance it should leave.
  - **Where `state` uses closed forms, it searches:** a binary search for the least quantity to close; the bankruptcy price straight from its defining inequality; the requirement in its cumulative-offset form.
  - **What it shares with `state`:** only the book crate's matching, which it drives on its own copies.
- **How tests get the starting state:** a `test-hooks` cargo feature, which only the state crate's own tests enable, lets a clone of the state apply a block with the pass left out. `State` is now `Clone` (as is `Book`).
- **Where it runs:**
  - In the model test, on every block with liquidation activity. When the pass does nothing, the existing check that no account is left below maintenance without a deferral covers it.
  - In the shock test, on every block.
- **The shock test** (`state/tests/liquidation_shock.rs`) runs four scenarios, with market 1 shocked down 5%, 10%, 20% and 40%:
  - 600 traders in pairs at 2–19× leverage across two markets, a third of them with BTC collateral.
  - Four market makers, laddered to ±10%. In the shock block they pull their ladders and re-quote around the new prices, thinner in proportion to the shock.
  - A 200,000 insurance fund.
  - Each scenario runs on for nine blocks, partly recovering.

### Engine changes from step 4

- **The bankruptcy price is solved exactly, with one rounding.** The first version rounded to ticks and then divided by (1 − taker fee), rounding again; with a fee that could cost a tick. The reference computes it straight from the inequality, which made the difference visible. It's now a single exact division through 256 bits (`liquidate::ratio`).
- **An account the cap stops is left untouched.** The cap is now checked before an account's orders are cancelled, not after.

## Gates so far

| Gate | Result | Evidence |
| --- | --- | --- |
| Exact decisions: the reference pass | **Pass** | The model run checks the engine's liquidation pass against the reference on every block where it did anything: the same effects in the same order, and the same positions, balances and debts for every account and the insurance fund. Over 3M inputs (`PERPS_MODEL_INPUTS=1000000`), 37,791 passes matched: 16,139 closing orders, 1,412 deleveragings, 942 collateral takeovers, 967 payouts. The run now takes 4 min, against 48 s before, mostly to clone the state every block; the default run takes 2 s. |
| Price shocks | **Pass** | `state/tests/liquidation_shock.rs`. After every block: no account below maintenance without a deferral, conservation, and the reference pass. Traders liquidated: 2.8% at a 5% shock, 13.7% at 10%, 25.2% at 20%, 32.5% at 40%. At 5%, the book absorbs every close. From 10% up, the thinned book absorbs less, the 200,000 fund is paid out in full, and deleveraging takes the rest: 1,132, 3,791 and 4,523 lots at 10%, 20% and 40%. Collateral takeovers: 5, 21 and 49. Every account a solvent close couldn't finish was deferred with `NoLiquidity` and retried. |
| Determinism | **Pass** | The shock test replays each scenario from scratch, and from a snapshot restored just before the shock: the same outputs and state roots. A golden digest folds every block's outcomes root and state root across the four scenarios (`6fbf055b…`), and debug and release builds produce the same one. |
| Hand-checked bankruptcy scenarios | **Pass** | Four more in `state/tests/perps.rs`, also replayed with a restore at every height: (5) a gap to −800 equity with a 5,000 fund: the close may sell down to 834 instead of the account's own 889, fills at 870, and the fund pays the 1,700 deficit; (6) no bids and a 500 fund: the short is deleveraged at 884 rather than the mark of 880, bearing 360 of the deficit (plus 60 of rounding, kept by the fund), and the fund pays 440; (7) a BTC-only account deleveraged to zero equity owing 9,000: its 100 BTC pass to the fund, which owes the 9,000, and a later top-up doesn't touch that debt; (8) BTC falls until the collateral covers 450 of a 1,000 debt with an empty fund: 550 of bad debt, recorded again the next block. |
| Hand-checked scenarios | **Pass** | Four in `state/tests/perps.rs`, each also replayed with a snapshot restore at every height: (1) a partial close of 85 of 90 lots at no worse than 889 (the bankruptcy price), leaving equity 235 against 225 of maintenance, with a 765 fee to the fund and the account's resting order cancelled; (2) a fixed point, where a maker that bought at 990 against a mark of 900 is liquidated in the same block; (3) waiting with no liquidity, then while stale, then liquidated once both clear; (4) worst shortfall ratio first, with the cap deferring the rest, and the cap restored from the global leaf. Every effect and amount was worked out by hand first, and all matched on the first run. |
| No missed liquidations | **Pass** | `state/tests/perps_model.rs`: after every block, every account the model finds below maintenance must have a recorded deferral. The model follows liquidation and ADL fills, and rebuilds the top of book the oracle step saw. Its insurance fund starts at 50,000 and is topped up by 20,000 every 2,000 blocks. Over 3M inputs (`PERPS_MODEL_INPUTS=1000000`, 48 s): 16,998 closing orders, 6,053 unfilled; 9,004 fees; 24,847 orders cancelled; 1,391 positions deleveraged; 931 collateral takeovers; 955 insurance payouts; deferrals: 4,658 no liquidity, 30,128 stale, none bankrupt. Positions and margin match the model exactly for every account after every input. The test requires every liquidation path to occur. (With steps 1–2 alone, bankrupt accounts retried every block: 1.5M closing orders, 1.5M of them unfilled.) |
| Conservation | **Pass** | `State::audit` every 100 blocks in the model run and every block in `perps.rs`, through liquidation fees, ADL, collateral takeovers, the fund's debt, and payouts. Each is a transfer between accounts' balances and cash. |
| Determinism lint and fuzz target | **Pass** | `scripts/determinism-lint.sh` covers `liquidate.rs`. The `state_apply` fuzz target builds, with liquidation running in every block, but it isn't fuzzed here (no nightly toolchain). The stable random-block test (`random.rs`, 44k garbage inputs) now requires the pass to run, and audits after every block: under random prices it mostly defers. |

### Found on the way

- **Step 4: a bug in the reference, not the engine.** An account may hold a free balance and a debt at once, because deposits don't repay debt. A fill with no P&L must move neither. The engine returns early on a zero change; the reference first swept the free balance into the debt. Fixed in the reference, with the rule written into its comment.
- **Step 4: the first shock scenario wasn't realistic.** The market makers' ladders stayed around the old price, so after a 40% drop liquidated longs sold far above the new mark, and nothing went bankrupt. The makers now re-quote around the new price, thinner the larger the shock, which is the plan's "market makers pull quotes under shock" case.

- **The model's oracle check needed the pre-liquidation book.** The mark is computed from the book as the inputs left it, and liquidation then changes the book. The model rebuilds that top of book by adding back what liquidation took out: the makers' filled liquidity, and the orders it cancelled.
- **A test assumption broke, not the engine.** The model's check that spot locks keep initial margin evaluates after the block, at the marks in force during it. When the block's liquidation pass then changes the account, that check no longer describes what `apply` decided. It's skipped in those cases: 49 of 134,005.
- **The random workload's book is thin.** Before step 3, most closing orders found nothing within their bankruptcy price, and those accounts retried every block. Bankrupt accounts now resolve through the fund and ADL, but a solvent account the book can't fill still retries every block, each retry costing one closing order against the cap. It's an open question in the plan, for step 5's measurements to settle.
- **Not built:** delivering liquidation outcomes to the owning account. The TD node's per-account outcome path skips block-level records. It's an open question in the plan.
