# Verified TEE Order Book — Perps Risk and Realistic Load Plan

Dec 12, 2026 · Paul O'Leary

## Purpose

The PoC's `apply` runs at 0.75–1.4M inputs/s on one thread ([chunk 3 results](../bench/results/chunk3/results.md)). That number is for spot only: an order locks the funds it needs, and a fill moves balances. A derivatives venue does much more work per input. Each order needs a cross-margin check across every position and collateral asset the account holds. Every mark-price move can push accounts below maintenance margin, and those accounts must be found and liquidated within the same block.

The design already names the risk: `apply` is one thread for all markets, and shared margin across markets makes it hard to parallelize ([design: TD runtime](verified-tee-order-book-design.md#td-runtime)). This plan answers the question directly: **does single-writer `apply` hold its budget once it carries realistic perps risk work, under realistic and adversarial load?** It adds the risk features that change the cost of `apply`, the workloads that stress them, and the measurements that decide whether the serial design stands.

It is a performance plan first. Features are built to the depth needed to make the cost real and the behavior correct. Product polish (APIs, read models, every order flag) is out of scope.

These chunks slot in before [chunk 10](verified-tee-order-book-implementation-plan.md#chunk-10-end-to-end-performance-and-soak) of the implementation plan: chunk 10's headline numbers are only meaningful once `apply` carries realistic work. The same principles, gates and definition of done apply.

## Scope

**In:**

- Perpetual futures markets alongside the existing spot markets.
- Positions, cross margin with tiered requirements, and margin held by open orders.
- Multi-asset collateral, valued with per-asset haircuts.
- Mark price, from an oracle median computed inside `apply`.
- Maintenance checks, liquidation, an insurance fund and auto-deleveraging (ADL).
- Funding, accrued through a per-market cumulative index.
- Reduce-only, stop and take-profit triggers, and TWAP.
- Self-trade prevention with cancel-maker as the default.
- A speed bump: a deterministic delay, in blocks, for taker-capable orders.
- Workload profiles and scaling sweeps that stress all of the above.

**Out:**

- Portfolio margin, options and isolated margin.
- Subaccounts and account hierarchies.
- External APIs and read models.
- Venue-specific product features. The generic, publicly documented mechanism is the target throughout.

## Principles

- **Public conventions only.** Every rule in this plan follows a publicly documented convention, cited in [References](#references). Where venues differ, pick one, write it down, and parameterize it.
- **Cost shape over feature completeness.** A feature is done when its per-input cost and its worst-case block are representative, and its behavior is correct and tested.
- **Incremental, never full recomputation.** No order, cancel or fill may cost time proportional to the number of accounts, or to positions outside the account it touches. The one exception is the liquidation check after a mark move: it starts as a full scan, measured as a baseline, and P3 replaces it with an index only if the scan misses its budget.
- **Lazy where the math allows.** Funding and unrealized P&L are settled when an account is touched, not swept every block. The liquidation scan reads them without writing them. Mark moves should write only the market leaf, not every position leaf.
- **Same determinism rules as `apply` today.** Integer arithmetic, `i128` for signed amounts, rounding in the protocol's favor, no floats, deterministic ordering for every set the code iterates. The determinism lint covers the new code.

## Chunk map

```mermaid
flowchart LR
  P1[P1 Perps ledger and margin] --> P2[P2 Oracle and mark price]
  P2 --> P3[P3 Liquidation, insurance, ADL]
  P1 --> P4[P4 Funding]
  P2 --> P4
  P1 --> P5[P5 Order features and ordering]
  P2 --> P5
  P3 --> P6[P6 Workloads, sweeps, decision]
  P4 --> P6
  P5 --> P6
```

P4 and P5 can proceed in parallel once P2 lands. P6's workload profiles should start early, alongside P1, so every chunk measures against them.

---

## Chunk P1: Perps ledger and cross margin

**Status: done (Dec 12, 2026).** [Results](../bench/results/perps-p1/results.md).

**Goal.** Positions and a cross-margin check on every order, at a cost that depends only on the account's own positions, never on the number of accounts.

**Build**

- **Market kind.** A new admin action, `PerpMarket { config, risk }`, creates a perp market atomically; `MarketConfig` keeps its encoding and still changes any market's status. Perp markets settle in the one settlement asset, and carry a tier table of `(notional ceiling, initial margin rate, maintenance margin rate)`. Rates apply bracket by bracket, which equals the cumulative-offset form. The first tier's initial rate is the leverage cap (500 bps is 20×), so there's no separate maximum-leverage field. Tiered requirements follow the leverage-bracket convention (see Binance USD-M in References).
- **Bounds.** Perp prices are at most 2^40 ticks, and order quantities and either side's exposure at most 2^48 lots. With ticks at most 2^24, every notional is below 2^112, so P&L, cost and requirements fit in `i128` with room to spare.
- **Positions.** `Position { size: i64 lots, cost: i128 }` per `(account, perp market)`, where `cost` is the signed entry cost. A fill updates the position and realizes P&L on reduction, using the average-entry method. Rounding residue stays in the remaining cost, so the ledger is exact. Funding's entry index joins in P4.
- **Collateral.** A second admin action, `Collateral { asset, haircut_bps, price }`, names the collateral assets. The settlement asset comes first, is set once, has no haircut and is worth its face value. Every other collateral asset is priced by the oracle price of a spot market quoting it in the settlement asset, less its haircut, rounded down and capped so it is never overvalued. Only the haircut may change later. An account's collateral is its *free* balances of these assets; spot locks don't count. This follows the multi-asset collateral convention (see Binance multi-assets mode and Bybit unified account collateral in References).
- **Perps cash.** Realized P&L and fees move a per-account cash amount in the settlement asset. A gain first pays down any debt, and the rest goes to the free settlement balance. A loss comes out of the free settlement balance first, and the rest stays as cash: a debt, backed by the account's other collateral. So cash is never positive. Fills are zero-sum, so `Σ settlement balances + Σ cash − Σ entry cost = settlement supply`.
- **Mark in P1.** The market's single oracle price, until P2 replaces it. A perp market rejects orders (`CONTEXT`) until it has one.
- **Account equity and requirements.**
  - `equity = collateral value + Σ unrealized P&L − Σ pending funding`
  - `initial requirement = Σ_markets tier_im(|position + open-order exposure on the worse side|)`
  - `maintenance requirement = Σ_markets tier_mm(|position|)`
- **Open-order margin.** A resting order reserves initial margin for the exposure it would add if filled. The worst side per market counts, not the sum of both sides. Reduce-only orders reserve nothing.
- **Risk evaluated at current marks.** Marks move nearly every block (the mark includes the book mid and an EMA), so equity and the tiered requirements, which depend on notional, can't be cached at the last mark without going stale for every holder.
  - **What's cached:** for each account, its positions and, per market, the open-order exposure on the worse side. These change only when the account is touched.
  - **What's evaluated:** equity and requirements, at current marks and collateral prices, whenever they're needed. That's O(the account's positions and collateral assets): a few hundred integer operations at 200 positions.
  - **What's never done:** an order, cancel or fill never touches another account's data.
- **Order checks.** Open-order exposure is valued at the mark.
  - **Orders that don't add to the worse side always pass,** so an account below its initial margin can still reduce. Without this, a mark move could trap an account in its position.
  - **Any other order** must keep the worse side within the market's last bracket, and leave `equity ≥ initial requirement` with the order's full quantity counted as resting. Otherwise it is rejected with `FUNDS`.
  - **Past the last bracket:** a mark move can carry a position past it. The excess is charged at the last bracket's rates.
  - **Fills are never rejected,** even one that leaves the account below maintenance margin; P3 catches that.
- **Withdrawals and spot locks.** A withdrawal can never take more of a token than the vault holds of it (deposits less withdrawals), or it's rejected with `VAULT`; see [settlement: cross-collateral debt](verified-tee-order-book-settlement.md#cross-collateral-debt-and-per-token-solvency). Once an account has a position, a resting perp order or a debt, a withdrawal or spot lock of a collateral asset succeeds only if the account keeps its initial margin afterward. This matches the settlement doc's rule ([settlement: perps](verified-tee-order-book-settlement.md#ideas-perps-and-moving-balances)).
- **State leaves.**
  - New leaves: `Position(account, market)`, `Margin(account)` for cash, and `Collateral(asset)`.
  - A perp market's `Market` leaf adds its tiers and open interest; spot market leaves encode as before. The mark is the oracle price already in the leaf; the funding index joins in P4.
  - The cached per-account state (position lists and open-order exposure) is not committed. It is derived from leaves and rebuilt on snapshot restore, and a restore test checks the rebuild matches.
- **Spot unchanged.** Spot markets keep the lock-based path. A perp order and a spot order from the same account share collateral; spot locks reduce free collateral.

**Gates**

- **Reference model.** A naive model recomputes every account's equity and requirements from scratch after each input. Across millions of generated inputs, `apply`'s cached state and its margin decisions match it exactly.
- **Invariants,** added to `State::audit`:
  - Quote collateral is conserved across all accounts, the insurance fund and the protocol fee account, counting realized P&L and fees.
  - Long open interest equals short open interest in every perp market.
  - Cached per-account state equals state recomputed from leaves.
- **Determinism.** The existing replay gates, rerun on perps workloads.
- **Fuzzing.** `state_apply` covers perp inputs.

**Measurements**

- `apply` throughput for perps mixed flow, against spot mixed flow at the same arrival rate.
- Per-input cost of the margin check, as a function of positions per account (1, 10, 50, 200). Expect it to be linear and small.
- The same check at 10k and 1M accounts. Expect the margin evaluation itself not to change. The whole input will slow somewhat as larger maps miss cache, as spot does; that's the hot-path work in P6's decision, not margin work.
- An early read, before the P6 profiles: `cargo run --release -p state --example perps_bench`.
- Change-set leaves per input.

## Chunk P2: Oracle aggregation and mark price

**Status: done (Dec 2026).** [Results](../bench/results/perps-p2/results.md).

**Goal.** Mark prices that any replica can re-derive from the log, from signed per-source quotes.

**Build**

- **Per-source quotes.** `OracleUpdate` already carries `(oracle, market, price, publish_time, sig)`, verified in pre-validation. Keep it per source; don't sign aggregates. A separate admin action, `OracleConfig`, lists a market's sources and minimum count, its age and lag limits, the future-timestamp tolerance, the per-block clamp and the basis-EMA length. Perp markets need one to trade. Spot markets may have one; those without one keep a price set directly by any pinned oracle.
- **Timing.** Quotes are recorded as they arrive, and checked: source, price range, future timestamp, and newer than the source's last quote. Aggregation runs once per block, *after* the block's inputs, against the block's BFT time. So every input in a block sees the mark the previous block set, and a quote can't move the mark for an order in the same block.
- **Aggregation in `apply`.**
  - **Median:** median of the latest accepted price from each source; the mean of the two middle values for an even count.
  - **Minimum count:** with fewer than the minimum fresh sources, the market keeps its last price and is flagged stale.
  - **Rejections:** prices that are zero or out of range, and timestamps later than block time plus a small tolerance.
  - **Staleness:** relative to the freshest source in the market, in block time, never wall-clock time. A source more than a set interval behind the freshest is excluded. A source is also excluded once its latest quote is older than a maximum age measured against block time, so sources that freeze together still leave the market stale.
  - **Clamps:** an optional per-block move limit. A per-window limit waits until the P6 profiles show a need.
  - This follows the median-of-publishers convention (see Pyth aggregation and Chainlink OCR in References).
- **Mark price.** The median of three components: the oracle index; the oracle index plus an EMA of (book mid − index); and the book mid. This follows Hyperliquid's published mark price construction (see References). The EMA updates once per block, with integer arithmetic.
- **Stale markets.** On a stale mark, orders that would add to the account's worse side are rejected (`CONTEXT`). Reducing orders and cancels still work. P3 won't liquidate on a stale mark.
- **Effects of a mark move.**
  - One `Oracle(market)` leaf holds the config, the latest quote per source, the index, the basis EMA, the mark and the stale flag. It's rewritten at most once per block. Position leaves are not, because unrealized P&L is derived from position plus mark.
  - No per-account work happens at the move itself. P3's liquidation check, which runs after the block's mark update, finds the accounts it put below maintenance.
- **Collateral-price moves.** Collateral is priced by the *index*, not the three-part mark, since a spot market's own book mid would be easy to push around. The same applies when a non-quote collateral asset's index moves.

**Gates**

- **Replay re-derivation.** Replaying the log reproduces every mark price exactly, and a test recomputes marks from the logged quotes alone.
- **Adversarial sources.** A source that lies, freezes or sends future timestamps never moves the median beyond the honest sources' range. When every source freezes at once, the market goes stale after the maximum age. With fewer than the minimum count fresh, the market flags stale and no liquidations trigger on a stale mark.
- **Determinism lint** passes on the aggregation code.

**Measurements**

- Cost per oracle update and per mark move, as a function of positions in the market.
- Change-set leaves per mark move. Expect one, plus a few for any liquidations it triggers.

## Chunk P3: Liquidation, insurance fund and ADL

**Status: done (Dec 13, 2026).** The scan, liquidation into the book, and bankruptcy (insurance coverage, collateral passing to the fund, ADL) are built. The correctness gates pass: an independent reference pass, price shocks, replay and restore, and a golden digest across builds. Measured at 1M accounts with 3M positions, the worst shock block is 68 ms at 5% liquidatable, within the 100 ms budget. The worst ADL block is 120 ms, over it. The full scan stays; no index is needed at this size. A parallel pre-pass is the next remedy, if the ADL block or 10M positions must fit. [Results](../bench/results/perps-p3/results.md).

**Decisions (Dec 12, 2026).**

1. **Mark timing:** the scan runs at the end of the block, after the oracle step, against the marks that step just set. Liquidation fills don't move the mark until the next block, so every check and recheck in a block uses the same marks.
2. **Stale marks:** an account isn't liquidated in a block where any market it holds a position in is stale, or any market pricing its collateral is. It waits, and the deferral is recorded. The same applies to a position in a market that isn't active. The cost: an account can wait out a stale period.
3. **Execution:** cancel all the account's orders, spot included (spot locks hold collateral). Then close one market at a time, largest maintenance requirement first, with IOC orders (`OrderId::Liquidation`) limited to the bankruptcy price. Close the least that restores maintenance at the mark, computed directly from the tier table, then recheck. A per-market `liquidation_fee_bps` on the notional filled goes to the insurance fund.
4. **What the book can't fill:** a solvent account waits for the next block (`NoLiquidity`). A bankrupt one (equity ≤ 0) goes to the insurance fund, then ADL at the bankruptcy price, ranked on demand.
5. **Insurance fund and cross-collateral debt:** the fund is a reserved account, `INSURANCE_ACCOUNT`, holding the settlement asset. When a bankrupt account is flat but still in debt, its non-settlement collateral passes to the fund at the haircut index price, and the fund takes on that much of the debt. *Refined in implementation:* the fund doesn't pay for the collateral out of its free balance, and fees and top-ups don't repay that debt. Otherwise the fund's free balance goes to collateral it can't sell, and it stops covering deficits (see Bankruptcy below). Converting debt on healthy accounts, and the fund's own seized collateral, stays open.
6. **Per-block cap:** a fixed count of liquidation orders per block, 4,096 unless the admin sets another (`AdminAction::LiquidationCap`). Accounts past it wait in ranking order, and each deferral is recorded. *Refined in step 4:* an account the cap stops is left untouched; its orders aren't cancelled. *Measured in step 5:* 4,096 closes cost 15–35 ms at 1M accounts, so the default stands.

**Goal.** Find every account below maintenance margin after any mark move and liquidate it within the same block. Start with a full scan; replace it with an index only if the scan misses its budget.

**Build**

- **Liquidation check: a full scan first.** After the block's mark update, every account with positions is checked exactly, at current marks. Accounts touched by liquidation fills are then rechecked, until no more are found.
  - **Cost:** O(total positions) per block. At 1M accounts averaging 3 positions, that's about 3M position evaluations: an estimated 15–30 ms on one thread, to be measured.
  - **Why first:** it is simple and obviously correct, it is P1's reference model run as production code, and it is the baseline any index has to beat.
  - **Parallel when needed:** the scan only reads state and its result is a set of accounts, so it can run as decision option 2's read-only pre-pass without affecting determinism. The serial `apply` then executes the liquidations in deterministic order.
- **At-risk index: only if the scan misses its budget.** Built only if the P6 sweeps show the scan, even in parallel, is the stage that saturates. The design of record is *budget bands*:
  - **The buffer splits by market.** An account's buffer is `B = collateral value + Σ_k c_k(p_k)`, where `c_k(p) = s_k·p − E_k − funding_k − MM_k(|s_k|·p)` depends only on market *k*'s mark. Each collateral asset likewise depends only on its own price. Each term has one adverse direction: down for longs and collateral, up for shorts.
  - **Each account splits its buffer into budgets.** When an account's bands are computed, record its reference marks `P̄_k`, compute `B̄ = B(P̄)`, and allocate budgets `β_k ≥ 0` with `Σ β_k ≤ B̄`. Market *k*'s band is every mark where the loss `c_k(P̄_k) − c_k(p_k)` stays within `β_k`. It has one edge: lower for longs, upper for shorts.
  - **Why it's safe:** with every mark inside its band, `B ≥ B̄ − Σ β_k ≥ 0`. The allocation affects only performance, never safety.
  - **Bands are independent across markets.** A move in market *k* invalidates only bands in *k*: no global rebase, and no recomputing other markets' holders.
  - **Index:** per market, an ordered set of band edges. A mark move range-scans the edges it crossed, checks those accounts exactly, and either liquidates them or recomputes their bands around current marks. The recompute also credits favourable moves in other markets.
  - **Allocation:** in proportion to `|s_k|·p_k·σ_k`, with σ_k a per-market volatility parameter, so bands sit the same number of σ from their reference and cross about equally often. An account with one position gets its exact liquidation price.
  - **Hysteresis:** after a recompute, the mark must move another `β_k` before crossing again, so wiggles at an edge don't churn.
  - **Hot list:** an account whose buffer is below a threshold ε has tiny bands. It goes on a per-market list that's checked exactly every block, so the cost concentrates on accounts genuinely close to liquidation.
  - **Touches:** placing and cancelling orders doesn't change the buffer, so it doesn't touch bands. A fill in *k* swaps the old `c_k(P̄_k)` for the new one in `B̄`; if what remains after the other budgets is still non-negative it becomes the new `β_k`, an O(log n) update. Otherwise the account's bands are fully recomputed.
  - **Funding** (P4) folds in by keying edges on mark minus the cumulative funding index, since the equity part of `c_k` depends only on that difference. A funding tick is then a move of the key like any other. Maintenance margin still depends on the mark alone; a small slack covers that.
  - **Collateral assets** are pseudo-markets with their own index, keyed on the haircut price, with lower edges only.
  - **Gate:** across every P6 profile, the index finds exactly the same accounts as the scan, block by block.
- **Liquidation** (built: `state/src/liquidate.rs`).
  - **Trigger:** `equity < maintenance requirement`, or negative equity.
  - **Who's scanned:** every account with a nonzero position or a debt. Without either, equity is collateral and nothing is required.
  - **How (step 5):** one ordered walk of positions, debts and balances, which are all keyed by account first, computing the same margins as `State::margin` (asserted in debug builds). A lookup per account in each map cost about 60 ns per position; the walk costs about 17. It takes a range of accounts, so a parallel pre-pass can split it.
  - **Orders cancelled first:** all the account's resting orders, perp and spot, are cancelled (`CancelReason::Liquidation`). That frees spot locks of collateral; perp orders carry no maintenance.
  - **Which market:** the position with the largest maintenance requirement, then the lowest market ID, among markets the book hasn't run dry in this block.
  - **How much:** the least that brings the account back above maintenance at the mark. Closing at the mark leaves equity unchanged, so with `B` = equity less the other markets' maintenance, keep the largest notional `n` with `maintenance(n) + f·(notional − n) ≤ B`, where `f` is the liquidation fee plus the taker fee. Both sides are piecewise linear, so it's a walk over the brackets (`perp::liquidation_remainder`). The fee is below the first maintenance rate (validated), so closing more always helps.
  - **Price limit:** IOC no worse than the bankruptcy price for that quantity, net of the taker fee: for a long, `q·p·(1 − t) = q·mark − equity`; for a short, `q·p·(1 + t) = q·mark + equity`. It's solved exactly in ticks, rounded once: up for a seller, down for a buyer. (Step 4 found the first version rounded twice, which with a taker fee could cost a tick.) Fills at or better than it can't take equity below zero. Where no price works (a short whose limit rounds to zero), no order is placed.
  - **Only when the book can fill it** (Dec 13, 2026): a closing order is placed only if the best price on the other side is within its limit: a bid at or above it for a sell, an ask at or below it for a buy. Otherwise the market is skipped for the block with no order, no effect, and none of the cap spent. Before, an account the book couldn't close placed an unfilled order in each market every block, each counting against the cap: in step 5's bench with no bids in two of three markets, those retries used the whole cap for 1,000 blocks. Now that scenario clears in as many blocks as one with bids everywhere, and the stuck accounts just wait. A best order that has expired still counts as fillable; the closing order then fills nothing and clears it.
  - **Recheck:** after each order the account is re-evaluated. Slippage can leave it short, and then another order closes more. A market where an order filled nothing, or that has nothing within the limit, is skipped for the rest of the block. With no market left, the account waits (`NoLiquidity`), or, if it's flat with negative equity, `Bankrupt` (step 3 handles it).
  - **Fee:** `liquidation_fee_bps` of the notional filled, to the insurance fund. *Refined in implementation:* it's capped at the account's equity above maintenance after the close, not at all remaining equity. With the cruder cap, a close that filled slightly below the mark let the fee take equity to zero; the bankruptcy price then equalled the mark and the rest couldn't close. Once the account is flat, the cap is its whole equity.
  - **Ordering:** by shortfall ratio `(maintenance − equity) / maintenance`, worst first, then account ID. Ratios are compared by cross-multiplying in 256 bits. Accounts in debt with nothing required rank first.
  - **Outcomes:** an end-of-block `BLOCK_LEVEL` outcome record, after the inputs' records: each closing order's fills, positions and unfilled remainder, then an `Effect::Liquidation` (quantity, limit, lots filled, fee), and `Effect::LiquidationDeferred { account, reason }` for each account that waits (`Stale`, `Halted`, `Cap`, `NoLiquidity`, `Bankrupt`).
  - This follows the published liquidation-price and bankruptcy-price conventions (see Binance USD-M liquidation in References).
- **Insurance fund.** A protocol-owned account, `INSURANCE_ACCOUNT` (`AccountId::MAX − 1`), with two balances (built):
  - **Free balance:** liquidation fees and top-ups add to it, and deficits are paid from it. Anyone may top it up with a deposit naming the insurance account, in the settlement asset only.
  - **Debt:** taken on with bankrupt accounts' collateral, which the fund holds as ordinary balances. The debt is repaid only when that collateral is converted, which isn't built.
  - Both are exposed as `State::insurance_fund()` and `State::insurance_debt()`, and restore accepts a Margin leaf for the fund.
- **Bankruptcy** (built). An account that is below maintenance with equity ≤ 0 is bankrupt:
  - **Book first, backed by the fund:** it closes whole positions, and its limit is the price where its equity *plus the fund's free balance* reaches zero. So the fund backs fills past the account's own bankruptcy price, never by more than the fund holds.
  - **ADL for what the book can't take:** each remaining position, largest maintenance first, is closed against opposing positions. The price is the mark if the account's equity plus the fund is non-negative. Otherwise it's the price where the two reach zero, and the opposing holders bear the rest of the deficit. It's rounded in the fund's favour. Each deleveraged position counts against the cap, and the deleveraged accounts are rechecked like makers.
  - **Collateral, once flat:** if the account still owes, its non-settlement collateral passes to the fund at the haircut index value, as much as the debt needs, in asset order. The fund takes on that much of the debt.
  - **Deficit:** whatever negative equity remains is paid from the fund's free balance. What the fund can't cover is bad debt: it stays as the account's debt, and a `Bankrupt` deferral is recorded every block it remains.
  - **Outcomes:** `Effect::Adl { market, bankrupt, account, qty_lots, price }` and Position effects for both sides, `Effect::CollateralSeized`, and `Effect::InsurancePayout`. ADL isn't a book trade, so it doesn't appear in the trade feed.
- **ADL.** If the insurance fund can't cover a loss, profitable opposing positions are reduced at the bankruptcy price. They are ranked by profit ratio × effective leverage, highest first, with ties broken by account ID. This follows the published ADL ranking convention (see Binance ADL in References).
  - **Score (built):** profit ratio = unrealized P&L / |entry cost|, and effective leverage = notional / account equity. Both are in bps, saturating, and multiplied. Losing positions score 0, and an account at or below zero equity counts as infinitely leveraged.
  - **Candidates on demand:** the ranking moves with every mark, so it isn't kept in an index. When ADL triggers, opposing holders are scanned and ranked. ADL is rare; the scan counts toward the worst-block budget.
  - **Queues, once per pass (step 5):** the first time a pass needs ADL, every open position in every market is scored in one walk. Each market and side's queue is sorted the first time it's used, then shared by every bankrupt account after. A holder is taken at its current size, dropped once taken entirely, and dropped unconsidered if its position is now flat or no longer opposes. A queue that runs out is rescored from the positions then. *Changed from steps 3–4,* which ranked afresh for every deleveraged position: 82 ms each at 1M accounts, so a block of 64 took 5.4 s.
- **Cascades.** Liquidation fills move the book, which can move the mark (via the book-mid components), which can trigger more liquidations.
  - **Bound:** the mark is recomputed at most once per block, after the block's inputs, and liquidations run to a fixed point against that mark (built). The makers that closing orders filled against are rechecked, ranked and liquidated in turn, until none is found.
  - **Limit:** at most `liquidation_cap` closing orders per block (default 4,096, `AdminAction::LiquidationCap`, committed in the global leaf only when it differs from the default). Accounts past it wait, in ranking order, each with a `Cap` deferral (built).

**Gates**

- **No missed liquidations.** Across generated workloads with large price moves, after every block no account is below maintenance margin unless a deferral was recorded. The P1 reference model checks this. **Pass** (step 4).
- **Exact decisions** (added in step 4). A reference pass written from these rules (`state/tests/liquidation_ref`) reruns every block's pass from the state it started from, and must record exactly the same effects and leave exactly the same balances. It searches where `state` solves in closed form, and drives its own copies of the books. **Pass.**
- **Conservation.** It holds through liquidation, insurance payouts and ADL, including bankruptcy fills. **Pass.**
- **Bounded worst block.** Under the price-shock profile (P6), the time to apply the worst block stays under the budget below. **Pass for liquidation into the book:** at 1M accounts and 3M positions, the worst block is 68 ms at 5% liquidatable and 85 ms at 20%. **Over for ADL:** a block where bankrupt accounts are deleveraged in three markets takes 120 ms (50 ms scan, 50 ms scoring walk, three queue sorts). Measured on one Apple M4 core, not on TDX.
- **Determinism.** Identical liquidation and ADL outcomes across replays, processes and builds. **Pass:** replay from scratch and from a snapshot restored before the shock, and a golden digest over four shock scenarios, equal in debug and release builds.

**Measurements**

- Scan cost per block, as a function of total positions (100k, 1M, 3M, 10M), on one thread and in parallel.
- Cost per liquidation.
- Worst block under price shock, as a function of the fraction of accounts made liquidatable (1%, 5%, 20%).
- Worst block in which ADL triggers, including the candidate scan.
- If the index is built: cost per index entry scanned, index maintenance cost per input as overhead on ordinary flow, and worst block under correlated shock, where every near-limit multi-market account crosses at once.

## Chunk P4: Funding

**Status: done (Dec 13, 2026).** Funding is built and its gates pass: lazy funding matches a model that settles every position at every interval, to the unit; conservation holds; and liquidation matches its reference with funding on. A tick costs nothing measurable; pending funding adds about 7% to the liquidation scan; the worst block with a tick, at 3M positions with 5,000 orders, is 71.7 ms. [Results](../bench/results/perps-p4/results.md). [Progress](../bench/results/perps-p4/results.md).

**Decisions (Dec 13, 2026).**

1. **Config:** a per-market `FundingConfig` (interval, interest per interval, a cap on the rate, the impact notional), set by `AdminAction::FundingConfig`. Funding is off until a market is configured, so existing chains encode as before.
2. **Ticks** fall at fixed boundaries of BFT block time, every `interval` since the epoch. A block crossing one or more boundaries ticks once: a long stall is one charge, not a pile.
3. **Premium**, sampled every block after the oracle step: (impact bid − index)⁺ − (index − impact ask)⁺, over the index, where an impact price is the average price of a fill of the impact notional against that side. No sample while the mark is stale or a side can't fill it. **Rate** = average premium + clamp(interest − premium, ±5 bps), clamped to ±cap; fixed point at 10⁻⁹; positive means longs pay shorts.
4. **Cumulative index:** each tick adds rate × mark per lot. A tick is one update per market.
5. **Lazy settlement:** each position records the index at its last settlement and owes `size × (index − recorded)`. That counts in equity everywhere (orders, the liquidation scan, the bankruptcy price, ADL scores, withdrawals), and is paid when the position changes: a fill, a liquidation close, ADL. Payers round up and receivers down. *Refined in implementation:* settlement is a transfer with the protocol account, which pools funding. Paid straight into each account's cash, a payer and its receiver settling at different times would create or destroy money; through the pool, every movement is a transfer and the existing audit holds as it is. The pool keeps the rounding residue.
6. **Outputs:** an end-of-block `FundingTick` (market, rate, index), a per-account `FundingSettled` that becomes an activity event, pending funding in `Positions`. Publishing the rate waits on perps data in the feed.
7. **State encoding:** the `Position` leaf gains the recorded index once it's nonzero. *Refined in implementation:* funding state goes in a new `Funding` leaf per funded market (config, index, premium sum and count, the last interval, the last rate), under `markets_root`, rather than inside the oracle leaf, whose encoding stays as it is.
8. **The devnet:** 60 s intervals on both perps.

**Goal.** Funding that costs nothing per block for accounts that aren't touched.

**Build**

- **Rate.** Each funding interval, the rate is the average premium index over the interval plus an interest component, clamped to a configured band. Premium is `(impact bid/ask − index) / index`, sampled once per block. This follows the published funding formula (see Binance funding rate in References). Integer arithmetic throughout.
- **Cumulative index.** At each funding interval, the market's cumulative funding index advances by `rate × mark`. An account's pending funding is `size × (index_now − index_at_entry)`. It is settled into collateral whenever the position is touched, and included in equity calculations without being settled. This is the standard lazy-accrual pattern (see dYdX v4 in References).
- **Risk interaction.** A funding tick is a step change in equity for every holder. The P3 scan runs after it, so it needs no special handling. If the at-risk index is built, its edges are keyed on mark minus the cumulative funding index, so a tick moves the key like a mark move does (P3).

**Gates**

- **Reference model.** Lazy funding matches a model that settles every position at every interval, to the unit, across generated workloads. **Pass** (`state/tests/funding.rs`: 976 ticks, 11,936 settlements, every block).
- **Conservation.** Funding paid equals funding received in every market, with the rounding residue going to the protocol. **Pass:** the pool equals what was settled into it, and net of pending funding keeps a residue between 0 and one unit per settlement or open position.
- **Liquidation with funding** (added). The liquidation reference settles funding before every fill and ADL, and matches every pass of the shock test with funding on. **Pass** (812 settlements inside passes).

**Measurements**

- Cost of a funding tick, as a function of positions in the market. Expect it to be close to constant.
- Worst block containing a funding tick plus ordinary flow.

## Chunk P5: Order features and ordering

**Status: done (Dec 13, 2026).** Self-trade prevention defaults to cancel-maker; reduce-only, stop and take-profit triggers, TWAP orders and the speed bump are built and measured. Triggers and TWAPs cost nothing while they wait and about 1.5–1.9 µs each when they run, under a shared cap of 8,192 a block, which holds the costliest block measured to about 15 ms (uncapped, 100,000 triggers at one price took about 150 ms). [Results](../bench/results/perps-p5/results.md).

**Decisions (Dec 13, 2026).**

1. **Self-trade prevention:** every order already carries its mode, and the book implements all three. Cancel-maker becomes the default where orders are built (the client helpers, and the devnet's gateway, bots and UI) and in the design doc. The seeded test corpora (adapter, workload) keep theirs, since their golden digests pin them.
2. **Reduce-only:** a spare bit in `side_kind`, so envelopes don't grow. Only orders that don't rest may carry it: IOC and market orders, fired triggers and TWAP children. It's clipped at placement to the current position and executes in the same input, so the check at fill holds by construction. Resting reduce-only orders, which need re-trimming when the position changes, are deferred.
3. **Triggers and TWAP as account operations**, whose envelope (176 bytes) is already larger and rarer, so ordinary order envelopes keep their size.
4. **Triggers:** `PlaceTrigger` and `CancelTrigger`, perps only. Fired by the mark crossing the trigger price (above or below); a fired trigger becomes a market order with a protection limit, optionally reduce-only, checked for margin when it fires, with a failure recorded. A per-market trigger book ordered by trigger price; the trigger's ID is its operation's nonce. They fire after the oracle step and before funding and liquidation, so a stop-loss gets its chance first; in a block, in the order the mark reached them, then by account and ID. (First built by rising price in both directions; changed with the cap.)
5. **TWAP:** `PlaceTwap` and `CancelTwap` (total, slices, interval in blocks, protection limit, reduce-only). Each child is a market order with the protection limit, emitted at the start of its scheduled block, before the inputs. A rejected or unfilled child is a failure; three cancel the parent. Liquidation cancels the account's TWAPs; a cancel-all in a market cancels its TWAPs and triggers there.
6. **Speed bump:** a per-market `N`, by a new admin action, default 0. Orders that can match on arrival (limit, IOC, market) wait in a committed queue and run at the start of block *h + N*, in their original order; cancels and post-only orders apply at once. A queued order reserves margin as if resting, and is fully rechecked when it runs. Liquidation closes never wait. Fired triggers and TWAP children wait too: they're taker flow, and a stop sweeping stale quotes is the race the bump exists to stop. The devnet's perps get `N = 2` (400 ms).
7. **Block order:** channel collection; speed-bump orders due; TWAP children due; the inputs; the oracle step; triggers; funding; liquidation.
8. **The cap** (added after step 5): fired triggers and TWAP children share a per-block cap, `AdminAction::ScheduledCap`, default 8,192, with TWAPs limited to half. Triggers past it have still fired, and run in the next blocks in order, wherever the mark goes; until then, new triggers in that price range are refused.
9. **State and outputs:** new leaves for triggers, TWAP parents and queued orders, with snapshots; new effects, which become account activity events; open triggers and TWAPs in session answers; the devnet UI kept minimal.

**Goal.** The order features that add work inside `apply`, and the ordering rules that change block composition.

**Build**

- **Self-trade prevention: cancel-maker by default.** The resting order is cancelled and the incoming order continues matching. Cancel-taker and cancel-both stay selectable per order. This protects market makers from their own stale quotes, and matches a widely used venue default (Binance's `EXPIRE_MAKER`; see References). Update the matching core semantics in the design doc, which currently say cancel-taker by default.
- **Reduce-only.** The order may only reduce an existing position. It is clipped or rejected at placement and re-checked at fill.
- **Stop and take-profit triggers.** A per-market trigger book, ordered by trigger price. A mark move scans only triggers it crossed and injects the resulting orders after the block's inputs, in deterministic order: trigger price, then order ID. Triggered orders reserve margin when they fire, not while waiting.
- **TWAP.** The parent order stores `(total, slices, interval in blocks, protection limit, reduce-only)` in state. At each scheduled height, `apply` emits one IOC child from the parent, driven by block height, so no external scheduler or signer is involved. The parent is cancelled on liquidation of the account or on cancel-all. Children that fail count against a configured failure budget. Hyperliquid documents a public example (see References).
- **Speed bump.** Taker-capable inputs (any order that can match on arrival) received at height *h* are applied at height *h + N*. Cancels and post-only orders apply at *h*. *N* is a per-market parameter, which may be zero.
  - **Mechanism:** delayed inputs wait in a committed queue in state, and are applied at the start of their target block in their original order.
  - **Margin:** a queued order reserves initial margin at *h*, counted as open-order exposure, so an account can't queue more than it could rest. The full check runs again at *h + N* against that block's state, and an order that fails it is rejected with `FUNDS`.
  - **Liquidations skip the queue:** liquidation orders always execute in the block that triggers them. Whether fired triggers and TWAP children skip it is open (see Open questions).
  - **Purpose:** makers can cancel stale quotes before takers arrive. Encryption doesn't solve this; it hides orders, but not the latency race on a stale quote.
  - **Precedents:** IEX's speed bump, and Hyperliquid's ordering of cancels and post-only orders ahead of other actions within a block (see References).

**Gates**

- **STP:** the differential test against the naive reference book covers all three modes, with cancel-maker as the default.
- **Triggers:** a trigger never fires before its price is crossed, and fires exactly once.
- **TWAP:** children are emitted at exactly their scheduled heights, through replays and snapshot restores.
- **Speed bump:** with *N* > 0, no taker input ever applies before *h + N*. Cancels always apply at *h*. A queued order that fails margin at *h + N* is rejected, never executed. Liquidation orders are never queued. The queue survives snapshot and restore.

**Measurements**

- Trigger-scan cost per mark move, as a function of resting triggers.
- TWAP scheduling overhead per block, as a function of live TWAPs.
- Block composition with the speed bump on: the size distribution of delayed inputs per block, and the worst block when delayed inputs arrive in a clump.

## Chunk P6: Workloads, scaling sweeps and the decision

**Status: in progress (Dec 13, 2026).** Steps 1 to 4 are done: the perps generator and its nine profiles, with every P1–P5 gate passing on each; the local sweeps; and the remedy they called for, running the liquidation scan and ADL ranking on four threads. At 1M accounts realistic flow now takes about 32 ms a block (111 ms before). Shock and burst blocks still miss the 100 ms budget, at 123–273 ms. Next is step 5, the TDX run and the decision. [Results](../bench/results/perps-p6/results.md).

**Decisions (Dec 13, 2026).**

1. **Generator:** a second log format for perps profiles, with triggers, TWAPs, reduce-only orders, oracle quotes and collateral deposits. The existing profiles stay byte-identical.
2. **Starting positions:** built by real trades in a setup phase, with a realistic spread of leverage.
3. **Profiles:** the eight below, plus `perfect-storm`, where everything hits one block. "Perps mixed" is named `realistic`, since an older pinned profile has the name `perps-mixed`.
4. **Calibration:** any parameter can be overridden with `--profile-file`. `bench/private/` is git-ignored, and results from private profiles are never committed. The command is `vtob gen-perps`.
5. **Stage timing:** `apply` reports when each stage ends and the bench reads the clock, so no clock enters deterministic code.
6. **Sweeps:** one thing varied at a time around 1M accounts, 3M positions and 8 markets, up to 10M positions. The full grid isn't feasible.
7. **Correctness gates:** every profile runs at small scale against the oracle, liquidation, funding and trigger models, with conservation and replay checks. The large margin model gains funding, which P4 left out.
8. **Remedies only if needed:** measure first, and build the parallel scan only if a realistic profile goes over budget. Two synthetic cases already do: the worst ADL block (120 ms) and the scan at 10M positions (171 ms), against 100 ms.
9. **Decide on TDX numbers,** not the development machine's: one short VM run near the end.

**Steps:** (1) generator, leverage model, realistic profile, profile files; (2) stress profiles and correctness gates; (3) stage timing, bench command, local sweeps; (4) any remedy the sweeps call for; (5) TDX run, decision, write-up.

**Goal.** Realistic and adversarial perps load, measured at scale, and a decision on whether serial `apply` stands.

**Build**

- **Workload intents.** Chunk 0's intent model gains perp places (with reduce-only and trigger flags), TWAP parents, collateral deposits in non-quote assets, and oracle quote streams per source.
- **New profiles:**
  - *Perps mixed:* market-maker churn, takers and retail across perp and spot markets, with a leverage distribution and positions spread across markets.
  - *Price shock:* a large index move in one block across a market where a configurable fraction of positions is highly leveraged. Market makers react as real ones do: they pull or widen their quotes during the shock, by a configurable amount of depth. Liquidations then meet a thin book, and the insurance fund and ADL paths actually run.
  - *Correlated shock:* the same move across many markets and a collateral asset at once, the worst case for cross margin.
  - *Mark storm:* fresh quotes from every source for every market every block.
  - *Funding tick:* a funding interval landing on a busy block.
  - *Many positions:* accounts holding positions in most markets, the worst case for band recomputation.
  - *Trigger cluster:* thousands of stops clustered near one price.
  - *TWAP heavy:* many concurrent TWAPs on short intervals.
- **Scaling sweeps.** Accounts from 10k to 1M, markets from 8 to 200, positions per account from 1 to 200, oracle sources per market from 3 to 9, at arrival rates up to saturation.
- **Calibration hook.** Every profile parameter can be overridden from a profile file passed on the command line (for example `vtob gen --profile-file <path>`). Calibrated files for any specific venue stay outside the repository; add `bench/private/` to `.gitignore` for local use. Results from private profiles are not committed; committed results use only the built-in profiles.

**Gates**

- Every new profile is seeded and versioned, and byte-identical across machines, as in chunk 0.
- Every P1–P5 gate passes on every new profile.

**Measurements and provisional budgets**

| Stage | Provisional budget | Why it matters |
| --- | --- | --- |
| `apply`, perps mixed, no crypto or hashing | ≥ 250k inputs/s | Serial critical path, now with margin |
| Margin check per order | Linear in the account's own positions; independent of account count | Orders never touch other accounts |
| Liquidation scan per block, 1M accounts | Fits the worst-block budget below, on one thread or in parallel | Decides whether the at-risk index is needed |
| Worst block, price shock at 5% liquidatable, 1M accounts | ≤ 100 ms: half of the design's 200 ms block interval (also reported at 500 ms) | Leaves headroom for commit and the next block |
| Change-set leaves per mark move | O(1) plus liquidations | Keeps the Merkle budget intact |
| Snapshot restore, including rebuilding cached state (and the index, if built) | ≤ 30 s at 1M accounts | The existing failover budget |

These are starting assumptions, revised once each chunk has real numbers, as elsewhere in the implementation plan.

**The decision.** Report which stage saturates first, and where. If serial `apply` misses its budget, the options in order of preference are:

1. **Optimize the hot path:** remove per-input allocation and `BTreeMap` overhead, the hotspot chunk 3 already found.
2. **Parallel read-only pre-pass:** run the liquidation scan in parallel over the post-mark state, indexed by account so the result is independent of scheduling. The serial `apply` then confirms and executes the liquidations.
3. **The at-risk index (P3's budget bands):** only if the scan, even in parallel, is still the stage that saturates.
4. **Adjust parameters:** a longer block interval, a lower per-block liquidation cap, or `state_root` every K blocks (the design's frequency knob).
5. **Partition accounts:** split accounts into risk domains that never share collateral. This changes the product, and is a last resort.

## Privacy of perps outputs

The design's rule carries over: public outputs are commitments, the market-data feed and what settlement needs, and per-order and per-account outcomes go only to the owning account over its session ([design](verified-tee-order-book-design.md)). Perps adds outputs that could reveal positions:

- **Public, per market, every block:** mark price, index, funding rate, open interest, insurance fund balance, and aggregate liquidation and ADL volume. These are standard venue disclosures, and what risk transparency needs.
- **Private, to the owning account:** positions, margin, liquidations and ADL against it, and funding settled.
- **Liquidation fills** appear in the feed as trades. Whether they are flagged is open (see Open questions).
- **Position leaves are blinded** like every other leaf, since sizes and entry prices fall in guessable ranges.
- **Accepted leak:** a large liquidation is visible as a run of trades after a mark move, and the aggregate volumes confirm one happened. They don't say whose.

## Liquidation outcomes to owners

**Status: done (Dec 13, 2026).** The private half of the rules above, for what P3 built. Before this, the end-of-block records reached no one but the fill index: an account saw its closing fills, but not the liquidation itself, the orders cancelled for it, ADL against it, collateral passing to the fund, payouts, or why it was waiting. Nor could it query its positions or margin.

**How results reach owners.** An owner authenticates over a TLS session to a TD node and pulls `Balances`, `OpenOrders`, `Fills { after }`, `Activity { after }` and now `Positions`. The node keeps recent rows per account in an index built from each block's output. The index isn't committed state, and starts empty after a restart.

**Decisions (Dec 13, 2026).**

1. **One activity stream.** `ActivityRow` carries a `td_node::Event`: today's order outcome is one variant, beside `Liquidation`, `OrderCancelled`, `Adl`, `CollateralSeized`, `InsurancePayout`, `Waiting` and `ChannelClosed`. A client keeps one cursor and gets one timeline in block order.
2. **Every account an end-of-block effect names gets its own rows:** the liquidated account its closing orders, cancelled orders, takeovers, payouts and waits; each ADL counterparty an `Adl` row with the lots and price. Events never name the other account: an ADL row says the account was deleveraged, not against whom. A closing order's unfilled remainder isn't its own row, since the `Liquidation` row says what filled. Makers filled by closing orders see those fills, as before.
3. **Waits are recorded when they start or change reason,** not every block. The index keeps each account's last reason. A wait that stops for a block and starts again is recorded again; so is one in progress across a node restart.
4. **`Positions`:** each open position's market, size, entry cost and mark, and the account's equity and initial and maintenance requirements, at the replica's height.
5. **Out of scope:** a resting order removed during someone else's input (expiry while matching, self-trade cancel-maker) still reaches its owner only through `OpenOrders`. See Open questions.

**Steps**

| Step | What | Status |
| --- | --- | --- |
| 1 | `td-node`: account events from every outcome record, end-of-block ones included (`td_node::events`) | **Done** |
| 2 | `session`: the event in `ActivityRow`, wait deduplication, the `Positions` request | **Done** |
| 3 | An end-to-end check through a real replica and sessions; devnet gateway, HTTP JSON and UI | **Done** |
| 4 | Docs: the design doc's privacy rules and outcome delivery | **Done** |

**Built so far**

- **Two effect fields in `state`:** `ChannelClosed` names its channel's account, which the node couldn't otherwise attribute (the channel is gone from state by then). `Adl` carries the bankrupt account's side, which can't be recovered when its position ends flat. Both change the outcome encoding, so the shock test's golden digest moved to `d911546c…`.
- **`State::positions_of(account)`,** for the `Positions` request.
- **`td_node::events::account_events`** replaces `order_outcomes`. `Applied.orders` is now `Applied.events`. `OrderOutcome` and `OutcomeKind` keep their paths.
- **Tests:**
  - A unit test feeds one block of every end-of-block effect through the mapping: each reaches the accounts it names, an ADL reaches both sides with opposite sides, and a closing order's remainder produces no row.
  - A unit test of the session index checks waits recorded at start and on a change of reason, skipped while unchanged, and recorded again after a block without one.
  - An integration test answers `Positions` over real sessions on a perps workload, against the replica's positions and margin.
- **End-to-end check (step 3), `session/tests/liquidation.rs`:** a scripted perps chain, one transaction per block, through a real replica with real pre-validation (encrypted orders, a signed oracle feed), the node's index, and TLS sessions. *Changed from the plan:* the devnet has no perp markets or oracle feed, so the check runs here rather than on a local devnet. It covers the same delivery path without the processes, and adding perps to the devnet is its own item.
  - **The scenario:** account 0 goes 100 lots long at 1,000 with 6,000 of collateral and rests a bid. A maker bids 30 lots at 940. The mark falls to 950, then 900.
  - **Account 0 sees, in order:** its bid cancelled (`Liquidation`); a close of 97 lots no worse than 940 filling 30; a second close of 68 filling nothing; one `NoLiquidity` wait, though it retried an unfilled close in each of the following blocks; then, bankrupt, deleveraged 70 lots at 926 and the fund paying 980. Afterwards it has no positions and zero equity. Every amount was worked out by hand first, and all matched.
  - **The counterparty sees** one ADL row (bought back 70 at 926) and its remaining 30-lot short.
  - **The maker** sees only its own orders, its 30-lot fill against the closing order, and its position.
- **Devnet:** the gateway also requests `Positions`. The HTTP state carries every activity row, with block-level events described in text, and the positions with equity and maintenance. The UI's activity table shows them, and a positions table appears when the account holds any. The devnet has no perps yet, so liquidation rows won't appear there until it does.

## Perps on the devnet

**Status: done (Dec 13, 2026).** The local devnet (`crates/devnet`) ran only spot markets, and its TDs pinned no oracle key, so the UI and the process-level tests couldn't exercise perps at all.

**Decisions (Dec 13, 2026).**

1. **Markets:** two perps, BTC-PERP and ETH-PERP, after the four spot markets (IDs 4 and 5; `Devnet::perps`, default 2). Both settle in USDC (asset 0), the only collateral, with the workload risk tiers (5% initial and 2.5% maintenance to 10^9 of notional, then 10% and 5%; a 1% liquidation fee).
2. **Oracle:** one oracle key, derived from the devnet seed like every other dev key. TDs pin it (`Devnet::pinned`), and the trust-roots digest includes it, so a TD's quote binds it with everything else it trusts. Each perp's config: one source, stale after 10 s without a quote, a 30-block basis EMA. Genesis carries each perp's first quote, at its asset's starting price.
3. **Who signs quotes:** the gateway, a stand-in for external price signers. It already keeps the bots' reference prices; it signs an `OracleUpdate` per perp every second, at the asset's reference.
4. **Bots** trade the perps too, around the same reference prices as the spot markets. Their accounts hold 2^50 of everything, so they're never liquidated.
5. **Making liquidation happen:** the four UI accounts hold 1,000,000 USDC instead of 2^50, so a leveraged position can be liquidated. A shock control moves an asset's reference price by ±x%: its spot and perp books both re-quote around it, and the oracle publishes it at once. The insurance fund starts at 10,000,000.
6. **UI:** perp tabs reuse the book and trade views; a price panel shows the oracle price the gateway publishes (marks stay out of the feed for now); the positions table and liquidation rows exist already.
7. **GCP:** genesis and the trust roots change, so the testnet picks this up at its next deploy.

**Steps**

| Step | What | Status |
| --- | --- | --- |
| 1 | Config: perp markets, collateral, the oracle key (pinned, and in the trust roots), the insurance fund, the UI accounts' balances | **Done** |
| 2 | Gateway: reference prices and the signed oracle feed, perp bots, the shock control | **Done** |
| 3 | UI: perp tabs, the oracle price panel, a shock button | **Done** |
| 4 | A process-level test: a UI account goes leveraged long, a shock comes, and the liquidation reaches its session activity and positions. Docs | **Done** |

**Built so far**

- **Config (`devnet::config`):** `Devnet::perps` and helpers for every market's name, underlying and starting price; `Devnet::oracle_key` and `Devnet::pinned`; genesis adds USDC as settlement collateral, the perps with their oracle configs, the insurance fund and the first quotes.
- **Gateway:**
  - A prices thread advances each asset's reference price every 50 ms (the same mean-reverting walk the bots used, now shared by spot and perp), and every second signs and submits an oracle quote per perp.
  - `Gateway::shock(market, bps)` moves an asset's price and the level it reverts towards, and publishes the oracle at once.
  - The bots quote and take in every market, spot and perp.
- **UI (step 3):** the HTTP state lists all six markets, with a perp flag and each perp's published oracle price; the book header shows it. A `shock` action (±50% at most) and buttons for ±5% and ±10% move the selected tab's asset. The positions table and liquidation rows from the previous section now have perps to show.
- **Process-level test (step 4), `devnet/tests/perps.rs`:** a UI account buys BTC-PERP from the bots, 20 lots at a time, until it holds about 100. The shock is sized from its own position, equity and margin as its session reports them: the drop that leaves equity at half the new maintenance requirement, so it's below maintenance but solvent, with about 125 bps of slack against the bots' drift. The test waits for a closing order that filled in the account's activity and a smaller position, then for the replicas to agree. In one run: 116 lots at 60,055 and a 13.18% drop; closes of 59 and 99 lots, at limits of 50,891 and 51,397, each filled 24 into the re-quoting book, and the account went on closing over the next blocks. It passes in about 30 s.
- **Checked:** the devnet process test now waits for trades in both perps before its kill-and-restart rounds. A perp order that adds exposure is refused on a stale mark, so trades also show the signed quotes are accepted. It passes, kills and restarts included.

## Design doc updates

When these chunks land, update the [design](verified-tee-order-book-design.md):

- ~~Remove "perps-specific risk" from the non-goals.~~ Done: the non-goal now covers funding and the later chunks.
- Change the self-trade prevention default to cancel-maker.
- ~~Add `Position` leaves and the new market-leaf fields to the state merkleization table.~~ Done, with the margin, collateral, oracle, global and deposit leaves.
- Add the speed-bump queue to the TD runtime's apply order.
- ~~Add the end-of-block oracle step and liquidation pass to `apply`'s order: channel collection, inputs, oracle aggregation, liquidation.~~ Done.
- Add the oracle aggregation and mark price rules.
- ~~Add the perps outputs to the privacy rules.~~ Done, with outcome delivery over sessions.

## Open questions

- [ ] Liquidation execution: into the book only, or a backstop liquidity provider after the book? This plan uses the book first, then the insurance fund, then ADL.
- [ ] Cross-collateral debt: P1 lets an account owe the settlement asset while holding other collateral, so the vault can owe more of that token than it holds. The per-token outflow cap is built. P3 converts debt only for bankrupt accounts, whose collateral passes to the insurance fund (decision 5). Built in P3 step 3. Automatic conversion past a threshold for healthy accounts is still open ([settlement: cross-collateral debt](verified-tee-order-book-settlement.md#cross-collateral-debt-and-per-token-solvency)).
- [x] Mark price for spot-collateral valuation: the index alone (decided in P2).
- [ ] Publish marks, indexes and stale flags in the per-block market-data feed, as the privacy section intends. Not done in P2: it changes the feed format and its verification.
- [x] Per-block liquidation cap: a fixed count of closing orders, admin-set (decided in P3). The default of 4,096 fits the worst-block budget at 1M accounts (measured in step 5).
- [ ] Converting the insurance fund's seized collateral: selling it into the spot market to repay the debt the fund took on with it. Until then, the debt is carried and the vault cap keeps the vault solvent per token.
- [ ] Bad debt the fund can't cover stays as the account's debt, recorded every block. Whether to socialize it (across opposing holders, or all holders) or leave it to the operator is open.
- [x] Delivering liquidation outcomes to the owning accounts: done, see [Liquidation outcomes to owners](#liquidation-outcomes-to-owners).
- [x] Perps on the devnet: done, see [Perps on the devnet](#perps-on-the-devnet).
- [ ] A resting order removed during another account's input (expiry while matching, self-trade cancel-maker) reaches its owner only through `OpenOrders`, not as an activity row. The same fix as for end-of-block cancellations would apply: a row for every `Cancelled` effect naming the account.
- [x] An account the book can't close used to place an unfilled closing order in each market every block, each counting against the cap; step 5 showed that could stall the pass. Resolved (Dec 13, 2026): a closing order is placed only when the book holds something within its limit (see Liquidation, above). Rejected: a backoff per account and market (new committed state, and it delays a close once liquidity returns) and a separate budget for unfilled orders (still wasted work and effects every block). A stuck solvent account still waits indefinitely; whether to hand it to a backstop sooner stays with the backstop question above.
- [ ] The worst ADL block (120 ms at 1M accounts) and the scan at 10M positions (171 ms) miss the budget on one thread. The next remedy in P6's order is the parallel read-only pre-pass: the scan on 4 threads takes 13 ms at 3M positions and 46 ms at 10M. Scoring for ADL could run in the same pre-pass, keyed to the block's marks.
- [ ] A block past the cap records a `Cap` deferral for every account still waiting: about 196,000 effects per block at 20% liquidatable. Whether to record only the first deferral, or a count, is open.
- [x] A per-block cap on fired triggers and TWAP children: 8,192, shared; what's left has fired, and runs in the next blocks regardless of the mark (P5, decision 8).
- [ ] Whether to tell an owner their fired trigger is waiting behind the cap. Today they see `TriggerFired` when it runs.
- [ ] Speed bump default *N* per market, and whether it varies with block interval.
- [x] Fired stop and take-profit triggers and TWAP children wait out the speed bump (P5, decision 6). Their timing is already fixed by the mark or the parent, but they are taker flow.
- [ ] Whether the feed flags liquidation fills, as many venues do, or shows them as ordinary trades.
- [ ] If the at-risk index is built: whether to allocate budgets by `|s_k|·p_k·σ_k` or something simpler, such as notional alone.
- [ ] If the at-risk index is built: the hot-list threshold ε, as a fixed fraction of the maintenance requirement or tied to each market's σ per block.

## References

Public documentation for each convention used above. Where venues differ, this plan picks one and parameterizes it.

- **Binance USD-M Futures:** leverage and margin brackets, liquidation and bankruptcy price, insurance fund, ADL ranking, funding rate formula, and self-trade prevention modes (`EXPIRE_TAKER`, `EXPIRE_MAKER`, `EXPIRE_BOTH`). [Binance Futures FAQ](https://www.binance.com/en/support/faq), [USD-M Futures API docs](https://developers.binance.com/docs/derivatives/usds-margined-futures).
- **Binance multi-assets mode and Bybit unified trading account:** multi-asset collateral with per-asset haircuts. [Bybit help center](https://www.bybit.com/en/help-center).
- **Hyperliquid:** mark price construction, margining, liquidations, TWAP, and ordering of cancels and post-only orders within a block. [Hyperliquid docs](https://hyperliquid.gitbook.io/hyperliquid-docs).
- **dYdX v4:** perpetuals on a deterministic replicated state machine, with lazy funding through a cumulative index. [dYdX docs](https://docs.dydx.exchange).
- **IEX:** the speed bump as an exchange design. [IEX Exchange](https://www.iexexchange.io).
- **Pyth Network:** aggregation of publisher prices. [Pyth docs](https://docs.pyth.network).
- **Chainlink OCR:** median aggregation across signed oracle reports. [Chainlink docs](https://docs.chain.link).
