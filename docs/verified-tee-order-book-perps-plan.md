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
- **Incremental, never full recomputation.** No input may cost time proportional to the number of accounts or positions. A mark move may cost time proportional to the positions *at risk* in that market, never all of them.
- **Lazy where the math allows.** Funding and unrealized P&L are computed when an account is touched, not swept every block. Mark moves should write only the market leaf, not every position leaf.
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

**Goal.** Positions and a cross-margin check on every order, at a cost that doesn't grow with the account's position count.

**Build**

- **Market kind.** `MarketConfig` gains a kind (spot or perp). Perp markets settle in a quote collateral asset and carry risk parameters: a tier table of `(notional ceiling, initial margin rate, maintenance margin rate)`, plus a maximum leverage. Tiered requirements follow the leverage-bracket convention (see Binance USD-M in References).
- **Positions.** `Position { size: i64 lots, entry_notional: i128, funding_index_at_entry: i128 }` per `(account, perp market)`. A fill updates the position and realizes P&L on reduction, using the average-entry method.
- **Collateral.** An account's collateral is its balances across assets. Each asset is valued at `oracle price × (1 − haircut)`, with the haircut set per asset in config. The quote collateral asset has a haircut of zero. This follows the multi-asset collateral convention (see Binance multi-assets mode and Bybit unified account collateral in References).
- **Account equity and requirements.**
  - `equity = collateral value + Σ unrealized P&L − Σ pending funding`
  - `initial requirement = Σ_markets tier_im(|position + open-order exposure on the worse side|)`
  - `maintenance requirement = Σ_markets tier_mm(|position|)`
- **Open-order margin.** A resting order reserves initial margin for the exposure it would add if filled. The worst side per market counts, not the sum of both sides. Reduce-only orders reserve nothing.
- **Incremental risk aggregates.** For each account, keep cached totals: collateral value, unrealized P&L at the last mark, and initial and maintenance requirements. Also keep per-market contributions to each total. An order or fill in market *m* recomputes only *m*'s contribution and adjusts the totals: O(1) in the number of positions. A collateral-price change re-values only accounts holding that asset (see P2).
- **Order checks.** A place succeeds only if `equity ≥ initial requirement` after the order's exposure is added. Otherwise it is rejected with `FUNDS`. A fill that would leave the account below maintenance margin is never rejected; it is caught by P3.
- **Withdrawals.** A withdrawal of asset *a* succeeds only if the account stays above its initial requirement afterward. This matches the settlement doc's rule ([settlement: perps](verified-tee-order-book-settlement.md#ideas-perps-and-moving-balances)).
- **State leaves.**
  - A new `Position(account, market)` leaf.
  - The `Market` leaf gains mark price, funding index and open interest.
  - The cached aggregates are not committed. They are derived from leaves and rebuilt on snapshot restore. Snapshot restore must rebuild them, and a restore test must check they match.
- **Spot unchanged.** Spot markets keep the lock-based path. A perp order and a spot order from the same account share collateral; spot locks reduce free collateral.

**Gates**

- **Reference model.** A naive model recomputes every account's equity and requirements from scratch after each input. Across millions of generated inputs, the incremental aggregates match it exactly.
- **Invariants,** added to `State::audit`:
  - Quote collateral is conserved across all accounts, the insurance fund and the protocol fee account, counting realized P&L and fees.
  - Long open interest equals short open interest in every perp market.
  - Cached aggregates equal recomputed aggregates.
- **Determinism.** The existing replay gates, rerun on perps workloads.
- **Fuzzing.** `state_apply` covers perp inputs.

**Measurements**

- `apply` throughput for perps mixed flow, against spot mixed flow at the same arrival rate.
- Per-input cost of the margin check, as a function of positions per account (1, 10, 50, 200). Expect it to be flat.
- Change-set leaves per input.

## Chunk P2: Oracle aggregation and mark price

**Goal.** Mark prices that any replica can re-derive from the log, from signed per-source quotes.

**Build**

- **Per-source quotes.** `OracleUpdate` already carries `(oracle, market, price, publish_time, sig)`, verified in pre-validation. Keep it per source; don't sign aggregates. Each market's config lists its accepted sources and a minimum count.
- **Aggregation in `apply`.**
  - **Median:** median of the latest accepted price from each source; the mean of the two middle values for an even count.
  - **Minimum count:** with fewer than the minimum fresh sources, the market keeps its last price and is flagged stale.
  - **Rejections:** prices that are zero or out of range, and timestamps later than block time plus a small tolerance.
  - **Staleness:** relative to the freshest source in the market, in block time, never wall-clock time. A source more than a set interval behind the freshest is excluded.
  - **Clamps:** an optional per-block and per-window move limit.
  - This follows the median-of-publishers convention (see Pyth aggregation and Chainlink OCR in References).
- **Mark price.** The median of three components: the oracle index; the oracle index plus an EMA of (book mid − index); and the book mid. This follows Hyperliquid's published mark price construction (see References). The EMA updates once per block, with integer arithmetic.
- **Effects of a mark move.**
  - The market leaf is rewritten. Position leaves are not, because unrealized P&L is derived from position plus mark.
  - Per-account cached aggregates for holders of the market are updated: see the at-risk index in P3.
- **Collateral-price moves.** The same mechanism applies to accounts holding a non-quote collateral asset when that asset's index moves.

**Gates**

- **Replay re-derivation.** Replaying the log reproduces every mark price exactly, and a test recomputes marks from the logged quotes alone.
- **Adversarial sources.** A source that lies, freezes or sends future timestamps never moves the median beyond the honest sources' range. With fewer than the minimum count fresh, the market flags stale and no liquidations trigger on a stale mark.
- **Determinism lint** passes on the aggregation code.

**Measurements**

- Cost per oracle update and per mark move, as a function of positions in the market.
- Change-set leaves per mark move. Expect one, plus a few for any liquidations it triggers.

## Chunk P3: Liquidation, insurance fund and ADL

**Goal.** Find every account below maintenance margin after any mark move and liquidate it within the same block, without scanning all positions.

**Build**

- **At-risk index.** For each account with positions, compute a *safe band* per market: the range of that market's mark within which the account cannot fall below maintenance, given its other positions held at their current marks. Store accounts in per-market ordered indexes keyed by band edges (lower edge for net longs, upper edge for net shorts).
  - A mark move in market *m* checks only accounts whose band edge it crossed: a range scan on the index.
  - Any change to an account's positions, collateral or other marks recomputes its bands.
  - Bands must be conservative: an account outside its band is checked, never assumed safe.
  - The reference model in P1 proves no liquidatable account is missed.
- **Liquidation.**
  - **Trigger:** `equity < maintenance requirement`.
  - **Orders cancelled first:** the account's open orders are cancelled, which frees order margin.
  - **Closing orders:** positions are then closed by IOC orders into the book, priced no worse than the bankruptcy price (the price at which equity reaches zero).
  - **Partial liquidation:** close down tiers until the account is back above maintenance, rather than closing everything at once.
  - **Fee:** a liquidation fee goes to the insurance fund.
  - **Ordering:** accounts are processed in a deterministic order within a block, by shortfall ratio then account ID.
  - This follows the published liquidation-price and bankruptcy-price conventions (see Binance USD-M liquidation in References).
- **Insurance fund.** A protocol-owned account. It absorbs losses when a liquidation fills past the bankruptcy price, and collects the surplus when a liquidation fills better.
- **ADL.** If the insurance fund can't cover a loss, profitable opposing positions are reduced at the bankruptcy price. They are ranked by profit ratio × effective leverage, highest first, with ties broken by account ID. This follows the published ADL ranking convention (see Binance ADL in References).
- **Cascades.** Liquidation fills move the book, which can move the mark (via the book-mid components), which can trigger more liquidations.
  - **Bound:** the mark is recomputed at most once per block, after the block's inputs, and liquidations run to a fixed point against that mark.
  - **Limit:** a per-block cap on liquidation work defers the remainder to the next block in deterministic order. Record the cap and any deferrals in the block's outcomes.

**Gates**

- **No missed liquidations.** Across generated workloads with large price moves, after every block no account is below maintenance margin unless a deferral was recorded. The P1 reference model checks this.
- **Conservation.** It holds through liquidation, insurance payouts and ADL, including bankruptcy fills.
- **Bounded worst block.** Under the price-shock profile (P6), the time to apply the worst block stays under the budget below.
- **Determinism.** Identical liquidation and ADL outcomes across replays, processes and builds.

**Measurements**

- Cost per liquidation, and per index entry scanned.
- Worst block under price shock, as a function of the fraction of accounts made liquidatable (1%, 5%, 20%).
- Index maintenance cost per input, as overhead on ordinary flow.

## Chunk P4: Funding

**Goal.** Funding that costs nothing per block for accounts that aren't touched.

**Build**

- **Rate.** Each funding interval, the rate is the average premium index over the interval plus an interest component, clamped to a configured band. Premium is `(impact bid/ask − index) / index`, sampled once per block. This follows the published funding formula (see Binance funding rate in References). Integer arithmetic throughout.
- **Cumulative index.** At each funding interval, the market's cumulative funding index advances by `rate × mark`. An account's pending funding is `size × (index_now − index_at_entry)`. It is settled into collateral whenever the position is touched, and included in equity calculations without being settled. This is the standard lazy-accrual pattern (see dYdX v4 in References).
- **Risk interaction.** A funding tick is a step change in equity for every holder. Treat it like a mark move for the at-risk index (P3): recompute bands only for accounts the tick could push across.

**Gates**

- **Reference model.** Lazy funding matches a model that settles every position at every interval, to the unit, across generated workloads.
- **Conservation.** Funding paid equals funding received in every market, with the rounding residue going to the protocol.

**Measurements**

- Cost of a funding tick, as a function of positions in the market. Expect it to be close to constant.
- Worst block containing a funding tick plus ordinary flow.

## Chunk P5: Order features and ordering

**Goal.** The order features that add work inside `apply`, and the ordering rules that change block composition.

**Build**

- **Self-trade prevention: cancel-maker by default.** The resting order is cancelled and the incoming order continues matching. Cancel-taker and cancel-both stay selectable per order. This protects market makers from their own stale quotes, and matches a widely used venue default (Binance's `EXPIRE_MAKER`; see References). Update the matching core semantics in the design doc, which currently say cancel-taker by default.
- **Reduce-only.** The order may only reduce an existing position. It is clipped or rejected at placement and re-checked at fill.
- **Stop and take-profit triggers.** A per-market trigger book, ordered by trigger price. A mark move scans only triggers it crossed and injects the resulting orders after the block's inputs, in deterministic order: trigger price, then order ID. Triggered orders reserve margin when they fire, not while waiting.
- **TWAP.** The parent order stores `(total, slices, interval in blocks, protection limit, reduce-only)` in state. At each scheduled height, `apply` emits one IOC child from the parent, driven by block height, so no external scheduler or signer is involved. The parent is cancelled on liquidation of the account or on cancel-all. Children that fail count against a configured failure budget. Hyperliquid documents a public example (see References).
- **Speed bump.** Taker-capable inputs (any order that can match on arrival) received at height *h* are applied at height *h + N*. Cancels and post-only orders apply at *h*. *N* is a per-market parameter, which may be zero.
  - **Mechanism:** delayed inputs wait in a committed queue in state, and are applied at the start of their target block in their original order.
  - **Purpose:** makers can cancel stale quotes before takers arrive. Encryption doesn't solve this; it hides orders, but not the latency race on a stale quote.
  - **Precedents:** IEX's speed bump, and Hyperliquid's ordering of cancels and post-only orders ahead of other actions within a block (see References).

**Gates**

- **STP:** the differential test against the naive reference book covers all three modes, with cancel-maker as the default.
- **Triggers:** a trigger never fires before its price is crossed, and fires exactly once.
- **TWAP:** children are emitted at exactly their scheduled heights, through replays and snapshot restores.
- **Speed bump:** with *N* > 0, no taker input ever applies before *h + N*. Cancels always apply at *h*. The queue survives snapshot and restore.

**Measurements**

- Trigger-scan cost per mark move, as a function of resting triggers.
- TWAP scheduling overhead per block, as a function of live TWAPs.
- Block composition with the speed bump on: the size distribution of delayed inputs per block, and the worst block when delayed inputs arrive in a clump.

## Chunk P6: Workloads, scaling sweeps and the decision

**Goal.** Realistic and adversarial perps load, measured at scale, and a decision on whether serial `apply` stands.

**Build**

- **Workload intents.** Chunk 0's intent model gains perp places (with reduce-only and trigger flags), TWAP parents, collateral deposits in non-quote assets, and oracle quote streams per source.
- **New profiles:**
  - *Perps mixed:* market-maker churn, takers and retail across perp and spot markets, with a leverage distribution and positions spread across markets.
  - *Price shock:* a large index move in one block across a market where a configurable fraction of positions is highly leveraged.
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
| Margin check per order | Flat in positions per account | Proves the incremental aggregates |
| Mark move | ≤ 1 µs + cost proportional to at-risk positions crossed | Proves the at-risk index |
| Worst block, price shock at 5% liquidatable, 1M accounts | ≤ 50% of the block interval | Leaves headroom for commit and the next block |
| Change-set leaves per mark move | O(1) plus liquidations | Keeps the Merkle budget intact |
| Snapshot restore, including rebuilding aggregates and indexes | ≤ 30 s at 1M accounts | The existing failover budget |

These are starting assumptions, revised once each chunk has real numbers, as elsewhere in the implementation plan.

**The decision.** Report which stage saturates first, and where. If serial `apply` misses its budget, the options in order of preference are:

1. **Optimize the hot path:** remove per-input allocation and `BTreeMap` overhead, the hotspot chunk 3 already found.
2. **Parallel read-only pre-pass:** compute liquidation candidates and band checks in parallel over a block-start snapshot, indexed by account so the result is independent of scheduling. The serial `apply` then confirms and executes them.
3. **Adjust parameters:** a longer block interval, a lower per-block liquidation cap, or `state_root` every K blocks (the design's frequency knob).
4. **Partition accounts:** split accounts into risk domains that never share collateral. This changes the product, and is a last resort.

## Design doc updates

When these chunks land, update the [design](verified-tee-order-book-design.md):

- Remove "perps-specific risk" from the non-goals.
- Change the self-trade prevention default to cancel-maker.
- Add `Position` leaves and the new market-leaf fields to the state merkleization table.
- Add the speed-bump queue to the TD runtime's apply order.
- Add the oracle aggregation and mark price rules.

## Open questions

- [ ] Liquidation execution: into the book only, or a backstop liquidity provider after the book? This plan uses the book first, then the insurance fund, then ADL.
- [ ] Mark price for spot-collateral valuation: the index alone, or the same three-component median as the perp mark?
- [ ] Per-block liquidation cap: a fixed count, or a time or work budget measured in deterministic units?
- [ ] Speed bump default *N* per market, and whether it varies with block interval.
- [ ] Whether TWAP children should bypass the speed bump, since their timing is already fixed by the parent.

## References

Public documentation for each convention used above. Where venues differ, this plan picks one and parameterizes it.

- **Binance USD-M Futures:** leverage and margin brackets, liquidation and bankruptcy price, insurance fund, ADL ranking, funding rate formula, and self-trade prevention modes (`EXPIRE_TAKER`, `EXPIRE_MAKER`, `EXPIRE_BOTH`). [Binance Futures FAQ](https://www.binance.com/en/support/faq), [USD-M Futures API docs](https://developers.binance.com/docs/derivatives/usds-margined-futures).
- **Binance multi-assets mode and Bybit unified trading account:** multi-asset collateral with per-asset haircuts. [Bybit help center](https://www.bybit.com/en/help-center).
- **Hyperliquid:** mark price construction, margining, liquidations, TWAP, and ordering of cancels and post-only orders within a block. [Hyperliquid docs](https://hyperliquid.gitbook.io/hyperliquid-docs).
- **dYdX v4:** perpetuals on a deterministic replicated state machine, with lazy funding through a cumulative index. [dYdX docs](https://docs.dydx.exchange).
- **IEX:** the speed bump as an exchange design. [IEX Exchange](https://www.iexexchange.io).
- **Pyth Network:** aggregation of publisher prices. [Pyth docs](https://docs.pyth.network).
- **Chainlink OCR:** median aggregation across signed oracle reports. [Chainlink docs](https://docs.chain.link).
