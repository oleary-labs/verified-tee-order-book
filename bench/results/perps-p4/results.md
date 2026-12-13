# Perps P4 results: funding

Dec 2026. Done: all five steps. Plan: [perps plan, chunk P4](../../../docs/verified-tee-order-book-perps-plan.md#chunk-p4-funding), where the eight decisions are recorded.

**Machine for the measurements:** Apple M4 (Mac16,10), macOS 26.5.2, Rust 1.97.1, release profile with overflow checks, one thread. Not on TDX. The machine carried some background load (load average about 2); runs were repeated, and the steadier ones are reported.

**In short:**
- **Funding works as specified, and costs little.** Lazy funding matches a model that settles every position at every interval, to the unit; conservation holds after every block; liquidation matches its reference with funding on.
- **A tick costs nothing measurable:** a block with one takes the same time as a block without. Settling funding on fills is lost in the noise.
- **The real cost is in the liquidation scan,** which now computes every position's pending funding: about 7% more at 3M positions (49.6 → 53.1 ms), after a 64-bit fast path for the division; 25% before it.
- **The worst block with a tick,** at 1M accounts and 3M positions with 5,000 orders, is 71.7 ms, against the 100 ms budget.

| Step | What | Status |
| --- | --- | --- |
| 1 | Types and the tick: `FundingConfig` and its admin action, per-market funding state, premium sampling, the tick in `apply`'s order, the `Funding` leaf and snapshots | **Done** |
| 2 | Settlement and equity: each position's recorded index, settling before every change to a position, pending funding in every margin path | **Done** |
| 3 | Outputs: account events, pending funding in `Positions`, the devnet config | **Done** |
| 4 | Gates: a reference model that settles every position at every interval, conservation, the liquidation reference and model with funding, scenarios | **Done** |
| 5 | Measurements: a tick's cost against positions, the worst block with a tick | **Done** |

## What steps 1–2 built

The code is in `crates/state/src/funding.rs`; its module comment describes the rules.

- **Types:** `types::system::FundingConfig` (interval, interest and cap in parts per 10⁹, impact notional), validated: an interval of at least a second, a cap of at most 100%, interest within the cap. `AdminAction::FundingConfig` sets or replaces it; reconfiguring keeps the index, and a new interval restarts the sampling. `merkle::Namespace::Funding`.
- **`apply`'s order:** channel collection, the inputs, the oracle step, then the funding step, then liquidation. A block with a tick writes its own block-level record with a `FundingTick` effect, so liquidation sees the new index.
- **Premium sampling:** each block, for each funded perp with a fresh mark, the impact bid and ask for the impact notional, walking up to 256 levels; the last level's fraction counts to 10⁻⁹ of a lot. Thin or stale, no sample.
- **The tick:** at a new interval, the rate from the interval's samples (unit-tested: no samples gives the interest; the interest pulls at most 5 bps; the cap; averages round down), the index advanced by rate × mark per lot. With no mark at a boundary, the interval rolls over without a charge.
- **Settlement:** `State::settle_funding` runs before every change to a position: both sides of every perp fill (closing orders included) and both sides of ADL. It pays the pending amount as a transfer with the protocol account and records `FundingSettled`. A position opening from flat records the current index, so it owes nothing for earlier intervals; a debug assertion checks every fill finds its position settled.
- **Equity:** pending funding counts in `State::margin` (order checks, withdrawals) and in the liquidation scan's ordered walk, so it reaches the bankruptcy price and ADL scores too. It's computed from the position as it stands, which is what settles.
- **Encoding:** the `Funding` leaf (config, index, premium sum and count, last interval, last rate); the `Position` leaf adds the recorded index once nonzero, so positions in markets without funding encode as before; the protocol account may hold a cash debt (the pool can pay out before collecting). Restore decodes and cross-checks all three.

## What step 3 built

- **Account events:** `td_node::Event::FundingSettled { market, amount }`, for every `FundingSettled` effect: during an input's fills (maker and taker alike, so a maker learns of funding settled when its resting order fills) and during end-of-block work (liquidation closes, ADL). Unit-tested.
- **`Positions`:** each row adds `pending_funding`, from the new `State::pending_funding(account, market)`; the session test checks it against the replica's.
- **The devnet:** both perps fund every 60 s (0.01% interest a minute, the rate capped at 0.3%, the premium measured on a 20-lot fill). The UI's positions table shows the funding due, and activity shows funding paid or received.
- **Checked on a local devnet:** a UI account bought 5 BTC-PERP lots (about 300,000 of notional). Its funding due went to −31 after the first minute and −61 after the second: 0.01% is 30 a minute, rounded up for a payer, plus the premium. Selling 1 lot settled it: "funding in market 4: paid 61" in its activity, the position at 4 lots with nothing due, and the three TDs on one digest. All four devnet process tests pass with the new genesis.

### Changed from the plan

- **Settlement goes through a pool.** Lazy settlement straight into each account's cash isn't conservative: a payer and its receiver settle at different times, so cash alone wouldn't balance between them. Settling against the protocol account makes every movement a transfer; the existing audit holds unchanged, and the pool's balance is the residue plus funding owed but not yet collected.
- **A `Funding` leaf of its own**, rather than fields in the oracle leaf.

## What step 4 built

- **The funding gate,** `state/tests/funding.rs`: a generated workload on a funded perp (every 3 s of block time; interest 1 bp, cap 20 bps). Makers quote around the index plus a skew that drifts within ±60 bps, so the premium moves and the rate sometimes caps; takers cross; the oracle goes quiet now and then for 4–11 s, so the mark goes stale. Collateral is ample, so nothing is liquidated (asserted), and the book after each block is the book funding sampled.
  - **An independent model**, written from the rules: its own impact prices and premium, its own rate, and every position accrued at every tick in exact units of 10⁻⁹ ("settles every interval").
  - **After every block:** each tick's rate and index equal the model's; each position's pending funding is the model's accrual rounded down; each settlement is too, and a position that changes with less than a unit owed settles nothing and drops the fraction.
  - **Conservation, after every block:** the pool (the protocol account's balance less its debt; this market has no fees) is exactly what was settled into it; and, net of what's still pending, it keeps a residue between 0 and one unit per settlement or open position.
  - Then replay from scratch and from a snapshot restored halfway.
- **Funding in the liquidation reference** (`state/tests/liquidation_ref`): pending funding in its margin, copied from the starting state, and its own settlement before both sides of every fill and both sides of ADL, in the engine's effect order. It now tracks and checks the protocol account too, which needed the trading fees credited to it.
- **The shock test with funding:** its two perps fund every 2 s, capped at 0.5%, enough to matter against traders' equity. The reference must still match every block's pass.
- **A hand-checked scenario,** `a_funding_tick_can_trigger_a_liquidation_in_the_same_block`.

## Measurements (`cargo run --release -p state --example liquidation_bench funding`)

Every account holds a position in each of 3 perps, all funded every 2 s, against a 300-level book each side with an impact notional that walks about 200 levels: the worst case for premium sampling. Funding has ticked twice first, so every position has funding pending.

| Positions | Empty block, no funding | Funded, no tick | Funded, tick | Scan alone, funded | 5,000 orders: no tick / tick |
| --- | --- | --- | --- | --- | --- |
| 100,000 | 1.6 ms | 1.7 ms | 1.7 ms | 1.7 ms | 14.8 / 13.9 ms |
| 1,000,000 | 16.0 ms | 17.3 ms | 17.1 ms | 17.1 ms | 32.7 / 33.0 ms |
| 3,000,000 | 49.6 ms | 53.1 ms | 53.2 ms | 53.4 ms | 71.5 / 71.7 ms |

- **The funding step itself is free:** premium sampling of a 200-level walk per side and the tick don't show; a block with a tick and one without take the same time, and the empty block is the scan.
- **Pending funding in the scan** costs about 1.2 ns per position: 7% at every size. *Changed in step 5:* the first version took 25% (47.7 → 59.7 ms at 3M), from an i128 division per position. The product usually fits in 64 bits, where division by a constant is a multiply; `funding::pending` now takes that path when it can, and falls back to i128 with the same rounding (unit-tested past 64 bits; every gate unchanged).
- **The worst block with a tick:** 71.7 ms at 3M positions with 5,000 one-lot crossing orders, within the 100 ms budget. (A noisier repeat, with the machine loaded, gave 88.8 ms, and its funding-free baseline rose by as much.)
- **Settlement on fills:** 100,000 one-lot orders at 10,000 accounts, 4,520 of them settling funding: 0.74 µs per order without funding and 0.75 with. Settlement happens at most once per position per interval, and costs a multiply and a transfer.

## Checks so far

| Check | Result |
| --- | --- |
| Without funding, nothing changes | **Pass.** Every existing test passes unchanged, including the shock test's golden digest (`236e1322…`, debug and release). (A first version inserted the new effect mid-enum, which shifted later effects' encoding and moved the golden; new variants now go at the end.) |
| A hand-checked scenario | **Pass.** `funding_accrues_lazily_and_settles_when_a_position_changes` in `state/tests/perps.rs`: a 2 s interval and an empty book, so the rate is the 0.015% interest, 0.15 per lot at a mark of 1,000. After the first tick, the 90-lot long's equity is 14 lower and the short's 13 higher, with no money moved; a trade between them settles both first (−14 and +13), leaving 1 of rounding with the protocol account; the second tick, on 60 lots each, is exactly 9 each way. Every amount was worked out by hand first. Replayed with a snapshot restore at every height. |
| Unit tests | **Pass.** Rounding (payers up, receivers down) and the rate formula. |
| Reference model (gate) | **Pass.** 3,000 blocks: 976 ticks (96 at the cap), 24 intervals rolled over on a stale mark without a charge, 7 blocks without a sample (a thin book), 11,936 settlements. Every tick, every position's pending funding and every settlement matched the model, after every block. 6 s. |
| Conservation (gate) | **Pass.** After every block of the gate: the pool equals the settlements exactly, and the residue net of pending funding stays within its bounds. `State::audit` after every block everywhere. |
| Liquidation with funding | **Pass.** The shock test with funding on: the reference matched every block's pass, including 812 funding settlements made inside passes (36, 124, 276 and 376 across the four shocks). Traders liquidated: 3.0%, 12.3%, 24.5%, 32.2%. The golden digest moved to `145af30e…`, the same in debug and release. |
| A funding tick triggers a liquidation | **Pass.** The mark falls to 936, leaving account 0 28 above maintenance; the next block's 5 bp tick leaves it owing 43 (42.12 rounded up), 15 short, and the same block's pass closes 1 lot at 930 after settling the 43, with a 10 fee. Worked out by hand first. *Found while writing it:* the interest moves the rate at most 5 bps from the average premium (the published formula), so with no premium samples the rate is at most 5 bps, whatever the interest is set to. The first draft of the scenario assumed a 10% tick from interest alone; the engine was right. |
| Determinism lint, fuzz target build | **Pass.** |
