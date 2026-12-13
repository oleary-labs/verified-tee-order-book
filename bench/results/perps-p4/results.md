# Perps P4 progress: funding

Dec 2026. In progress: steps 1–3 of 5 are done. Plan: [perps plan, chunk P4](../../../docs/verified-tee-order-book-perps-plan.md#chunk-p4-funding), where the eight decisions are recorded.

| Step | What | Status |
| --- | --- | --- |
| 1 | Types and the tick: `FundingConfig` and its admin action, per-market funding state, premium sampling, the tick in `apply`'s order, the `Funding` leaf and snapshots | **Done** |
| 2 | Settlement and equity: each position's recorded index, settling before every change to a position, pending funding in every margin path | **Done** |
| 3 | Outputs: account events, pending funding in `Positions`, the devnet config | **Done** |
| 4 | Gates: a reference model that settles every position at every interval, conservation, the liquidation reference and model with funding, scenarios | Next |
| 5 | Measurements: a tick's cost against positions, the worst block with a tick | |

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

## Checks so far

| Check | Result |
| --- | --- |
| Without funding, nothing changes | **Pass.** Every existing test passes unchanged, including the shock test's golden digest (`236e1322…`, debug and release). (A first version inserted the new effect mid-enum, which shifted later effects' encoding and moved the golden; new variants now go at the end.) |
| A hand-checked scenario | **Pass.** `funding_accrues_lazily_and_settles_when_a_position_changes` in `state/tests/perps.rs`: a 2 s interval and an empty book, so the rate is the 0.015% interest, 0.15 per lot at a mark of 1,000. After the first tick, the 90-lot long's equity is 14 lower and the short's 13 higher, with no money moved; a trade between them settles both first (−14 and +13), leaving 1 of rounding with the protocol account; the second tick, on 60 lots each, is exactly 9 each way. Every amount was worked out by hand first. Replayed with a snapshot restore at every height. |
| Unit tests | **Pass.** Rounding (payers up, receivers down) and the rate formula. |
| Conservation | `State::audit` after every block of the scenario. The full conservation gate (the pool equals the residue once everything settles) is step 4. |
| Determinism lint, fuzz target build | **Pass.** |
