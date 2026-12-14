# Perps P6 results: workloads, scaling sweeps and the decision

Dec 2026. In progress: steps 1 and 2 are done. No performance numbers yet; they come with step 3. Plan: [perps plan, chunk P6](../../../docs/verified-tee-order-book-perps-plan.md#chunk-p6-workloads-scaling-sweeps-and-the-decision), where the nine decisions are recorded.

| Step | What | Status |
| --- | --- | --- |
| 1 | Generator, leverage model, realistic mixed profile, profile files | **Done** |
| 2 | Stress profiles and correctness gates | **Done** |
| 3 | Stage timing, bench command, local sweeps | Stage hook built; the rest is next |
| 4 | Any remedy the sweeps call for | |
| 5 | TDX run, decision, write-up | |

## What step 1 built

- **The generator** (`crates/workload/src/perps.rs`): integer-only and seeded, with its own log format (magic `VTOBPERP`, version 1). The spot generator, its logs and their pinned digests are untouched. The log's header carries every parameter, so a log made with overrides replays without the file that set them.
- **Setup by real trades:** accounts deposit collateral, then open positions against each other at each perp's starting price. The first maker in each market takes any imbalance. Then come the makers' ladders, protective stops and TWAPs.
- **Leverage:** drawn per account. By default 45% of accounts are at 1–3×, 35% at 3–10×, 15% at 10–20× and 5% at 20–38×, split over 1–5 perps. Collateral is log-uniform from 10^6 to 10^10 quote units, and 20% of traders hold half of theirs in a spot asset.
- **The realistic profile** (`realistic`; `perps-mixed` was taken by an older pinned profile): maker requotes 60% of arrivals, takers 20%, retail 12%, spot trades 6%, and the rest triggers, deposits, TWAPs and cancel-alls. These shares are assumptions, not fitted to any venue.
- **Profile files:** `vtob gen-perps --profile <name> --profile-file <path>` overrides any parameter, one `name = value` a line. An unknown name is an error. `vtob info` lists what was overridden. `bench/private/` is git-ignored.
- **The adapter** (`crates/adapter/src/perps.rs`): cuts a log into state machine blocks. Empty block windows are kept, so triggers, TWAPs and funding run on time.

**Maker depth was changed after a first look.** With levels of up to 20,000 lots, 37% of makers' cancels (21,915 of 59,581, at 10,000 accounts) found their order already filled. That is unlike a real venue, and a missed cancel is cheaper than a real one, so it would have flattered the throughput numbers. Levels are now up to 200,000 lots, and 8% miss.

## What step 2 built

**Profiles:** `price-shock`, `correlated-shock`, `mark-storm`, `funding-tick`, `many-positions`, `trigger-cluster`, `twap-heavy` and `perfect-storm`, which puts a correlated 10% fall, a stop cluster, due TWAPs, a funding tick and a burst of orders in one block.

**A stage hook:** `State::apply_observed` calls back as each stage of `apply` ends, with the state at that point. `apply` is the same code with an empty callback. The bench will read its clock there, so none enters the state machine. The gates use it to check each stage from the state it really started from, instead of cloning the state and applying the block twice.

| Gate | Result | Evidence |
| --- | --- | --- |
| Seeded, versioned, byte-identical logs | **Pass** on macOS arm64 | `workload/tests/perps.rs` pins a digest per profile. Not yet run on Linux x86_64: CI runs only on `main`. |
| Every P1–P5 gate on every profile | **Pass** | `state/tests/perps_profiles.rs`, described below |
| Margin model with funding on | **Pass** | `state/tests/perps_model.rs`, 3M inputs in 81 s: 122,717 funding ticks, 10,275 closing orders, 1,186 deleveragings, 8,490 settlements inside liquidation passes. This closes a gap left by P4, whose model ran without funding. |

**What the profile gate checks, every block:** oracle quotes, indexes and marks; which triggers fire and in what order; funding ticks, settlements and pending amounts; every liquidation effect and balance; no account left below maintenance without a recorded reason; conservation. Then it replays the log from scratch, and from snapshots. It runs small (300 accounts, 4 perps, 4 s), with caps of 25 liquidation orders and 60 scheduled orders and with thin books, so that the caps and ADL are reached. Each profile must also do a minimum of what it's named for.

| Profile | Triggers fired | Closing orders | Deleveragings | Takeovers | TWAP children | Funding ticks |
| --- | --- | --- | --- | --- | --- | --- |
| realistic | 0 | 0 | 0 | 0 | 108 | 4 |
| price-shock | 39 | 22 | 35 | 2 | 109 | 4 |
| correlated-shock | 116 | 54 | 60 | 11 | 107 | 4 |
| mark-storm | 0 | 0 | 0 | 0 | 107 | 4 |
| funding-tick | 0 | 0 | 0 | 0 | 110 | 8 |
| many-positions | 0 | 0 | 0 | 0 | 106 | 4 |
| trigger-cluster | 297 | 0 | 0 | 0 | 107 | 4 |
| twap-heavy | 0 | 0 | 0 | 0 | 600 | 4 |
| perfect-storm | 300 | 57 | 64 | 15 | 600 | 8 |

**With a speed bump:** no profile has one on, so the gate also runs `perfect-storm` with 2 blocks on every perp. It passes: 71 closing orders, 300 triggers fired, and 83 queued orders cancelled by liquidation.

**Do the checks bite?** Seven bugs were planted in the engine, one at a time, and the profile gate caught all seven: trigger order within a price, the trigger cap one short, a funding index off by one unit, pending funding rounded the wrong way, the wrong source picked for the index, a mark that ignores the basis, and the liquidation cap one short.

**No engine bugs were found.** Three problems in the tests themselves were, and are fixed:
- The funding reference assumed a tick size of 1, the only size P4 tested. The margin model has a market with tick 3, so funding is now checked there too.
- The liquidation reference didn't model TWAPs ending, or speed-bump orders being cancelled, when their owner is liquidated. It now does both, and the runs above exercise both.
- After funding was added, the margin model's check on spot locks compared an order with funding that ticked later in the same block. It showed only in the 3M-input run.

**Not covered by these gates:** withdrawals, and TWAPs cancelled by their owner. The P1 and P5 tests still cover them.
