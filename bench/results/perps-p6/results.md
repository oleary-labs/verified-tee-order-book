# Perps P6 results: workloads, scaling sweeps and the decision

Dec 2026. In progress: steps 1 to 3 are done; step 4 is proposed, not built. Plan: [perps plan, chunk P6](../../../docs/verified-tee-order-book-perps-plan.md#chunk-p6-workloads-scaling-sweeps-and-the-decision), where the nine decisions are recorded.

**In short** (Apple M4, 1M accounts, 3M positions, 200 ms blocks; not TDX):
- **Every profile misses the 100 ms worst-block budget,** from 101 ms (`mark-storm`) to 434 ms (`perfect-storm`). Realistic flow takes 86–113 ms in a typical block.
- **The liquidation scan is what saturates first.** It takes 75–109 ms a block at 3M positions with nobody to liquidate. Order processing isn't the problem: 660,000–990,000 inputs/s, against a budget of 250,000.
- **Shock blocks walk every account twice:** once to scan, and again to rank positions for ADL. The liquidations and deleveraging themselves take about 20 ms.
- **Above roughly 200,000 arrivals/s, orders become the larger cost.**

| Step | What | Status |
| --- | --- | --- |
| 1 | Generator, leverage model, realistic mixed profile, profile files | **Done** |
| 2 | Stress profiles and correctness gates | **Done** |
| 3 | Stage timing, bench command, local sweeps | **Done** |
| 4 | Any remedy the sweeps call for | Proposed below |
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

## Step 3: the sweeps

**Method.** `scripts/perps-sweep.sh` runs `vtob perps-bench`; the raw output is in [`m4/`](m4/). Each point replays the whole workload three times, and each block's times are its medians. 3 s of flow, 15 blocks. Maker depth grows with accounts (`maker_lots` = 20 × accounts), which keeps it at 3–8% of open interest as accounts grow. Machine: Apple M4, 32 GB, macOS 26.5.2, Rust 1.97.1, release profile with overflow checks. Other programs were running (load average 3–4).

**Noise.** The same realistic point at 1M accounts was measured five times across the sections. Its typical block came out at 86, 102, 110, 111 and 113 ms. Differences smaller than that between profiles mean little.

`apply` times below leave out the Merkle commit, which the raw output lists separately.

### Profiles, 1M accounts

Milliseconds in the worst block.

| Profile | `apply` | Inputs | Liquidation | Triggers | TWAPs | Output | Commit |
| --- | --- | --- | --- | --- | --- | --- | --- |
| mark-storm | 101 | 8 | 90 | 0 | 0 | 3 | 11 |
| realistic | 116 | 9 | 104 | 0 | 0 | 3 | 12 |
| twap-heavy | 117 | 9 | 91 | 0 | 9 | 7 | 31 |
| trigger-cluster | 126 | 10 | 93 | 12 | 0 | 11 | 47 |
| many-positions (8M positions) | 181 | 8 | 170 | 0 | 0 | 3 | 11 |
| funding-tick | 209 | 88 | 99 | 0 | 0 | 22 | 72 |
| price-shock | 327 | 8 | 288 | 13 | 0 | 17 | 55 |
| correlated-shock | 377 | 9 | 338 | 13 | 0 | 17 | 58 |
| perfect-storm | 434 | 84 | 293 | 9 | 9 | 39 | 117 |

- `funding-tick` and `perfect-storm` put about 70,000 inputs in one block. The funding step itself takes 0.02 ms.
- The plan's budget case is 5% of accounts liquidatable. `correlated-shock` reaches 6.8%; `price-shock` only 1.9%.
- **Shocks last many blocks.** In `correlated-shock`, 68,000 accounts need liquidating. The cap of 4,096 works through about 2,000 accounts a block, so 60,000 still wait a second later.

### Where a shock block's time goes

From timers added to a throwaway copy of the engine, one run per profile:

| Part of the liquidation stage | price-shock | correlated-shock | perfect-storm |
| --- | --- | --- | --- |
| Scan: who is below maintenance | 92–122 ms | 103–106 ms | 101–103 ms |
| Ranking those accounts | 1–2 ms | 6–7 ms | 6–7 ms |
| ADL: scoring every open position | 133–152 ms | 145–152 ms | 142–148 ms |
| ADL: sorting the scores | 13–31 ms | 44–49 ms | 44–51 ms |
| Deleveraging itself | 1–20 ms | 15–19 ms | 14–18 ms |
| Closing orders | 0–14 ms | 1–6 ms | 1–5 ms |

Scoring is the same walk as the scan, made slower by recording a score for each of 3M positions, of which a block uses a few thousand. **Lowering the liquidation cap wouldn't help:** both walks run in full whatever the cap is.

### Scaling, realistic flow

| Accounts | Typical block | of which scan stage | Restore, 8 threads |
| --- | --- | --- | --- |
| 10,000 | 9 ms | 1 ms | 0.04 s |
| 100,000 | 18 ms | 9 ms | 0.4 s |
| 300,000 | 37 ms | 27 ms | 1.3 s |
| 1,000,000 | 111 ms | 101 ms | 5.4 s |

Restore is from an image already in memory, and is well inside its 30 s budget.

| Positions, 1M accounts, 16 perps | Typical block | of which scan stage |
| --- | --- | --- |
| 1M | 64 ms | 52 ms |
| 3M | 104 ms | 92 ms |
| 10M | 256 ms | 243 ms |

About 30 ms for a million accounts, plus 21 ms per million positions.

| Arrivals/s, 1M accounts | Typical block | Inputs | Scan stage |
| --- | --- | --- | --- |
| 20,000 | 86 ms | 8 ms | 75 ms |
| 100,000 | 150 ms | 44 ms | 94 ms |
| 300,000 | 261 ms | 135 ms | 94 ms |
| 600,000 | 448 ms | 284 ms | 97 ms |

- **Markets:** 8, 50 and 200 perps give typical blocks of 110, 111 and 124 ms.
- **Oracle sources:** 3, 5 and 9 make no measurable difference.
- **Positions held by the ordering account** (20,000 accounts, 200 perps): 1, 10, 50 and 200 positions give 624,000, 589,000, 528,000 and 449,000 inputs/s.

### Against the budgets

| Budget | Result |
| --- | --- |
| `apply` on realistic flow ≥ 250,000 inputs/s | **Pass** for the input stage, at every size tested. Over all of `apply` at 1M accounts, the fixed cost of the scan dominates: 215,000/s at 100,000 arrivals/s, 433,000/s at 600,000. |
| Margin check independent of account count, linear in own positions | **Pass**: 992,000 inputs/s at 10,000 accounts and about 800,000 at 1M, with other memory effects included; 39% more time per input from 1 to 200 positions |
| Worst shock block ≤ 100 ms at 1M accounts | **Fail**: 327–434 ms |
| Change-set leaves per mark move O(1) plus liquidations | Not isolated. `mark-storm`, with three times the sources and twice the quotes, changes no more leaves than realistic flow. |
| Snapshot restore ≤ 30 s at 1M accounts | **Pass**: 5.4 s |

### An earlier number to correct

P3 reported its synthetic scan at 17 ns a position, 51 ms at 3M. The same bench now gives 21 ns and 64 ms. Funding, added in P4, explains about 7%; the rest wasn't investigated. The realistic state costs more again, at 75–109 ms.

## Step 4: proposal

Estimates, from the timings above and the 3.2× that four threads gave P3's synthetic scan. Nothing here is built.

1. **Scan in parallel.** Split accounts into ranges, scan each on its own thread, and join the results in account order. The walk only reads, so the outcome doesn't depend on the number of threads. About 100 → 30 ms.
2. **ADL ranking in parallel, keeping only the top of each queue.** Each thread keeps the best few thousand positions per market and side, and the merged list is sorted. If a queue runs out, it's rebuilt deeper from the same scores, so the order of deleveraging must come out exactly as now. About 190 → 35 ms.
3. **Then rerun the gates and the sweep,** with a new gate that every thread count gives identical results.

| Worst block | Now | Estimate after 1 and 2 |
| --- | --- | --- |
| realistic | 116 ms | 45 ms |
| many-positions (8M) | 181 ms | 65 ms |
| funding-tick | 209 ms | 140 ms |
| price-shock | 327 ms | 130 ms |
| correlated-shock | 377 ms | 135 ms |
| perfect-storm | 434 ms | 235 ms |

Ordinary blocks would fit. Shock blocks would still miss by about a third, and blocks of 70,000 orders would still miss. Candidates after that, if wanted: keeping positions in a flat array rather than a B-tree, which would speed up the walk itself; a cap on inputs per block; or a higher budget for rare blocks.
