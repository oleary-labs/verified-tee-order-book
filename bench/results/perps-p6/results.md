# Perps P6 results: workloads, scaling sweeps and the decision

Dec 2026. In progress: steps 1 to 4 are done; step 5, the TDX run and the decision, is next. Plan: [perps plan, chunk P6](../../../docs/verified-tee-order-book-perps-plan.md#chunk-p6-workloads-scaling-sweeps-and-the-decision), where the nine decisions are recorded.

**In short** (Apple M4, 1M accounts, 3M positions, 200 ms blocks; not TDX):
- **Realistic flow now takes about 32 ms a block,** against a 100 ms budget for the worst block. Before step 4 it took 86–113 ms, and every profile missed.
- **What changed:** the liquidation scan and the ADL ranking, which walk every account, run on four threads. The results are identical at every thread count.
- **Four of nine profiles still miss:** one market falling 10% (123 ms), all markets falling (135 ms), a 70,000-input burst (132 ms), and everything at once (273 ms).
- **Orders are now the limit in ordinary blocks.** They run at 700,000–930,000 inputs/s, against a budget of 250,000. At 1M accounts, about 145,000 arrivals/s would fit the 100 ms budget.

| Step | What | Status |
| --- | --- | --- |
| 1 | Generator, leverage model, realistic mixed profile, profile files | **Done** |
| 2 | Stress profiles and correctness gates | **Done** |
| 3 | Stage timing, bench command, local sweeps | **Done** |
| 4 | Any remedy the sweeps call for | **Done** |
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

These are the numbers before step 4, which led to it.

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

## Step 4: both walks in parallel

**What was built** (`crates/state/src/liquidate.rs`):

- **The scan and the ADL scores run on several threads.** Accounts are split into eight parts per thread, and threads take parts as they finish, since accounts hold different numbers of positions and cores differ in speed. The walks only read, and their parts are joined in account order. Everything that changes state stays on one thread.
- **ADL queues are sorted 4,096 entries at a time.** The rest are kept unsorted and drawn on if a queue runs low, so the order is the same as sorting everything.
- **Four threads by default** (`State::set_walk_threads`), and one below 10,000 accounts. The setting isn't part of the state, so replicas may differ in it.

**How we know the results are unchanged:**

| Check | Result |
| --- | --- |
| Every profile with 1, 2, 3 and 7 threads, and ADL batches of 1, 3 and 64 | **Pass**: every output of every block is the same (`state/tests/perps_profiles.rs`) |
| `perfect-storm` at 1M accounts with 1, 3 and 8 threads | **Pass**: the same final state root |
| Margin and liquidation model, 3M inputs | **Pass**. It has 12 accounts, so it checks the batched queues and not the threads. |
| The sweep before and after | The same inputs, closes, ADL and deferrals in every row |
| Planted bugs | Three of four caught: ties in the wrong order, leftover scores dropped, an account skipped between parts. The fourth, joining parts out of order, can't change the outcome: both users of the result sort it fully. |

**Results.** The same sweep, four threads; raw output in [`m4-parallel/`](m4-parallel/).

| Worst block, 1M accounts | Before | After | Within 100 ms |
| --- | --- | --- | --- |
| mark-storm | 101 ms | 30 ms | Yes |
| realistic | 116 ms | 31 ms | Yes |
| twap-heavy | 117 ms | 45 ms | Yes |
| many-positions (8M positions) | 181 ms | 52 ms | Yes |
| trigger-cluster | 126 ms | 54 ms | Yes |
| price-shock | 327 ms | 123 ms | **No** |
| funding-tick | 209 ms | 132 ms | **No** |
| correlated-shock | 377 ms | 135 ms | **No** |
| perfect-storm | 434 ms | 273 ms | **No** |

In `perfect-storm` the first shock block takes 273 ms, and the four after it 137–148 ms.

| Typical block, realistic flow | Before | After |
| --- | --- | --- |
| 10,000 accounts | 9 ms | 9 ms |
| 100,000 accounts | 18 ms | 12 ms |
| 300,000 accounts | 37 ms | 17 ms |
| 1M accounts | 111 ms | 32 ms |
| 1M accounts, 10M positions | 256 ms | 68 ms |
| 1M accounts, 100,000 arrivals/s | 150 ms | 74 ms |
| 1M accounts, 300,000 arrivals/s | 261 ms | 188 ms |
| 1M accounts, 600,000 arrivals/s | 448 ms | 362 ms |

**By thread count,** worst `correlated-shock` block, single runs: 300 ms on one thread, 199 on two, 142–162 on four, 133 on eight. The M4 has four performance cores. One thread already beats the old 377 ms, because the queues no longer sort everything.

**Tried and dropped:** looking markets up by direct index in the walks instead of in a tree. It was no faster (160 ms), so the walk's cost is probably reaching memory.

### What's left in the blocks that miss

| Worst block | Inputs | Triggers | Liquidation | Output | TWAPs |
| --- | --- | --- | --- | --- | --- |
| price-shock | 10 ms | 13 ms | 85 ms | 15 ms | 0 |
| correlated-shock | 10 ms | 13 ms | 95 ms | 17 ms | 0 |
| funding-tick | 90 ms | 0 | 20 ms | 22 ms | 0 |
| perfect-storm | 96 ms | 10 ms | 115 ms | 42 ms | 10 ms |

In a shock, the liquidation stage is about 24 ms of scan, 6 of ranking, 35 of ADL scoring, 9 of building queues and 20 of liquidating.

**Options, none built:**
1. **Score during the scan when ADL looks likely,** for example when the last block had some. One walk instead of two; about 20 ms off a shock block after the first. Results can't change, since a wrong guess only costs time.
2. **Lower caps** on liquidations and fired triggers. Roughly 10–15 ms at half of each, but shocks then take longer to work through, and they already last for seconds.
3. **A cap on inputs per block,** for bursts. At 700,000/s, 70,000 inputs can't fit in 100 ms with everything else.
4. **Accept rare blocks over 100 ms.** The budget is half of a 200 ms block interval. Only the first block of `perfect-storm` is longer than the interval itself.
