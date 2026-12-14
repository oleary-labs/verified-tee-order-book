# Perps P5 results: order features and ordering

Dec 2026. Done: all five steps, and a per-block cap on triggers and TWAP children that the measurements called for. Plan: [perps plan, chunk P5](../../../docs/verified-tee-order-book-perps-plan.md#chunk-p5-order-features-and-ordering), where the nine decisions are recorded.

**In short:**
- **Waiting costs nothing measurable:** a block that fires nothing takes the same 0.2–0.3 µs with 1M triggers resting as with none, and TWAPs that aren't due add nothing.
- **Firing costs about 1.5–1.9 µs each,** for a trigger or a TWAP child, so uncapped, 100,000 triggers at one price took about 150 ms, over the 100 ms budget before the liquidation scan is counted. **A shared cap of 8,192 a block now holds that to 10–15 ms,** with the rest running over the next 12 blocks.
- **A 2-block speed bump** costs ordinary flow 12–16% more `apply` time per input and 22% more changed leaves.

| Step | What | Status |
| --- | --- | --- |
| 1 | Self-trade prevention defaults to cancel-maker; reduce-only | **Done** |
| 2 | Triggers: stop and take-profit orders fired by the mark | **Done** |
| 3 | TWAP: parent orders that emit one child per scheduled block | **Done** |
| 4 | Speed bump: taker orders wait `N` blocks in a committed queue | **Done** |
| 5 | Measurements: the trigger scan per mark move, TWAP scheduling, block composition under the speed bump | **Done** |

## What step 1 built

- **Self-trade prevention:** the book already implemented all three modes, and the naive reference book in its differential test already covered them. What changed:
  - The devnet's gateway bots and UI orders now send cancel-maker.
  - The differential test's generator now draws cancel-maker most often (4 in 6), cancel-taker and cancel-both 1 in 6 each. Every book test passes unchanged; no golden digest depended on the mix.
  - The design doc's matching rules and `Stp`'s comment, which said only cancel-taker was implemented.
  - Unchanged on purpose: the adapter's and workload's seeded corpora (pinned by golden digests), liquidation closes (the account's own orders are cancelled first, so the mode can't apply), and benchmark fixtures.
- **Reduce-only:**
  - Bit 5 of `side_kind` (`SideKind::reduce_only`, `is_reduce_only`); bits 6–7 stay reserved. Existing bytes decode as before.
  - A new rejection code, `Code::ReduceOnly`, appended so earlier codes' encodings don't move.
  - `State::reduce_only_qty`: the order must be IOC or market, in a perp market, on the side that shrinks the position; its quantity is clipped to the position. It fills in the input that places it, so nothing else can change the position first: it can't overshoot, and it never rests.

## What step 2 built

The code is in `crates/state/src/trigger.rs`; its module comment describes the rules.

- **Types:** `types::account::TriggerOrder` (market, direction, trigger price, the order's `side_kind`, protection limit and quantity) and `TriggerDirection`; account operations `PlaceTrigger` and `CancelTrigger`, appended after the existing ones. The account-operation envelope (176 bytes) holds them; order envelopes are unchanged.
- **Placing:** a perp market with a mark; an IOC or market order (optionally reduce-only); prices and quantity in range; on the far side of the mark (a trigger that would fire at once is refused); at most 64 per account. A new rejection code, `Code::Trigger`, appended. The trigger is named by its operation's nonce.
- **The trigger book:** resting triggers by (account, ID), and an index by (market, direction, price, account, ID), so a mark move reads only the triggers it crossed: a range query each way.
- **Firing:** a new end-of-block step after the oracle step and before funding and liquidation, on each perp's fresh mark. Every crossed trigger fires, by trigger price, then account and ID, placing its order through the same path as an input's (`State::place_order`, extracted for this), as order `OrderId::Nonce(trigger)`. Reduce-only orders are clipped then; margin is checked then. A fired trigger is gone, accepted or refused. Its block-level record holds the order's fills, then `TriggerFired` with the order's status.
- **Cancelling:** `CancelTrigger`, or a cancel-all in the trigger's market, which records `TriggerCancelled`.
- **State encoding:** a `Trigger` leaf per trigger under `accounts_root`; restore rebuilds both maps and checks each trigger's market, kind, quantity and the per-account limit.
- **Outputs:** account events `TriggerFired` (with the order's status) and `TriggerCancelled` (by a cancel-all); a `Triggers` session request listing an account's resting triggers; the devnet's activity text. The devnet UI doesn't place or list triggers yet.

## What step 3 built

The code is in `crates/state/src/twap.rs`; its module comment describes the rules.

- **Types:** `types::account::TwapOrder` (market, the children's `side_kind`, protection limit, total, slices, interval in blocks); account operations `PlaceTwap` and `CancelTwap`, appended; `merkle::Namespace::Twap`.
- **Placing:** an IOC or market order kind (optionally reduce-only), a total of 1 to 2^48 lots, 1 to 1,000 slices, an interval of 1 to 10,000 blocks; at most 16 live per account. A new rejection code, `Code::Twap`, appended. The TWAP is named by its operation's nonce. Any market: a spot child locks what it could spend, like any order.
- **Children:** a new start-of-block step after channel collection and before the inputs. Each TWAP due emits one child, by account and ID: what's still unfilled over the slices left, rounded up, so a short slice is caught up later. It's placed through the same path as an input's (`State::place_order`), as order `OrderId::Nonce(twap)`: children never rest, so the shared ID can't collide, and each is told apart by its block. The first child runs the block after the TWAP is placed. A child refused, or filling nothing, is a failure.
- **Ending** (`TwapEnd`): completed (last slice, or the total filled); cancelled by its owner; by a cancel-all in its market; by its owner's liquidation (the pass ends the account's TWAPs before closing anything); or failed, after 3 failures.
- **State encoding:** a `Twap` leaf per live TWAP (its order, next height, children run, lots filled, failures) under `accounts_root`; restore rebuilds the schedule and checks each TWAP is valid, unfinished and scheduled after the image's height, and the per-account limit.
- **Outputs:** effects `TwapPlaced`, `TwapSlice` (quantity, lots filled, status) and `TwapEnded`; account events for slices and endings (a cancel by the TWAP's own operation is that operation's outcome); a `Twaps` session request with each TWAP's progress and next height; the devnet's activity text. The devnet UI doesn't place or list TWAPs yet.
- **Also in this step:** `rustfmt` and clippy are now installed, and clippy's warnings in the crates this work touched are fixed (style only: type aliases for three complex types, a collapsed `if`, `is_multiple_of`, a range check, a saturating subtraction, a redundant closure, an index loop).

## What step 4 built

The code is in `crates/state/src/speed.rs`; its module comment describes the rules.

- **Configuration:** `AdminAction::SpeedBump { market, blocks }`, 0 to 20 blocks, per market, default 0. The market leaf carries it only when nonzero, so markets without one encode as before. The devnet's perps get 2 blocks (400 ms).
- **What waits:** a limit, IOC or market order, from an input or a channel, from a fired trigger, or a TWAP child. Post-only orders and cancels apply at once; liquidation closes never wait (they don't go through order placement).
- **On arrival:** the order is checked and reserves what a resting order would, through the same structures: a perp order's lots on its side (in the open-order index and the slot's resting lots, so the margin check, the liquidation scan and the bankruptcy price all count it), a spot order's lock. A reduce-only order must be valid then, and is clipped when it runs. It waits in a committed queue keyed by (target height, height queued, position in that block); the position counts from 0 each block, so it needn't be committed. `Effect::Queued` records the height it runs at.
- **At the start of block `h + N`,** after channel collection and before the TWAP step, each due order releases its reservation and is placed through the ordinary path (`State::place_order`), checked again against that block's state; expired by then, or failing, it's refused (`Effect::QueuedReleased` with its status), never executed.
- **Cancelling a queued order:** by its ID (a `Cancel` checks the queue first), by a cancel-all in its market, or by its owner's liquidation; the reservation is released.
- **Triggers** fired in a market with a speed bump queue their order (`TriggerFired` records the queueing; `QueuedReleased` the result).
- **TWAP** keeps at most one child in flight: a child due while the last is still queued waits a block, so the next child's size counts the last one's fill. Ending a TWAP cancels its queued child. (`Twap` gains an `in_flight` flag.)
- **State encoding:** a `Queued` leaf per queued order under `orders_root`. Restore re-establishes each reservation (a perp order's lots, a spot order's lock, recomputed from the order) and checks each is due after the image's height and doesn't clash with a resting order. The audit counts queued reservations alongside resting orders.
- **Outputs:** account events `OrderQueued` and `OrderReleased`; the devnet's activity text.

### The per-block cap, after step 5

- **One cap for fired triggers and TWAP children:** `AdminAction::ScheduledCap`, default 8,192, at least 2, in the global leaf only when it isn't the default.
- **Triggers past the cap have still fired.** They run in the next blocks wherever the mark goes. Each market and direction records how far the mark got while some still wait (a `TriggerDue` leaf), not each trigger, so marking any number is constant work. Until they've run, a new trigger inside that range is refused, since it would look fired.
- **Order:** triggers now run in the order the mark reached them, rising for `Above` and falling for `Below`. *Changed from step 2,* which ran both by rising price: under a cap, a falling market's newest, deepest stops would have kept jumping ahead of older ones. Markets take turns to go first.
- **TWAPs get at most half the cap,** longest overdue first. They run earlier in the block, so sharing it all would let enough live TWAPs hold back every stop.
- **A queued TWAP child** no longer makes its TWAP poll each block: the next child is scheduled no sooner than that one runs.
- **Not built:** telling an owner that a fired trigger is waiting behind the cap. `TriggerFired` comes when it runs.

### Fixed after step 4

**Two more gaps in the speed bump's queue,** found while adding the cap; both have tests that failed before the fix:
- **Malformed orders were queued.** The zero and range checks are the book's, which a queued order doesn't reach until it runs. They now apply on arrival. Found by fuzzing, as an order for zero lots that broke the audit.
- **A reduce-only order reserved its full size, not the position's.** A stop to sell 200 against a long of 90 needed margin for a short of 110, and could be refused: a stop-loss that didn't fire. It's now clipped when queued, and again when it runs; if the position grew in between, it closes only what was queued.


**Cancelling a TWAP's queued child stranded the TWAP.** The child shares the TWAP's ID, so a plain `Cancel` by that ID took the child out of the queue but left the TWAP waiting for it: it was rescheduled every block and never traded again. Cancelling the child now clears the wait, and the slice is retried at the TWAP's next block; `CancelTwap` is still what ends the TWAP. Found by re-reading the code for step 5, not by a test; `cancelling_a_queued_twap_child_does_not_strand_the_twap` failed before the fix. Restore now also refuses a snapshot where a TWAP's wait and the queue disagree.

## Measurements

`cargo run --release -p state --example liquidation_bench triggers twaps bump`. Apple M4, one thread, release with overflow checks, not on TDX. The machine had background load (load average 2–4); ranges are over three runs. The liquidation pass is off, so each step shows on its own: at 3M positions, add about 50 ms for the scan.

### Triggers

A block with one quote that crosses nothing takes 0.2–0.3 µs with 0, 10,000, 100,000 or 1,000,000 triggers resting: the book is a range query. When the mark crosses many at once (each a one-lot buy that fills, with 100,000 more resting):

| Crossed in one block | Fire at once | Each | With a 2-block bump: queueing | With the bump: running |
| --- | --- | --- | --- | --- |
| 1,000 | 1.4–1.6 ms | 1.4–1.6 µs | 0.8 ms | 1.4–1.5 ms |
| 10,000 | 17–19 ms | 1.7–1.9 µs | 10 ms | 18–19 ms |
| 100,000 | 146–155 ms | 1.5 µs | 105–118 ms | 142–144 ms |
| 400,000 | 571–580 ms | 1.4 µs | 490–513 ms | 553–587 ms |

### TWAP

| Live | Block with none due | All due in one block | Each |
| --- | --- | --- | --- |
| 1,000 | 0.1 µs | 1.5–1.7 ms | 1.5–1.7 µs |
| 10,000 | 0.1 µs | 19 ms | 1.9 µs |
| 100,000 | 0.1 µs | 164–165 ms | 1.6 µs |

### Block composition under the speed bump

Synthetic flow in one perp: 5,000 inputs a block (60% post-only quotes, 25% cancels, 15% IOC), every tenth block a burst of 25,000.

| Bump | Median block | Largest block | Per input | Leaves per input | Delayed orders run per block, median / largest |
| --- | --- | --- | --- | --- | --- |
| 0 | 11–12 ms | 55–59 ms | 2.1–2.2 µs | 1.94 | – |
| 1 | 12–13 ms | 45–49 ms | 2.3–2.5 µs | 2.37 | 756 / 3,859 |
| 2 | 13–14 ms | 46–49 ms | 2.4–2.5 µs | 2.37 | 756 / 3,859 |
| 5 | 13 ms | 48–60 ms | 2.4–2.5 µs | 2.33 | 753 / 3,859 |

- **The delay shifts a burst, it doesn't pile bursts up:** orders queued in one block run together `N` blocks later, so a block's delayed orders are the takers of one earlier block.
- **The extra cost** is queueing, the second check, and a queue leaf written twice.
- **A clump coming due with 5,000 ordinary inputs:** 6–7 ms for 1,000 orders, 24–26 ms for 10,000, 177–208 ms for 100,000.

### What this says

Inputs are bounded by block size, but triggers and TWAP children aren't. The per-account limits (64 triggers, 16 TWAPs) don't help: the 100,000-trigger case is 25,000 accounts with four each, and stops cluster at round prices. With about 50 ms of scan at 3M positions, a block has room for roughly 30,000 of them. That called for a cap. The tables above are uncapped.

### With the cap

The same crossings at the default cap of 8,192, over three runs (load average about 5):

| Crossed in one block | Costliest block | Blocks to run them all |
| --- | --- | --- |
| 10,000 | 15–16 ms | 2 |
| 100,000 | 11 ms | 13 |
| 400,000 | 10–14 ms | 49 |

At 200 ms a block, the last of 100,000 stops runs about 2.4 s after the first, and of 400,000 about 10 s.

### Not measured

TDX; the commit cost of the extra leaves; a trigger cascade and a liquidation shock in the same block; P6's workloads.

## Checks

| Check | Result |
| --- | --- |
| `side_kind` encoding | **Pass.** `types/tests/roundtrip.rs`: every byte decodes exactly when bits 6–7 are clear and the STP mode is valid; reduce-only round-trips; a byte with bit 6 set is refused. Random round-trips now include reduce-only. |
| Reduce-only scenario | **Pass.** `reduce_only_orders_are_clipped_to_the_position_they_reduce`: refused on the side that would add, with no position, on a limit order, and in a spot market; a reduce-only sell of 200 against a 90-lot long sells exactly 90 into a 150-lot bid, leaves both flat with nothing cancelled over, and the bid's 60 lots rest. Replayed through a restore at every height. |
| Cancel-maker on a perp | **Pass.** `cancel_maker_removes_the_stale_resting_order`: an account's IOC buy cancels its own resting ask (`SelfTrade`), then goes unfilled; the slot's resting lots follow the book (the audit runs every block), and replay agrees. |
| Book differential, all three modes | **Pass**, with cancel-maker now the most common. |
| A stop fires once, when crossed | **Pass.** `a_stop_fires_once_when_the_mark_crosses_it`: a reduce-only stop below 950 (to sell 200) and a take-profit above 1,100 on a 90-lot long. At 960 nothing fires; at 945 the stop fires once, clipped to 90, filled at 940 against a bid, leaving both sides flat; the take-profit keeps resting; at 930 nothing fires again. Replayed through a restore at every height, so resting triggers survive snapshots. |
| Refusals, cancels, order, used up | **Pass.** `triggers_are_checked_cancelled_ordered_and_used_up`: refused when it would fire at once, as a limit order, in a spot market, and cancelling a trigger the account doesn't have; cancelled by its owner and by a cancel-all; three triggers crossed in one block fire by trigger price (950, 955, 990); one whose order can't be margined (a mark of 940 leaves its owner 4,600 of equity against 8,930) fires, is refused with `Funds`, and is used up; one whose order meets only its owner's own ask cancels it (cancel-maker). Replayed through restores. |
| Trigger events | **Pass.** A unit test in `td_node::events`: fired and cancel-all cancellations reach their owner; a cancel by the trigger's own operation is that operation's outcome. |
| TWAP children at their scheduled heights | **Pass.** `a_twap_emits_its_children_at_their_scheduled_heights`: 30 lots in 3 slices every 2 blocks emit children at exactly start + 1, + 3 and + 5, and in no block between; the first finds 5 lots, so the next are ⌈25 / 2⌉ = 13, then 12; then it completes, the position 30. Replayed through a restore at every height, so the schedule survives snapshots. |
| TWAP endings | **Pass.** `twaps_end_on_failures_cancels_and_liquidation`: refused as a limit kind, with zero slices, and cancelling one the account doesn't have; three children in a row with nothing to fill end it (`Failed`); cancelled by its owner and by a cancel-all; and liquidation ends a live one (`Liquidated`). Replayed through restores. |
| TWAP events | **Pass.** A unit test in `td_node::events`: slices and endings reach the owner; a cancel by its own operation doesn't repeat as an event. |
| Takers wait, cancels don't | **Pass.** `the_speed_bump_delays_takers_but_not_cancels`, 2 blocks: an IOC buy at `h` is queued until `h + 2`; the maker's cancel-all at `h + 1` pulls the stale ask, so at `h + 2` the buy finds nothing. A queued 90-lot buy reserves its 9,000 of initial margin, so a 20-lot buy in the same block is refused (`Funds`); the mark then rises to 1,200, and the 90-lot buy is refused when it runs (it would need 10,800), never executed. A queued order cancelled by its ID releases its reservation and never runs. A liquidation close fills in the block the mark falls. |
| Locks and triggers | **Pass.** `queued_orders_hold_their_locks_and_fired_triggers_wait`: a queued spot sell holds its 10-BTC lock for its block, then releases it; a reduce-only stop fires at 945, its order queued, and the position closes two blocks later, not before. |
| TWAP with a speed bump | **Pass.** `a_twap_waits_for_its_queued_child`: a 2-block bump and a 1-block interval give children emitted at + 1, + 3, + 5, each resolving 2 blocks after, 10 lots each, then completed at 30: never more than one in flight, never overfilled. |
| Snapshots | All three replay through a restore at every height, including heights with orders queued. |
| Queue events | **Pass.** A unit test in `td_node::events`. |
| Cancelling a queued TWAP child | **Pass** after the fix above: the TWAP goes on and fills its 30 lots. Replayed through restores. |
| Triggers against a model, with the cap | **Pass.** `state/tests/triggers.rs`: 4,500 blocks over two perps whose marks wander, jump and go stale, at a cap of 5. A simple model flags each trigger when a fresh mark reaches it. 8,358 fired, each once, never early, as many as the cap allowed, in order, through 1,362 blocks with more waiting; placements were accepted exactly when the model said; the backlog drained. Replayed from snapshots taken every 101 blocks. |
| The cap by hand | **Pass.** `stops_past_the_cap_run_in_later_blocks_in_order` (five stops at a cap of 2, the mark back up before the last three run) and `twaps_take_at_most_half_the_cap`. Replayed through restores. |
| Indexes | The audit now also checks the trigger book, TWAP schedule and queue index against what they index. |
| Fuzzing | With a cap of 2 and a speed bump in the target's genesis, `state_apply` found the zero-lot crash above within three minutes; after the fixes, 7 minutes and 19.2M runs, no crash. A 60 s run at step 5, before the target could reach the speed bump, found nothing. (Earlier results pages say it couldn't run here; nightly was installed, but not on the PATH.) |
| Everything else | Every state test passes unchanged (no shock golden change: nothing there uses reduce-only); the workspace builds without warnings; determinism lint; fuzz targets build. |
