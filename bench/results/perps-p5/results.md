# Perps P5 progress: order features and ordering

Dec 2026. In progress: steps 1–2 of 5 are done. Plan: [perps plan, chunk P5](../../../docs/verified-tee-order-book-perps-plan.md#chunk-p5-order-features-and-ordering), where the eight decisions are recorded.

| Step | What | Status |
| --- | --- | --- |
| 1 | Self-trade prevention defaults to cancel-maker; reduce-only | **Done** |
| 2 | Triggers: stop and take-profit orders fired by the mark | **Done** |
| 3 | TWAP: parent orders that emit one child per scheduled block | Next |
| 4 | Speed bump: taker orders wait `N` blocks in a committed queue | |
| 5 | Measurements: the trigger scan per mark move, TWAP scheduling, block composition under the speed bump | |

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
| Everything else | Every state test passes unchanged (no shock golden change: nothing there uses reduce-only); the workspace builds without warnings; determinism lint; fuzz targets build. |
