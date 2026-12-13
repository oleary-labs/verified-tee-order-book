# Perps P5 progress: order features and ordering

Dec 2026. In progress: step 1 of 5 is done. Plan: [perps plan, chunk P5](../../../docs/verified-tee-order-book-perps-plan.md#chunk-p5-order-features-and-ordering), where the eight decisions are recorded.

| Step | What | Status |
| --- | --- | --- |
| 1 | Self-trade prevention defaults to cancel-maker; reduce-only | **Done** |
| 2 | Triggers: stop and take-profit orders fired by the mark | Next |
| 3 | TWAP: parent orders that emit one child per scheduled block | |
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

## Checks

| Check | Result |
| --- | --- |
| `side_kind` encoding | **Pass.** `types/tests/roundtrip.rs`: every byte decodes exactly when bits 6–7 are clear and the STP mode is valid; reduce-only round-trips; a byte with bit 6 set is refused. Random round-trips now include reduce-only. |
| Reduce-only scenario | **Pass.** `reduce_only_orders_are_clipped_to_the_position_they_reduce`: refused on the side that would add, with no position, on a limit order, and in a spot market; a reduce-only sell of 200 against a 90-lot long sells exactly 90 into a 150-lot bid, leaves both flat with nothing cancelled over, and the bid's 60 lots rest. Replayed through a restore at every height. |
| Cancel-maker on a perp | **Pass.** `cancel_maker_removes_the_stale_resting_order`: an account's IOC buy cancels its own resting ask (`SelfTrade`), then goes unfilled; the slot's resting lots follow the book (the audit runs every block), and replay agrees. |
| Book differential, all three modes | **Pass**, with cancel-maker now the most common. |
| Everything else | Every state test passes unchanged (no shock golden change: nothing there uses reduce-only); the workspace builds without warnings; determinism lint; fuzz targets build. |
