//! What happened to each account in a block: the private results a session
//! returns to their owner.
//!
//! - **Per input:** the result of each order and account operation, for the
//!   account that submitted it.
//! - **Funding settled** on a position as it changed, wherever that was.
//! - **Block-level work:** one event per effect that names an account.
//!   Channel collection before the inputs closes expired and idle channels;
//!   the liquidation pass after them places closing orders, cancels orders,
//!   deleverages, takes collateral, pays out from the insurance fund, and
//!   records why accounts wait.
//!
//! Events never name another account: an ADL event says the account was
//! deleveraged, not against whom. Fills, including those of closing orders,
//! are indexed from the effects directly (see the session crate).

use state::{
    BLOCK_LEVEL, CancelReason, ChannelEnd, Deferral, Effect, Input, InputBlock, OutcomeRecord, Status, TwapEnd,
};
use types::order::{OrderBody, OrderId};
use types::{AccountId, AssetId, ChannelId, MarketId};

/// One order's (or account operation's) result in a block.
#[derive(borsh::BorshSerialize, borsh::BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrderOutcome {
    pub account: AccountId,
    pub id: OrderId,
    pub kind: OutcomeKind,
    pub status: Status,
    /// Lots filled as taker on arrival.
    pub filled: u64,
    /// Lots left resting on the book.
    pub rested: u64,
    /// Lots removed without filling, and why.
    pub cancelled: Option<(u64, CancelReason)>,
}

#[derive(borsh::BorshSerialize, borsh::BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutcomeKind {
    Place,
    Cancel,
    CancelAll,
    AccountOp,
}

/// Something that happened to `account` in a block.
#[derive(borsh::BorshSerialize, borsh::BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccountEvent {
    pub account: AccountId,
    pub event: Event,
}

#[derive(borsh::BorshSerialize, borsh::BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// An order or account operation the account submitted.
    Order(OrderOutcome),
    /// A closing order placed to liquidate the account: it asked for
    /// `qty_lots`, no worse than `limit_ticks` (the bankruptcy price), and
    /// filled `filled_lots`. Its fills are among the account's fills, as
    /// order `OrderId::Liquidation { seq }`. `fee` went to the insurance
    /// fund.
    Liquidation {
        market: MarketId,
        seq: u32,
        /// 0 for a bid (closing a short), 1 for an ask (closing a long).
        side: u8,
        qty_lots: u64,
        limit_ticks: u64,
        filled_lots: u64,
        fee: u128,
    },
    /// One of the account's resting orders left the book during block-level
    /// work: cancelled because the account was being liquidated, or expired
    /// when a closing order reached it.
    OrderCancelled {
        market: MarketId,
        id: OrderId,
        qty_lots: u64,
        reason: CancelReason,
    },
    /// Auto-deleveraging: the account's position was reduced by `qty_lots`
    /// at `price` quote units per lot, either because it was bankrupt or
    /// as an opposing holder.
    Adl {
        market: MarketId,
        bankrupt: bool,
        /// The account's side: 0 bought, 1 sold.
        side: u8,
        qty_lots: u64,
        price: u128,
    },
    /// The account was bankrupt: `amount` of `asset` passed to the
    /// insurance fund, crediting `value` against its debt.
    CollateralSeized { asset: AssetId, amount: u128, value: u128 },
    /// The insurance fund covered `amount` of the account's deficit.
    InsurancePayout { amount: u128 },
    /// The account is below maintenance and waits for a later block.
    Waiting { reason: Deferral },
    /// One of the account's channels closed during channel collection.
    ChannelClosed { channel: ChannelId, end: ChannelEnd },
    /// Funding owed (negative) or due on a position was paid, as the
    /// position changed: before a fill, a liquidation close or ADL.
    FundingSettled { market: MarketId, amount: i128 },
    /// The mark crossed one of the account's triggers: its order was placed
    /// (its fills are among the account's fills, as order
    /// `OrderId::Nonce(trigger)`), or refused with `status`.
    TriggerFired {
        market: MarketId,
        trigger: u64,
        status: Status,
    },
    /// One of the account's triggers was cancelled by a cancel-all in its
    /// market. (A trigger cancelled by its own operation is that
    /// operation's outcome.)
    TriggerCancelled { market: MarketId, trigger: u64 },
    /// A child of one of the account's TWAPs ran (its fills are among the
    /// account's fills, as order `OrderId::Nonce(twap)`).
    TwapSlice {
        market: MarketId,
        twap: u64,
        slice: u16,
        qty_lots: u64,
        filled_lots: u64,
        status: Status,
    },
    /// One of the account's TWAPs ended. (One cancelled by its own
    /// operation is that operation's outcome.)
    TwapEnded { market: MarketId, twap: u64, end: TwapEnd },
    /// One of the account's orders is waiting out the market's speed bump,
    /// until the start of `until` (state height).
    OrderQueued {
        market: MarketId,
        id: OrderId,
        until: types::Height,
    },
    /// A queued order ran: placed (its fills are among the account's
    /// fills), or refused with `status`.
    OrderReleased {
        market: MarketId,
        id: OrderId,
        status: Status,
    },
}

/// Every account event in a block, in the order of the outcome records:
/// channel collection, the inputs, then liquidation. Inputs that failed to
/// decrypt name no account, so they can't be returned to anyone.
pub fn account_events(block: &InputBlock, outcomes: &[OutcomeRecord]) -> Vec<AccountEvent> {
    let mut v = Vec::new();
    for rec in outcomes {
        if rec.index == BLOCK_LEVEL {
            block_events(&rec.effects, &mut v);
            continue;
        }
        let Some(input) = block.inputs.get(rec.index as usize) else {
            continue;
        };
        if let Some(o) = order_outcome(input, rec.status, &rec.effects) {
            v.push(AccountEvent {
                account: o.account,
                event: Event::Order(o),
            });
        }
        // Funding settled by this input's fills, for maker and taker alike.
        funding_events(&rec.effects, &mut v);
    }
    v
}

/// Effects that can name an account in any record: funding settled, and
/// triggers fired or cancelled by a cancel-all.
fn funding_events(effects: &[Effect], v: &mut Vec<AccountEvent>) {
    for e in effects {
        let (account, event) = match *e {
            Effect::FundingSettled {
                market,
                account,
                amount,
            } => (account, Event::FundingSettled { market, amount }),
            Effect::TriggerFired {
                market,
                account,
                trigger,
                status,
            } => (
                account,
                Event::TriggerFired {
                    market,
                    trigger,
                    status,
                },
            ),
            Effect::TriggerCancelled {
                market,
                account,
                trigger,
                cancel_all: true,
            } => (account, Event::TriggerCancelled { market, trigger }),
            Effect::TwapSlice {
                market,
                account,
                twap,
                slice,
                qty_lots,
                filled_lots,
                status,
            } => (
                account,
                Event::TwapSlice {
                    market,
                    twap,
                    slice,
                    qty_lots,
                    filled_lots,
                    status,
                },
            ),
            Effect::TwapEnded {
                market,
                account,
                twap,
                end,
            } if end != TwapEnd::Cancelled => (account, Event::TwapEnded { market, twap, end }),
            Effect::Queued { market, order, until } => (
                order.account,
                Event::OrderQueued {
                    market,
                    id: order.id,
                    until,
                },
            ),
            Effect::QueuedReleased { market, order, status } => (
                order.account,
                Event::OrderReleased {
                    market,
                    id: order.id,
                    status,
                },
            ),
            _ => continue,
        };
        v.push(AccountEvent { account, event });
    }
}

fn order_outcome(input: &Input, status: Status, effects: &[Effect]) -> Option<OrderOutcome> {
    let (account, id, body) = match input {
        Input::Order(o) => (Some(o.account), OrderId::Nonce(o.nonce), Some(o.body)),
        Input::ChannelOrder { channel, seq, order } => {
            // The channel's account appears in the order's effects.
            let account = effects.iter().find_map(|e| match e {
                Effect::Fill { taker, .. } => Some(taker.account),
                Effect::Rested { order, .. } | Effect::Cancelled { order, .. } => Some(order.account),
                _ => None,
            });
            (
                account,
                OrderId::Channel {
                    channel: *channel,
                    seq: *seq,
                },
                Some(order.body),
            )
        }
        Input::AccountOp { op, .. } => (Some(op.account), OrderId::Nonce(op.nonce), None),
        _ => return None,
    };
    let account = account?;
    let kind = match body {
        Some(OrderBody::Place { .. }) => OutcomeKind::Place,
        Some(OrderBody::Cancel { .. }) => OutcomeKind::Cancel,
        Some(OrderBody::CancelAll { .. }) => OutcomeKind::CancelAll,
        None => OutcomeKind::AccountOp,
    };
    let me = state::OrderKey { account, id };
    let mut o = OrderOutcome {
        account,
        id,
        kind,
        status,
        filled: 0,
        rested: 0,
        cancelled: None,
    };
    for e in effects {
        match *e {
            Effect::Fill { taker, qty_lots, .. } if taker == me => o.filled += qty_lots,
            Effect::Rested { order, qty_lots, .. } if order == me => o.rested = qty_lots,
            Effect::Cancelled {
                order,
                qty_lots,
                reason,
                ..
            } if order == me => o.cancelled = Some((qty_lots, reason)),
            _ => {}
        }
    }
    Some(o)
}

/// One event per effect of block-level work that names an account.
fn block_events(effects: &[Effect], v: &mut Vec<AccountEvent>) {
    funding_events(effects, v);
    let mut push = |account, event| v.push(AccountEvent { account, event });
    for e in effects {
        match *e {
            Effect::Liquidation {
                market,
                account,
                seq,
                side,
                qty_lots,
                limit_ticks,
                filled_lots,
                fee,
            } => push(
                account,
                Event::Liquidation {
                    market,
                    seq,
                    side,
                    qty_lots,
                    limit_ticks,
                    filled_lots,
                    fee,
                },
            ),
            // A closing order's unfilled remainder: its Liquidation event
            // says what filled.
            Effect::Cancelled {
                order:
                    state::OrderKey {
                        id: OrderId::Liquidation { .. },
                        ..
                    },
                ..
            } => {}
            Effect::Cancelled {
                market,
                order,
                qty_lots,
                reason,
            } => push(
                order.account,
                Event::OrderCancelled {
                    market,
                    id: order.id,
                    qty_lots,
                    reason,
                },
            ),
            Effect::Adl {
                market,
                bankrupt,
                account,
                side,
                qty_lots,
                price,
            } => {
                for (who, is_bankrupt, side) in [(bankrupt, true, side), (account, false, 1 - side)] {
                    push(
                        who,
                        Event::Adl {
                            market,
                            bankrupt: is_bankrupt,
                            side,
                            qty_lots,
                            price,
                        },
                    );
                }
            }
            Effect::CollateralSeized {
                account,
                asset,
                amount,
                value,
            } => push(account, Event::CollateralSeized { asset, amount, value }),
            Effect::InsurancePayout { account, amount } => push(account, Event::InsurancePayout { amount }),
            Effect::LiquidationDeferred { account, reason } => push(account, Event::Waiting { reason }),
            Effect::ChannelClosed { channel, account, end } => push(account, Event::ChannelClosed { channel, end }),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use state::OrderKey;
    use types::order::{Order, Side, SideKind, Stp};

    use super::*;

    const PERP: MarketId = 3;

    fn key(account: AccountId, id: OrderId) -> OrderKey {
        OrderKey { account, id }
    }

    fn block_level(effects: Vec<Effect>) -> OutcomeRecord {
        OutcomeRecord {
            index: BLOCK_LEVEL,
            status: Status::Accepted,
            effects,
        }
    }

    fn place(account: AccountId, nonce: u64) -> Input {
        Input::Order(Order {
            account,
            nonce,
            expiry_height: u32::MAX,
            body: OrderBody::Place {
                market: PERP,
                side_kind: SideKind::new(Side::Bid, types::order::OrderKind::Limit, Stp::CancelTaker),
                price_ticks: 100,
                qty_lots: 5,
            },
        })
    }

    /// A block with channel collection, one order, and a liquidation pass
    /// that cancels an order, closes into the book (a maker filling it),
    /// deleverages the rest, takes collateral and pays out.
    #[test]
    fn every_block_level_effect_reaches_the_accounts_it_names() {
        let close = OrderId::Liquidation { seq: 0 };
        let block = InputBlock {
            height: 7,
            time_ns: 0,
            inputs: vec![place(4, 1)],
        };
        let outcomes = vec![
            block_level(vec![Effect::ChannelClosed {
                channel: 9,
                account: 2,
                end: ChannelEnd::Expired,
            }]),
            OutcomeRecord {
                index: 0,
                status: Status::Accepted,
                effects: vec![Effect::Rested {
                    market: PERP,
                    order: key(4, OrderId::Nonce(1)),
                    price_ticks: 100,
                    qty_lots: 5,
                }],
            },
            block_level(vec![
                Effect::Cancelled {
                    market: PERP,
                    order: key(1, OrderId::Nonce(8)),
                    qty_lots: 3,
                    reason: CancelReason::Liquidation,
                },
                Effect::Fill {
                    market: PERP,
                    maker: key(4, OrderId::Nonce(1)),
                    taker: key(1, close),
                    taker_side: 1,
                    price_ticks: 100,
                    qty_lots: 5,
                    quote_amount: 500,
                    maker_fee: 0,
                    taker_fee: 0,
                },
                Effect::Cancelled {
                    market: PERP,
                    order: key(1, close),
                    qty_lots: 5,
                    reason: CancelReason::Unfilled,
                },
                Effect::Liquidation {
                    market: PERP,
                    account: 1,
                    seq: 0,
                    side: 1,
                    qty_lots: 10,
                    limit_ticks: 90,
                    filled_lots: 5,
                    fee: 4,
                },
                Effect::Adl {
                    market: PERP,
                    bankrupt: 1,
                    account: 5,
                    side: 1,
                    qty_lots: 5,
                    price: 95,
                },
                Effect::Position {
                    market: PERP,
                    account: 1,
                    size: 0,
                    realized: -50,
                },
                Effect::CollateralSeized {
                    account: 1,
                    asset: 2,
                    amount: 7,
                    value: 60,
                },
                Effect::InsurancePayout { account: 1, amount: 30 },
                Effect::LiquidationDeferred {
                    account: 6,
                    reason: Deferral::Stale,
                },
            ]),
        ];
        let got: Vec<(AccountId, Event)> = account_events(&block, &outcomes)
            .into_iter()
            .map(|e| (e.account, e.event))
            .collect();
        assert_eq!(
            got,
            [
                (
                    2,
                    Event::ChannelClosed {
                        channel: 9,
                        end: ChannelEnd::Expired,
                    }
                ),
                (
                    4,
                    Event::Order(OrderOutcome {
                        account: 4,
                        id: OrderId::Nonce(1),
                        kind: OutcomeKind::Place,
                        status: Status::Accepted,
                        filled: 0,
                        rested: 5,
                        cancelled: None,
                    })
                ),
                (
                    1,
                    Event::OrderCancelled {
                        market: PERP,
                        id: OrderId::Nonce(8),
                        qty_lots: 3,
                        reason: CancelReason::Liquidation,
                    }
                ),
                // The closing order's unfilled remainder is not its own event.
                (
                    1,
                    Event::Liquidation {
                        market: PERP,
                        seq: 0,
                        side: 1,
                        qty_lots: 10,
                        limit_ticks: 90,
                        filled_lots: 5,
                        fee: 4,
                    }
                ),
                (
                    1,
                    Event::Adl {
                        market: PERP,
                        bankrupt: true,
                        side: 1,
                        qty_lots: 5,
                        price: 95,
                    }
                ),
                (
                    5,
                    Event::Adl {
                        market: PERP,
                        bankrupt: false,
                        side: 0,
                        qty_lots: 5,
                        price: 95,
                    }
                ),
                (
                    1,
                    Event::CollateralSeized {
                        asset: 2,
                        amount: 7,
                        value: 60,
                    }
                ),
                (1, Event::InsurancePayout { amount: 30 }),
                (
                    6,
                    Event::Waiting {
                        reason: Deferral::Stale,
                    }
                ),
            ]
        );
    }

    /// Funding settled while an input's fills change positions reaches both
    /// accounts, maker and taker; so does funding settled during ADL.
    #[test]
    fn funding_settled_reaches_each_account() {
        let block = InputBlock {
            height: 3,
            time_ns: 0,
            inputs: vec![place(4, 1)],
        };
        let settled = |account, amount| Effect::FundingSettled {
            market: PERP,
            account,
            amount,
        };
        let outcomes = vec![
            OutcomeRecord {
                index: 0,
                status: Status::Accepted,
                effects: vec![settled(4, -14), settled(9, 13)],
            },
            block_level(vec![settled(1, 5)]),
        ];
        let got: Vec<(AccountId, Event)> = account_events(&block, &outcomes)
            .into_iter()
            .filter(|e| !matches!(e.event, Event::Order(_)))
            .map(|e| (e.account, e.event))
            .collect();
        assert_eq!(
            got,
            [
                (
                    4,
                    Event::FundingSettled {
                        market: PERP,
                        amount: -14
                    }
                ),
                (
                    9,
                    Event::FundingSettled {
                        market: PERP,
                        amount: 13
                    }
                ),
                (
                    1,
                    Event::FundingSettled {
                        market: PERP,
                        amount: 5
                    }
                ),
            ]
        );
    }

    /// A fired trigger reaches its owner; so does one cancelled by a
    /// cancel-all. One cancelled by its own operation is that operation's
    /// outcome, not a separate event.
    #[test]
    fn trigger_events_reach_their_owner() {
        let block = InputBlock {
            height: 3,
            time_ns: 0,
            inputs: vec![place(4, 1)],
        };
        let cancelled = |trigger, cancel_all| Effect::TriggerCancelled {
            market: PERP,
            account: 4,
            trigger,
            cancel_all,
        };
        let outcomes = vec![
            OutcomeRecord {
                index: 0,
                status: Status::Accepted,
                effects: vec![cancelled(7, true), cancelled(8, false)],
            },
            block_level(vec![Effect::TriggerFired {
                market: PERP,
                account: 9,
                trigger: 3,
                status: Status::Rejected(state::Code::Funds),
            }]),
        ];
        let got: Vec<(AccountId, Event)> = account_events(&block, &outcomes)
            .into_iter()
            .filter(|e| !matches!(e.event, Event::Order(_)))
            .map(|e| (e.account, e.event))
            .collect();
        assert_eq!(
            got,
            [
                (
                    4,
                    Event::TriggerCancelled {
                        market: PERP,
                        trigger: 7
                    }
                ),
                (
                    9,
                    Event::TriggerFired {
                        market: PERP,
                        trigger: 3,
                        status: Status::Rejected(state::Code::Funds),
                    }
                ),
            ]
        );
    }

    /// TWAP slices and endings reach the owner, except a cancel by the
    /// TWAP's own operation.
    #[test]
    fn twap_events_reach_their_owner() {
        let block = InputBlock {
            height: 3,
            time_ns: 0,
            inputs: vec![place(4, 1)],
        };
        let ended = |twap, end| Effect::TwapEnded {
            market: PERP,
            account: 4,
            twap,
            end,
        };
        let outcomes = vec![
            block_level(vec![Effect::TwapSlice {
                market: PERP,
                account: 4,
                twap: 2,
                slice: 1,
                qty_lots: 10,
                filled_lots: 5,
                status: Status::Accepted,
            }]),
            OutcomeRecord {
                index: 0,
                status: Status::Accepted,
                effects: vec![ended(2, TwapEnd::Cancelled)],
            },
            block_level(vec![ended(3, TwapEnd::Liquidated)]),
        ];
        let got: Vec<Event> = account_events(&block, &outcomes)
            .into_iter()
            .filter(|e| !matches!(e.event, Event::Order(_)))
            .map(|e| e.event)
            .collect();
        assert_eq!(
            got,
            [
                Event::TwapSlice {
                    market: PERP,
                    twap: 2,
                    slice: 1,
                    qty_lots: 10,
                    filled_lots: 5,
                    status: Status::Accepted,
                },
                Event::TwapEnded {
                    market: PERP,
                    twap: 3,
                    end: TwapEnd::Liquidated,
                },
            ]
        );
    }

    /// A queued order and its release reach the order's owner.
    #[test]
    fn queued_orders_reach_their_owner() {
        let block = InputBlock {
            height: 3,
            time_ns: 0,
            inputs: vec![place(4, 1)],
        };
        let order = key(4, OrderId::Nonce(1));
        let outcomes = vec![
            block_level(vec![Effect::QueuedReleased {
                market: PERP,
                order: key(6, OrderId::Nonce(2)),
                status: Status::Rejected(state::Code::Funds),
            }]),
            OutcomeRecord {
                index: 0,
                status: Status::Accepted,
                effects: vec![Effect::Queued {
                    market: PERP,
                    order,
                    until: 5,
                }],
            },
        ];
        let got: Vec<(AccountId, Event)> = account_events(&block, &outcomes)
            .into_iter()
            .filter(|e| !matches!(e.event, Event::Order(_)))
            .map(|e| (e.account, e.event))
            .collect();
        assert_eq!(
            got,
            [
                (
                    6,
                    Event::OrderReleased {
                        market: PERP,
                        id: OrderId::Nonce(2),
                        status: Status::Rejected(state::Code::Funds),
                    }
                ),
                (
                    4,
                    Event::OrderQueued {
                        market: PERP,
                        id: OrderId::Nonce(1),
                        until: 5,
                    }
                ),
            ]
        );
    }

    /// Inputs past the end of the block, and inputs that name no account,
    /// produce nothing.
    #[test]
    fn unattributable_records_produce_nothing() {
        let block = InputBlock {
            height: 1,
            time_ns: 0,
            inputs: vec![Input::Rejected(state::Code::Decrypt)],
        };
        let outcomes = vec![
            OutcomeRecord {
                index: 0,
                status: Status::Rejected(state::Code::Decrypt),
                effects: vec![],
            },
            OutcomeRecord {
                index: 5,
                status: Status::Accepted,
                effects: vec![],
            },
        ];
        assert!(account_events(&block, &outcomes).is_empty());
    }
}
