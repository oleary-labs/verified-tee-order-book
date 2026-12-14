//! What sessions read: the replica's state, a per-account fill index the
//! node keeps from block outputs, and the latest certified height.

use std::collections::{BTreeMap, VecDeque};
use std::sync::RwLock;

use state::{Deferral, Effect, OrderKey, State};
use td_node::{AccountEvent, Applied, Event, Prevalidate, Replica};
use types::{AccountId, Height, PublicKey};

use crate::proto::{ActivityRow, BalanceRow, FillRow, OpenOrder, PositionRow, Request, Response, TriggerRow, TwapRow};

/// Recent fills and account events per account. Not part of the committed
/// state: a node rebuilds it from block outputs, and it starts empty after
/// a restart.
#[derive(Default)]
pub struct FillIndex {
    per_account: BTreeMap<AccountId, (u64, VecDeque<FillRow>)>,
    activity: BTreeMap<AccountId, (u64, VecDeque<ActivityRow>)>,
    /// Accounts waiting for liquidation as of the last block, and why. A
    /// wait is recorded when it starts or its reason changes, not every
    /// block; after a restart, one in progress is recorded again.
    waiting: BTreeMap<AccountId, Deferral>,
    keep: usize,
}

impl FillIndex {
    pub fn new(keep: usize) -> Self {
        FillIndex {
            per_account: BTreeMap::new(),
            activity: BTreeMap::new(),
            waiting: BTreeMap::new(),
            keep: keep.max(1),
        }
    }

    /// Indexes a block's account events under chain height `height`.
    pub fn record_events(&mut self, height: Height, events: &[AccountEvent]) {
        let mut waiting = BTreeMap::new();
        for e in events {
            if let Event::Waiting { reason } = e.event {
                waiting.insert(e.account, reason);
                if self.waiting.get(&e.account) == Some(&reason) {
                    continue;
                }
            }
            let (seq, rows) = self.activity.entry(e.account).or_default();
            *seq += 1;
            rows.push_back(ActivityRow {
                seq: *seq,
                height,
                event: e.event,
            });
            while rows.len() > self.keep {
                rows.pop_front();
            }
        }
        self.waiting = waiting;
    }

    /// Outcomes after cursor `after`, at most `limit`, and the next cursor.
    pub fn activity_after(&self, account: AccountId, after: u64, limit: usize) -> (Vec<ActivityRow>, u64) {
        let Some((_, rows)) = self.activity.get(&account) else {
            return (Vec::new(), after);
        };
        let v: Vec<ActivityRow> = rows.iter().filter(|r| r.seq > after).take(limit).copied().collect();
        let next = v.last().map_or(after, |r| r.seq);
        (v, next)
    }

    /// Indexes a block's fills under chain height `height`.
    pub fn record(&mut self, height: Height, out: &state::BlockOutput) {
        for e in out.outcomes.iter().flat_map(|o| &o.effects) {
            let Effect::Fill {
                market,
                maker,
                taker,
                taker_side,
                price_ticks,
                qty_lots,
                maker_fee,
                taker_fee,
                ..
            } = *e
            else {
                continue;
            };
            for (who, is_maker, side, fee) in [
                (maker, true, 1 - taker_side, maker_fee),
                (taker, false, taker_side, taker_fee as i128),
            ] {
                self.push(
                    who,
                    FillRow {
                        seq: 0,
                        height,
                        market,
                        order: who.id,
                        maker: is_maker,
                        side,
                        price_ticks,
                        qty_lots,
                        fee,
                    },
                );
            }
        }
    }

    fn push(&mut self, who: OrderKey, mut row: FillRow) {
        let (seq, rows) = self.per_account.entry(who.account).or_default();
        *seq += 1;
        row.seq = *seq;
        rows.push_back(row);
        while rows.len() > self.keep {
            rows.pop_front();
        }
    }

    /// Fills after cursor `after`, at most `limit`; and whether older ones
    /// the caller hasn't seen were dropped.
    pub fn after(&self, account: AccountId, after: u64, limit: usize) -> (Vec<FillRow>, u64, bool) {
        let Some((last, rows)) = self.per_account.get(&account) else {
            return (Vec::new(), after, false);
        };
        let truncated = rows.front().is_some_and(|r| r.seq > after + 1);
        let fills: Vec<FillRow> = rows.iter().filter(|r| r.seq > after).take(limit).copied().collect();
        let next = fills.last().map_or(after.min(*last), |r| r.seq);
        (fills, next, truncated)
    }
}

/// The query surface a session server uses.
pub trait QuerySource: Send + Sync {
    fn account_key(&self, account: AccountId) -> Option<PublicKey>;
    /// Answers an authenticated account's request.
    fn answer(&self, account: AccountId, req: &Request) -> Response;
}

/// A replica plus its fill index, behind a lock: the node applies blocks
/// under the write lock, and sessions read concurrently.
pub struct NodeView<P: Prevalidate> {
    inner: RwLock<Inner<P>>,
}

struct Inner<P: Prevalidate> {
    replica: Replica<P>,
    fills: FillIndex,
    latest_seen: Height,
    /// Whether the node has learned the latest certified height (or applied
    /// a block) since starting. A restarted node serves no one before.
    synced: bool,
}

impl<P: Prevalidate> NodeView<P> {
    pub fn new(replica: Replica<P>, keep_fills: usize) -> Self {
        let latest_seen = replica.height();
        NodeView {
            inner: RwLock::new(Inner {
                replica,
                fills: FillIndex::new(keep_fills),
                latest_seen,
                synced: false,
            }),
        }
    }

    /// Runs `f` with the replica under the write lock (to apply a block),
    /// indexing whatever it applied.
    pub fn with_replica<T>(&self, f: impl FnOnce(&mut Replica<P>) -> (T, Option<Applied>)) -> T {
        let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let (t, applied) = f(&mut g.replica);
        if let Some(a) = applied {
            let h = a.commitment.commitment.height;
            g.fills.record(h, &a.output);
            g.fills.record_events(h, &a.events);
            g.latest_seen = g.latest_seen.max(h);
            g.synced = true;
        }
        t
    }

    /// A certified height the node has heard of, possibly ahead of what it applied.
    pub fn saw_certified(&self, height: Height) {
        let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
        g.latest_seen = g.latest_seen.max(height);
        g.synced = true;
    }

    pub fn height(&self) -> Height {
        self.inner.read().unwrap_or_else(|e| e.into_inner()).replica.height()
    }
}

/// Fills returned per request.
pub const FILL_PAGE: usize = 1_000;

impl<P: Prevalidate + Send + Sync> QuerySource for NodeView<P> {
    fn account_key(&self, account: AccountId) -> Option<PublicKey> {
        let g = self.inner.read().unwrap_or_else(|e| e.into_inner());
        g.replica.state().account_key(account)
    }

    fn answer(&self, account: AccountId, req: &Request) -> Response {
        let g = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let height = g.replica.height();
        if !g.synced || !g.replica.can_serve(g.latest_seen) {
            return Response::NotCaughtUp {
                height,
                latest: g.latest_seen,
            };
        }
        let s: &State = g.replica.state();
        match req {
            Request::Balances => Response::Balances {
                height,
                rows: s
                    .balances_of(account)
                    .into_iter()
                    .map(|(asset, b)| BalanceRow {
                        asset,
                        free: b.free,
                        locked: b.locked,
                    })
                    .collect(),
            },
            Request::OpenOrders => Response::OpenOrders {
                height,
                orders: s
                    .orders_of(account)
                    .into_iter()
                    .map(|(market, r, locked)| OpenOrder {
                        market,
                        id: r.order.id,
                        side: if r.side == types::order::Side::Bid { 0 } else { 1 },
                        price_ticks: r.price_ticks,
                        qty_lots: r.qty_lots,
                        expiry_height: r.expiry_height,
                        locked,
                    })
                    .collect(),
            },
            Request::Fills { after } => {
                let (fills, next, truncated) = g.fills.after(account, *after, FILL_PAGE);
                Response::Fills {
                    height,
                    fills,
                    next,
                    truncated,
                }
            }
            Request::Activity { after } => {
                let (rows, next) = g.fills.activity_after(account, *after, FILL_PAGE);
                Response::Activity { height, rows, next }
            }
            Request::Positions => {
                let m = s.margin(account);
                Response::Positions {
                    height,
                    rows: s
                        .positions_of(account)
                        .into_iter()
                        .map(|(market, size_lots, entry_cost)| PositionRow {
                            market,
                            size_lots,
                            entry_cost,
                            mark_ticks: s.mark(market),
                            pending_funding: s.pending_funding(account, market),
                        })
                        .collect(),
                    equity: m.equity,
                    initial: m.initial,
                    maintenance: m.maintenance,
                }
            }
            Request::Triggers => Response::Triggers {
                height,
                rows: s
                    .triggers_of(account)
                    .into_iter()
                    .map(|(trigger, order)| TriggerRow { trigger, order })
                    .collect(),
            },
            Request::Twaps => Response::Twaps {
                height,
                rows: s
                    .twaps_of(account)
                    .into_iter()
                    .map(|(twap, order, done, filled_lots, failures, next)| TwapRow {
                        twap,
                        order,
                        done,
                        filled_lots,
                        failures,
                        next_height: next.saturating_sub(1),
                    })
                    .collect(),
            },
            Request::Auth { .. } => Response::Denied("already authenticated".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use td_node::{AccountEvent, Event};

    use super::*;

    fn waiting(account: AccountId, reason: Deferral) -> AccountEvent {
        AccountEvent {
            account,
            event: Event::Waiting { reason },
        }
    }

    fn rows(index: &FillIndex, account: AccountId) -> Vec<(Height, Event)> {
        index
            .activity_after(account, 0, 100)
            .0
            .iter()
            .map(|r| (r.height, r.event))
            .collect()
    }

    /// A wait is recorded when it starts or its reason changes, and again
    /// if it starts after a block without one.
    #[test]
    fn waits_are_recorded_when_they_start_or_change() {
        let mut ix = FillIndex::new(100);
        let payout = AccountEvent {
            account: 1,
            event: Event::InsurancePayout { amount: 5 },
        };
        ix.record_events(10, &[waiting(1, Deferral::Stale), waiting(2, Deferral::Cap)]);
        ix.record_events(11, &[waiting(1, Deferral::Stale), waiting(2, Deferral::Cap)]);
        ix.record_events(12, &[waiting(1, Deferral::NoLiquidity), waiting(2, Deferral::Cap)]);
        ix.record_events(13, &[payout]);
        ix.record_events(14, &[waiting(1, Deferral::NoLiquidity)]);
        ix.record_events(15, &[waiting(1, Deferral::NoLiquidity)]);
        assert_eq!(
            rows(&ix, 1),
            [
                (
                    10,
                    Event::Waiting {
                        reason: Deferral::Stale
                    }
                ),
                (
                    12,
                    Event::Waiting {
                        reason: Deferral::NoLiquidity
                    }
                ),
                (13, Event::InsurancePayout { amount: 5 }),
                (
                    14,
                    Event::Waiting {
                        reason: Deferral::NoLiquidity
                    }
                ),
            ]
        );
        assert_eq!(rows(&ix, 2), [(10, Event::Waiting { reason: Deferral::Cap })]);
        // Each account's rows are numbered from 1.
        assert_eq!(ix.activity_after(1, 2, 100).0[0].seq, 3);
    }
}
