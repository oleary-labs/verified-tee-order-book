//! Adapted workloads as order book operations, for chunk 2.
//!
//! Only valid entries become operations: invalid ones would be rejected by
//! the state machine (chunk 3) before reaching a book. Heights come from
//! arrival times at a nominal block interval.

use std::collections::BTreeMap;

use book::{Book, Event, Fees, NewOrder, OrderRef};
use types::order::{OrderBody, OrderId};
use types::{AccountId, MarketId};

use crate::{Adapted, EnvelopeFault};

pub const NOMINAL_BLOCK_NS: u64 = 500_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BookOp {
    Place(NewOrder),
    Cancel(OrderRef),
    CancelAll(AccountId),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MarketOp {
    pub height: u64,
    pub market: MarketId,
    pub op: BookOp,
}

/// Valid adapted entries as book operations. Cancels carry no market, so
/// they are routed to the market of the order they target.
pub fn book_ops(adapted: &[Adapted], faults: &[workload::Fault]) -> Vec<MarketOp> {
    let mut market_of: BTreeMap<(AccountId, u64), MarketId> = BTreeMap::new();
    let mut out = Vec::with_capacity(adapted.len());
    for (a, fault) in adapted.iter().zip(faults) {
        if !fault.is_none() || a.envelope != EnvelopeFault::None {
            continue;
        }
        let o = a.order;
        let height = a.t_ns / NOMINAL_BLOCK_NS + 1;
        let (market, op) = match o.body {
            OrderBody::Place {
                market,
                side_kind,
                price_ticks,
                qty_lots,
            } => {
                market_of.insert((o.account, o.nonce), market);
                let order = NewOrder {
                    account: o.account,
                    id: OrderId::Nonce(o.nonce),
                    side: side_kind.side(),
                    kind: side_kind.kind(),
                    stp: side_kind.stp(),
                    price_ticks,
                    qty_lots,
                    expiry_height: o.expiry_height,
                };
                (market, BookOp::Place(order))
            }
            OrderBody::Cancel { target } => {
                let OrderId::Nonce(n) = target else { continue };
                let Some(&market) = market_of.get(&(o.account, n)) else {
                    continue;
                };
                (
                    market,
                    BookOp::Cancel(OrderRef {
                        account: o.account,
                        id: target,
                    }),
                )
            }
            OrderBody::CancelAll { market } => (market, BookOp::CancelAll(o.account)),
        };
        out.push(MarketOp { height, market, op });
    }
    out
}

/// Applies operations to one book per market, appending every event.
pub fn run(ops: &[MarketOp], fees: Fees, books: &mut BTreeMap<MarketId, Book>, events: &mut Vec<Event>) {
    for m in ops {
        let book = books.entry(m.market).or_insert_with(|| Book::new(m.market, fees));
        match m.op {
            BookOp::Place(o) => book.place(o, m.height, events),
            BookOp::Cancel(r) => book.cancel(r, events),
            BookOp::CancelAll(a) => book.cancel_all(a, events),
        }
    }
}
