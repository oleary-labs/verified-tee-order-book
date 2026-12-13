//! The shared corpus through the book produces a pinned event stream, so any
//! change to matching behavior shows up as a golden mismatch.

use std::collections::BTreeMap;

use adapter::book_ops::{book_ops, run};
use book::{CancelReason, Event, Fees, OrderRef, RejectReason};
use types::order::{OrderId, Side};
use workload::{Profile, WorkloadConfig, generate};

fn put_ref(b: &mut Vec<u8>, r: &OrderRef) {
    b.extend(r.account.to_le_bytes());
    match r.id {
        OrderId::Nonce(n) => {
            b.push(0);
            b.extend(n.to_le_bytes());
        }
        OrderId::Channel { channel, seq } => {
            b.push(1);
            b.extend(channel.to_le_bytes());
            b.extend(seq.to_le_bytes());
        }
        OrderId::Liquidation { seq } => {
            b.push(2);
            b.extend(seq.to_le_bytes());
        }
    }
}

/// A stable byte encoding of events, independent of `Debug` formatting.
fn encode(events: &[Event]) -> Vec<u8> {
    let mut b = Vec::new();
    let side = |s: Side| if s == Side::Bid { 0u8 } else { 1 };
    for e in events {
        match e {
            Event::Fill {
                maker,
                taker,
                taker_side,
                price_ticks,
                qty_lots,
                maker_fee,
                taker_fee,
            } => {
                b.push(0);
                put_ref(&mut b, maker);
                put_ref(&mut b, taker);
                b.push(side(*taker_side));
                b.extend(price_ticks.to_le_bytes());
                b.extend(qty_lots.to_le_bytes());
                b.extend(maker_fee.to_le_bytes());
                b.extend(taker_fee.to_le_bytes());
            }
            Event::Rested {
                order,
                side: s,
                price_ticks,
                qty_lots,
            } => {
                b.push(1);
                put_ref(&mut b, order);
                b.push(side(*s));
                b.extend(price_ticks.to_le_bytes());
                b.extend(qty_lots.to_le_bytes());
            }
            Event::Cancelled {
                order,
                qty_lots,
                reason,
            } => {
                b.push(2);
                put_ref(&mut b, order);
                b.extend(qty_lots.to_le_bytes());
                b.push(match reason {
                    CancelReason::User => 0,
                    CancelReason::CancelAll => 1,
                    CancelReason::Unfilled => 2,
                    CancelReason::SelfTrade => 3,
                    CancelReason::Expired => 4,
                    CancelReason::Liquidation => 5,
                });
            }
            Event::Rejected { order, reason } => {
                b.push(3);
                put_ref(&mut b, order);
                b.push(match reason {
                    RejectReason::ZeroQuantity => 0,
                    RejectReason::ZeroPrice => 1,
                    RejectReason::OutOfRange => 2,
                    RejectReason::DuplicateId => 3,
                    RejectReason::PostOnlyWouldCross => 4,
                    RejectReason::Expired => 5,
                    RejectReason::UnknownOrder => 6,
                });
            }
        }
    }
    b
}

const GOLDEN: &str = "9908f2e96a77d89b44a85db792b9f0d2955c5ecd90859e33df653597ec30c051";

#[test]
fn mixed_workload_event_stream_is_pinned() {
    let cfg = WorkloadConfig {
        profile: Profile::Mixed,
        seed: 9,
        duration_ns: 5_000_000_000,
        rate_per_sec: 5_000,
        markets: 4,
        accounts: 300,
    };
    let w = generate(&cfg).unwrap();
    let adapted = adapter::adapt(&w).unwrap();
    let faults: Vec<_> = w.entries.iter().map(|e| e.fault).collect();
    let ops = book_ops(&adapted, &faults);
    let digest = |_: ()| {
        let mut books = BTreeMap::new();
        let mut events = Vec::new();
        run(
            &ops,
            Fees {
                maker_bps: -1,
                taker_bps: 4,
            },
            &mut books,
            &mut events,
        );
        let fills = events.iter().filter(|e| matches!(e, Event::Fill { .. })).count();
        (
            workload::log::hex(&workload::log::sha256(&encode(&events))),
            events.len(),
            fills,
        )
    };
    let (d1, n, fills) = digest(());
    let (d2, _, _) = digest(());
    assert_eq!(d1, d2, "two runs in one process differ");
    println!("{} ops -> {n} events, {fills} fills, digest {d1}", ops.len());
    assert!(fills > 1_000);
    assert_eq!(d1, GOLDEN, "matching behavior changed; update GOLDEN if intended");
}
