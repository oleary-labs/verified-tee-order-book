//! Gate (chunk 2): invariants after every operation. The book is never
//! crossed, quantity is conserved per order, time priority holds, and fees
//! never pay out more than they collect.

mod common;

use std::collections::BTreeMap;

use book::{Book, Event, Fees, OrderRef};
use common::opgen::{Gen, Op};
use detrand::Rng;

#[derive(Default, Debug)]
struct Ledger {
    submitted: u128,
    filled: u128,
    cancelled: u128,
    rejected: bool,
}

#[test]
fn invariants_hold_after_every_operation() {
    let fees = Fees {
        maker_bps: -3,
        taker_bps: 6,
    };
    let mut book = Book::new(0, fees);
    let mut g = Gen::new(77, 5);
    let mut ledger: BTreeMap<OrderRef, Ledger> = BTreeMap::new();
    let mut out = Vec::new();
    let (mut collected, mut paid) = (0u128, 0u128);
    for i in 0..60_000 {
        let resting = book.orders();
        let op = g.next(&resting);
        out.clear();
        match op {
            Op::Place(o, h) => {
                // A reused ID is rejected as a duplicate; count only new orders.
                if !ledger.contains_key(&o.order_ref()) || book.get(&o.order_ref()).is_none() {
                    ledger.insert(
                        o.order_ref(),
                        Ledger {
                            submitted: o.qty_lots as u128,
                            ..Default::default()
                        },
                    );
                }
                book.place(o, h, &mut out);
            }
            Op::Cancel(r) => book.cancel(r, &mut out),
            Op::CancelAll(a) => book.cancel_all(a, &mut out),
        }
        for e in &out {
            match *e {
                Event::Fill {
                    maker,
                    taker,
                    qty_lots,
                    maker_fee,
                    taker_fee,
                    ..
                } => {
                    ledger.get_mut(&maker).unwrap().filled += qty_lots as u128;
                    ledger.get_mut(&taker).unwrap().filled += qty_lots as u128;
                    assert!(
                        maker_fee + taker_fee as i128 >= 0,
                        "op {i}: fill pays out more than it collects"
                    );
                    collected += taker_fee + maker_fee.max(0) as u128;
                    paid += (-maker_fee).max(0) as u128;
                }
                Event::Cancelled { order, qty_lots, .. } => {
                    if let Some(l) = ledger.get_mut(&order) {
                        l.cancelled += qty_lots as u128;
                    }
                }
                Event::Rejected { order, .. } => {
                    if let Some(l) = ledger.get_mut(&order)
                        && book.get(&order).is_none()
                    {
                        l.rejected = true;
                    }
                }
                Event::Rested { .. } => {}
            }
        }
        book.check_invariants();
        if i % 1_000 == 0 {
            conserve(&book, &ledger);
        }
    }
    conserve(&book, &ledger);
    assert!(collected >= paid);
    println!("fees collected {collected}, rebates paid {paid}");
}

/// For every order: submitted = filled + resting + cancelled (or it was rejected).
fn conserve(book: &Book, ledger: &BTreeMap<OrderRef, Ledger>) {
    for (r, l) in ledger {
        if l.rejected && l.filled == 0 && l.cancelled == 0 {
            continue;
        }
        let resting = book.get(r).map_or(0, |x| x.qty_lots as u128);
        assert_eq!(
            l.submitted,
            l.filled + resting + l.cancelled,
            "conservation broken for {r:?}: {l:?}"
        );
    }
}

#[test]
fn fee_rounding_never_favors_traders() {
    let mut r = Rng::new(3);
    for _ in 0..200_000 {
        let taker = r.below(200) as u16;
        let maker = r.below(taker as u64 * 2 + 1) as i64 - taker as i64;
        let fees = Fees {
            maker_bps: maker as i16,
            taker_bps: taker,
        };
        fees.validate().unwrap();
        let notional = match r.below(3) {
            0 => r.below(100) as u128,
            1 => r.next_u64() as u128,
            _ => (r.next_u64() >> 2) as u128 * (r.next_u64() >> 2) as u128,
        };
        let (m, t) = fees.for_fill(notional);
        assert!(m + t as i128 >= 0, "{fees:?} on {notional}: maker {m} taker {t}");
        // Charges round up and rebates round down, and both are exact to within one unit.
        let exact = |bps: u64| notional as f64 * bps as f64 / 10_000.0;
        if notional < 1 << 100 {
            assert!(t * 10_000 >= notional * taker as u128 && t * 10_000 < notional * taker as u128 + 10_000);
            if maker < 0 {
                let rebate = (-m) as u128;
                assert!(
                    rebate * 10_000 <= notional * (-maker) as u128
                        && (rebate + 1) * 10_000 > notional * (-maker) as u128
                );
            }
        } else {
            assert!((t as f64 - exact(taker as u64)).abs() <= exact(taker as u64) * 1e-12 + 1.0);
        }
    }
    assert!(
        Fees {
            maker_bps: -6,
            taker_bps: 5
        }
        .validate()
        .is_err()
    );
}
