//! Gate (chunk 2): pathological shapes finish with bounded memory and no
//! quadratic behavior. Timing ratios are generous, since CI machines are noisy.

use std::time::Instant;

use book::{Book, Event, Fees, NewOrder};
use types::order::{OrderId, OrderKind, Side, Stp};

fn order(account: u32, nonce: u64, side: Side, kind: OrderKind, price: u64, qty: u64) -> NewOrder {
    NewOrder {
        account,
        id: OrderId::Nonce(nonce),
        side,
        kind,
        stp: Stp::CancelTaker,
        price_ticks: price,
        qty_lots: qty,
        expiry_height: u32::MAX,
    }
}

/// Fills `depth` resting asks (at one price or one per price), then sweeps
/// them with one taker. Returns ns per filled order, best of three.
fn sweep_cost(depth: u64, one_level: bool) -> f64 {
    (0..3)
        .map(|_| {
            let mut book = Book::new(
                0,
                Fees {
                    maker_bps: -1,
                    taker_bps: 3,
                },
            );
            let mut out = Vec::new();
            for i in 0..depth {
                let price = if one_level { 1_000 } else { 1_000 + i };
                book.place(
                    order(1 + (i % 50) as u32, i + 1, Side::Ask, OrderKind::Limit, price, 2),
                    1,
                    &mut out,
                );
            }
            out.clear();
            out.reserve(depth as usize + 1);
            let t = Instant::now();
            book.place(
                order(999, 1, Side::Bid, OrderKind::Ioc, 1_000 + depth, depth * 2),
                1,
                &mut out,
            );
            let ns = t.elapsed().as_nanos() as f64 / depth as f64;
            assert_eq!(
                out.iter().filter(|e| matches!(e, Event::Fill { .. })).count() as u64,
                depth
            );
            assert!(book.is_empty());
            book.check_invariants();
            ns
        })
        .fold(f64::INFINITY, f64::min)
}

/// Cancels from the middle of a deep level. Returns ns per cancel.
fn deep_cancel_cost(depth: u64) -> f64 {
    let mut book = Book::new(0, Fees::ZERO);
    let mut out = Vec::new();
    for i in 0..depth {
        book.place(
            order(1 + (i % 50) as u32, i + 1, Side::Bid, OrderKind::Limit, 500, 1),
            1,
            &mut out,
        );
    }
    let n = depth / 2;
    let t = Instant::now();
    for i in (depth / 4)..(depth / 4 + n) {
        book.cancel(
            book::OrderRef {
                account: 1 + (i % 50) as u32,
                id: OrderId::Nonce(i + 1),
            },
            &mut out,
        );
    }
    t.elapsed().as_nanos() as f64 / n as f64
}

#[test]
fn sweeps_and_cancels_scale_linearly() {
    let base = 1_000;
    for one_level in [true, false] {
        let costs: Vec<f64> = [10, 100, 1000]
            .iter()
            .map(|m| sweep_cost(base * m / 10, one_level))
            .collect();
        println!("sweep ns/fill (one level: {one_level}) at 100/1k/10k/... depth: {costs:?}");
        let ratio = costs[2] / costs[0];
        assert!(
            ratio < 6.0,
            "per-fill sweep cost grew {ratio:.1}x from 10x to 1000x depth: {costs:?}"
        );
    }
    let costs: Vec<f64> = [10, 100, 1000]
        .iter()
        .map(|m| deep_cancel_cost(base * m / 10))
        .collect();
    println!("cancel ns at depth 1k/10k/100k: {costs:?}");
    assert!(costs[2] / costs[0] < 6.0, "per-cancel cost grew too fast: {costs:?}");
}

#[test]
fn slots_are_reused_under_churn() {
    let mut book = Book::new(0, Fees::ZERO);
    let mut out = Vec::new();
    let live = 1_000u64;
    for i in 0..500_000u64 {
        book.place(
            order(1, i + 1, Side::Bid, OrderKind::Limit, 100 + i % 37, 1),
            1,
            &mut out,
        );
        if i >= live {
            book.cancel(
                book::OrderRef {
                    account: 1,
                    id: OrderId::Nonce(i + 1 - live),
                },
                &mut out,
            );
        }
        out.clear();
    }
    assert_eq!(book.len() as u64, live);
    assert!(
        book.slab_len() as u64 <= live + 1,
        "slab grew to {} with {live} live orders",
        book.slab_len()
    );
    book.check_invariants();
}

#[test]
fn cancel_all_storm_on_a_huge_account() {
    let mut book = Book::new(0, Fees::ZERO);
    let mut out = Vec::new();
    for i in 0..200_000u64 {
        let account = if i % 2 == 0 { 7 } else { 8 };
        book.place(
            order(account, i + 1, Side::Bid, OrderKind::Limit, 100 + i % 1000, 1),
            1,
            &mut out,
        );
    }
    out.clear();
    book.cancel_all(7, &mut out);
    assert_eq!(out.len(), 100_000);
    assert_eq!(book.len(), 100_000);
    book.check_invariants();
}
