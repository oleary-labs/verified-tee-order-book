//! Gate (chunk 8): level changes, applied to a mirror of the depth, always
//! reproduce the book's own depth. This is what the market-data feed
//! publishes.

mod common;

use std::collections::BTreeMap;

use book::{Book, Fees};
use common::opgen::{Gen, Op};
use types::order::Side;

#[test]
fn level_changes_reproduce_depth() {
    let mut book = Book::new(
        0,
        Fees {
            maker_bps: -1,
            taker_bps: 4,
        },
    );
    let mut g = Gen::new(91, 6);
    let mut mirror: BTreeMap<(Side, u64), (u128, u32)> = BTreeMap::new();
    let mut out = Vec::new();
    let mut published = 0usize;
    for i in 0..40_000u32 {
        let resting = book.orders();
        match g.next(&resting) {
            Op::Place(o, h) => book.place(o, h, &mut out),
            Op::Cancel(r) => book.cancel(r, &mut out),
            Op::CancelAll(a) => book.cancel_all(a, &mut out),
        }
        // Drain at irregular intervals, like blocks of varying size.
        if i % (1 + i % 37) == 0 {
            for c in book.take_level_changes() {
                published += 1;
                if c.count == 0 {
                    assert_eq!(c.qty, 0);
                    assert!(
                        mirror.remove(&(c.side, c.price_ticks)).is_some(),
                        "removed a level never published"
                    );
                } else {
                    mirror.insert((c.side, c.price_ticks), (c.qty, c.count));
                }
            }
            for side in [Side::Bid, Side::Ask] {
                let depth: Vec<(u64, u128, u32)> = book.depth(side, usize::MAX);
                let mine: Vec<(u64, u128, u32)> = mirror
                    .iter()
                    .filter(|((s, _), _)| *s == side)
                    .map(|((_, p), (q, n))| (*p, *q, *n))
                    .collect();
                let mut depth_sorted = depth.clone();
                depth_sorted.sort_unstable_by_key(|d| d.0);
                assert_eq!(mine, depth_sorted, "mirror drifted at op {i}");
            }
        }
    }
    assert!(published > 10_000, "{published} changes");
}
