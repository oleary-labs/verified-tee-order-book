//! Gate (chunk 2): across millions of generated operations, every event and
//! the book's contents match a naive reference book.

mod common;

use std::collections::BTreeMap;

use adapter::book_ops::{BookOp, book_ops};
use book::{Book, Event, Fees};
use common::Reference;
use common::opgen::{Gen, Op};
use workload::{Profile, WorkloadConfig, generate};

fn ops_per_seed() -> u64 {
    std::env::var("BOOK_DIFF_OPS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(500_000)
}

fn apply(book: &mut Book, reference: &mut Reference, op: Op, a: &mut Vec<Event>, b: &mut Vec<Event>) {
    match op {
        Op::Place(o, h) => {
            book.place(o, h, a);
            reference.place(o, h, b);
        }
        Op::Cancel(r) => {
            book.cancel(r, a);
            reference.cancel(r, b);
        }
        Op::CancelAll(acc) => {
            book.cancel_all(acc, a);
            reference.cancel_all(acc, b);
        }
    }
}

#[test]
fn random_operations_match_the_reference() {
    let fee_schedules = [
        Fees::ZERO,
        Fees {
            maker_bps: -2,
            taker_bps: 5,
        },
        Fees {
            maker_bps: 3,
            taker_bps: 7,
        },
        Fees {
            maker_bps: -9,
            taker_bps: 9,
        },
    ];
    let mut total = 0u64;
    let mut fills = 0u64;
    let mut peak = 0usize;
    for (seed, fees) in fee_schedules.into_iter().enumerate() {
        let mut book = Book::new(0, fees);
        let mut reference = Reference::new(fees);
        let mut g = Gen::new(seed as u64 + 1, 6);
        // Half the seeds rarely cancel, so their books grow deep and sweeps get long.
        // Wider prices mean more orders rest without crossing.
        if seed % 2 == 1 {
            g.cancel_pct = 3;
            g.cancel_all_ppm = 100;
            g.spread = 200;
        }
        let (mut a, mut b) = (Vec::new(), Vec::new());
        // Deep books make the O(n) reference slow, so those seeds run fewer operations.
        let n = if seed % 2 == 1 {
            ops_per_seed() / 5
        } else {
            ops_per_seed()
        };
        for i in 0..n {
            peak = peak.max(reference.orders.len());
            let op = g.next(&reference.orders);
            a.clear();
            b.clear();
            apply(&mut book, &mut reference, op, &mut a, &mut b);
            assert_eq!(a, b, "seed {seed} op {i}: {op:?}");
            fills += a.iter().filter(|e| matches!(e, Event::Fill { .. })).count() as u64;
            if i % 997 == 0 {
                assert_eq!(
                    book.orders(),
                    reference.snapshot(),
                    "seed {seed} op {i}: book contents differ"
                );
                book.check_invariants();
            }
        }
        assert_eq!(book.orders(), reference.snapshot());
        total += n;
    }
    println!("{total} operations, {fills} fills, peak book size {peak}");
    assert!(fills > total / 20, "the generator should produce plenty of fills");
    assert!(peak > 500, "some seeds should grow deep books");
}

/// The shared workload corpus, every profile, through both books.
#[test]
fn workload_profiles_match_the_reference() {
    for profile in Profile::ALL {
        let cfg = WorkloadConfig {
            profile,
            seed: 5,
            duration_ns: 3_000_000_000,
            rate_per_sec: 3_000,
            markets: 4,
            accounts: 60,
        };
        let w = generate(&cfg).unwrap();
        let adapted = adapter::adapt(&w).unwrap();
        let faults: Vec<_> = w.entries.iter().map(|e| e.fault).collect();
        let ops = book_ops(&adapted, &faults);
        let fees = Fees {
            maker_bps: -1,
            taker_bps: 4,
        };
        let mut books: BTreeMap<u16, (Book, Reference)> = BTreeMap::new();
        let (mut a, mut b) = (Vec::new(), Vec::new());
        for (i, m) in ops.iter().enumerate() {
            let (book, reference) = books
                .entry(m.market)
                .or_insert_with(|| (Book::new(m.market, fees), Reference::new(fees)));
            a.clear();
            b.clear();
            let op = match m.op {
                BookOp::Place(o) => Op::Place(o, m.height),
                BookOp::Cancel(r) => Op::Cancel(r),
                BookOp::CancelAll(acc) => Op::CancelAll(acc),
            };
            apply(book, reference, op, &mut a, &mut b);
            assert_eq!(a, b, "{profile} op {i}");
        }
        for (book, reference) in books.values() {
            assert_eq!(book.orders(), reference.snapshot(), "{profile}");
            book.check_invariants();
        }
    }
}
