use std::collections::BTreeMap;
use std::hint::black_box;

use adapter::book_ops::{book_ops, run};
use book::{Book, Fees, NewOrder, OrderRef};
use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use types::order::{OrderId, OrderKind, Side, Stp};
use workload::{Profile, WorkloadConfig, generate};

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

/// A book with `n` resting orders on each side around 10,000.
fn seeded(n: u64) -> Book {
    let mut b = Book::new(
        0,
        Fees {
            maker_bps: -1,
            taker_bps: 4,
        },
    );
    let mut out = Vec::new();
    for i in 0..n {
        b.place(
            order(
                1 + (i % 100) as u32,
                2 * i + 1,
                Side::Bid,
                OrderKind::Limit,
                9_999 - i % 50,
                10,
            ),
            1,
            &mut out,
        );
        b.place(
            order(
                1 + (i % 100) as u32,
                2 * i + 2,
                Side::Ask,
                OrderKind::Limit,
                10_001 + i % 50,
                10,
            ),
            1,
            &mut out,
        );
    }
    b
}

fn bench(c: &mut Criterion) {
    let mut g = c.benchmark_group("book");
    let mut out = Vec::with_capacity(64);
    let mut nonce = 10_000_000u64;

    let mut b = seeded(10_000);
    g.bench_function("place_passive_then_cancel", |bench| {
        bench.iter(|| {
            nonce += 1;
            out.clear();
            b.place(
                order(500, nonce, Side::Bid, OrderKind::Limit, 9_990 - nonce % 40, 5),
                1,
                &mut out,
            );
            b.cancel(
                OrderRef {
                    account: 500,
                    id: OrderId::Nonce(nonce),
                },
                &mut out,
            );
        })
    });
    g.bench_function("ioc_take_one_fill", |bench| {
        bench.iter_batched_ref(
            || seeded(1_000),
            |b| {
                out.clear();
                b.place(order(999, 1, Side::Bid, OrderKind::Ioc, 10_001, 5), 1, &mut out);
            },
            BatchSize::LargeInput,
        )
    });
    g.bench_function("sweep_50_levels", |bench| {
        bench.iter_batched_ref(
            || seeded(1_000),
            |b| {
                out.clear();
                b.place(
                    order(999, 1, Side::Bid, OrderKind::Ioc, 20_000, 10 * 1_000),
                    1,
                    &mut out,
                );
            },
            BatchSize::LargeInput,
        )
    });

    for profile in [Profile::Mixed, Profile::MarketMaker, Profile::DeepLevels] {
        let cfg = WorkloadConfig {
            profile,
            seed: 1,
            duration_ns: 10_000_000_000,
            rate_per_sec: 20_000,
            markets: 4,
            accounts: 1_000,
        };
        let w = generate(&cfg).unwrap();
        let adapted = adapter::adapt(&w).unwrap();
        let faults: Vec<_> = w.entries.iter().map(|e| e.fault).collect();
        let ops = book_ops(&adapted, &faults);
        g.throughput(Throughput::Elements(ops.len() as u64));
        g.sample_size(10);
        g.bench_function(format!("replay_{profile}"), |bench| {
            bench.iter(|| {
                let mut books = BTreeMap::new();
                let mut events = Vec::with_capacity(ops.len() * 2);
                run(
                    black_box(&ops),
                    Fees {
                        maker_bps: -1,
                        taker_bps: 4,
                    },
                    &mut books,
                    &mut events,
                );
                events.len()
            })
        });
    }
    g.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
