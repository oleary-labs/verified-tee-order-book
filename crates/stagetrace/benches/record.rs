use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use stagetrace::{ManualClock, MonotonicClock, Stage, Tracer};

fn bench(c: &mut Criterion) {
    let mut g = c.benchmark_group("stagetrace");
    let mut t = Tracer::with_capacity(MonotonicClock::new(), 1 << 20);
    let mut id = 0u64;
    g.bench_function("record_monotonic", |b| {
        b.iter(|| {
            if t.len() == 1 << 20 {
                t.drain();
            }
            id += 1;
            t.record(Stage::Applied, black_box(id));
        })
    });
    let clock = ManualClock::default();
    let mut t = Tracer::with_capacity(&clock, 1 << 20);
    g.bench_function("record_manual_clock", |b| {
        b.iter(|| {
            if t.len() == 1 << 20 {
                t.drain();
            }
            id += 1;
            t.record(Stage::Applied, black_box(id));
        })
    });
    let clock = MonotonicClock::new();
    g.bench_function("clock_read_only", |b| {
        b.iter(|| black_box(stagetrace::Clock::now_ns(&clock)))
    });
    g.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
