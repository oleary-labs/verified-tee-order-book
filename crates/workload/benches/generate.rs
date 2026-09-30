use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use workload::{Profile, WorkloadConfig, generate, log::encode_log};

fn config() -> WorkloadConfig {
    WorkloadConfig {
        profile: Profile::Mixed,
        seed: 1,
        duration_ns: 1_000_000_000,
        rate_per_sec: 100_000,
        markets: 8,
        accounts: 1000,
    }
}

fn bench(c: &mut Criterion) {
    let n = generate(&config()).unwrap().entries.len() as u64;
    let mut g = c.benchmark_group("workload");
    g.throughput(Throughput::Elements(n));
    g.bench_function("generate_mixed_100k", |b| b.iter(|| generate(&config()).unwrap()));
    let w = generate(&config()).unwrap();
    g.bench_function("encode_mixed_100k", |b| b.iter(|| encode_log(&w)));
    let (bytes, _) = encode_log(&w);
    g.bench_function("decode_mixed_100k", |b| {
        b.iter(|| workload::log::decode_log(&bytes).unwrap())
    });
    g.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
