use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use types::{Canonical, decode, encode, samples};

fn bench_type<T: Canonical + Clone>(c: &mut Criterion, name: &str, v: T) {
    let bytes = encode(&v);
    let mut g = c.benchmark_group(format!("codec/{name}"));
    g.throughput(Throughput::Bytes(bytes.len() as u64));
    let mut buf = Vec::with_capacity(bytes.len());
    g.bench_function("encode", |b| {
        b.iter(|| {
            buf.clear();
            black_box(&v).serialize(&mut buf).unwrap();
        })
    });
    g.bench_function("decode", |b| b.iter(|| decode::<T>(black_box(&bytes)).unwrap()));
    g.finish();
}

fn bench(c: &mut Criterion) {
    bench_type(c, "envelope", samples::envelope());
    bench_type(c, "channel_envelope", samples::channel_envelope());
    bench_type(c, "signed_order", samples::signed_order());
    bench_type(c, "batch_header", samples::batch().header);
    bench_type(c, "batch_8_txs", samples::batch());
    bench_type(c, "finalized_block", samples::finalized_block());
    bench_type(c, "signed_commitment", samples::signed_commitment());
}

criterion_group!(benches, bench);
criterion_main!(benches);
