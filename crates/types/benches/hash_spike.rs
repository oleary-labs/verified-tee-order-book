//! SHA-256 vs BLAKE3 on the shapes the protocol actually hashes.

use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use types::hash::{Blake3, Domain, Hash32, HashFunction, Sha256, hash_parts_with};
use types::merkle::{DATA, node_hash_with, root_with};

fn leaves(n: usize) -> Vec<Hash32> {
    (0..n as u64)
        .map(|i| hash_parts_with::<Sha256>(Domain::DataLeaf, &[&i.to_le_bytes()]))
        .collect()
}

fn run<H: HashFunction>(c: &mut Criterion) {
    let name = H::NAME;
    let mut g = c.benchmark_group(format!("hash/{name}"));
    let (l, r) = ([1u8; 32], [2u8; 32]);
    g.bench_function("node_64B", |b| {
        b.iter(|| node_hash_with::<H>(DATA, black_box(&l), black_box(&r)))
    });
    let tx = [7u8; 113];
    g.bench_function("leaf_113B", |b| {
        b.iter(|| hash_parts_with::<H>(Domain::DataLeaf, &[black_box(&tx)]))
    });
    for n in [60_000usize, 1_000_000] {
        let ls = leaves(n);
        g.throughput(Throughput::Elements(n as u64));
        g.sample_size(10);
        g.bench_with_input(BenchmarkId::new("root", n), &ls, |b, ls| {
            b.iter(|| root_with::<H>(DATA, black_box(ls)))
        });
    }
    g.finish();
}

fn bench(c: &mut Criterion) {
    run::<Sha256>(c);
    run::<Blake3>(c);
}

criterion_group!(benches, bench);
criterion_main!(benches);
