use criterion::{BatchSize, BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use detrand::Rng;
use merkle::{Change, Key, Tree, root_of_sorted};
use types::hash::{Blake3, Hash32, HashFunction, Sha256};

fn key(r: &mut Rng) -> Key {
    std::array::from_fn(|_| r.next_u64() as u8)
}

fn leaves(n: usize, seed: u64) -> Vec<(Key, Hash32)> {
    let mut r = Rng::new(seed);
    let mut v: Vec<(Key, Hash32)> = (0..n).map(|_| (key(&mut r), key(&mut r))).collect();
    v.sort_unstable_by_key(|x| x.0);
    v.dedup_by_key(|x| x.0);
    v
}

fn run<H: HashFunction>(c: &mut Criterion) {
    let mut g = c.benchmark_group(format!("merkle/{}", H::NAME));
    for n in [100_000usize, 1_000_000] {
        let base = leaves(n, 1);
        let tree = Tree::<H>::from_sorted(&base);
        for batch in [1_000usize, 50_000] {
            // Half updates to existing keys, half new keys.
            let mut r = Rng::new(2);
            let mut changes: Vec<Change> = (0..batch)
                .map(|i| {
                    let k = if i % 2 == 0 {
                        base[r.below(base.len() as u64) as usize].0
                    } else {
                        key(&mut r)
                    };
                    (k, Some(key(&mut r)))
                })
                .collect();
            changes.sort_unstable_by_key(|x| x.0);
            changes.dedup_by_key(|x| x.0);
            g.throughput(Throughput::Elements(changes.len() as u64));
            g.sample_size(10);
            g.bench_with_input(
                BenchmarkId::new(format!("apply_{n}_leaves"), batch),
                &changes,
                |b, ch| b.iter_batched_ref(|| Tree::<H>::from_sorted(&base), |t| t.apply(ch), BatchSize::LargeInput),
            );
        }
        drop(tree);
        g.throughput(Throughput::Elements(n as u64));
        g.bench_with_input(BenchmarkId::new("bulk_build", n), &base, |b, l| {
            b.iter(|| Tree::<H>::from_sorted(l))
        });
        g.bench_with_input(BenchmarkId::new("root_only_8_threads", n), &base, |b, l| {
            b.iter(|| root_of_sorted::<H>(l, 8))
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
