//! Gates (chunk 4): history independence, proofs, blinding, golden roots.

use std::collections::BTreeMap;

use detrand::Rng;
use merkle::{Blinding, Change, ChangeSet, CommitWorker, Key, Namespace, Terminal, Tree, root_of_sorted, state_key};
use types::hash::{Blake3, Domain, Hash32, HashFunction, Sha256, hash_parts_with};

fn key(r: &mut Rng) -> Key {
    std::array::from_fn(|_| r.next_u64() as u8)
}

/// The definition, written independently of `Tree`.
fn spec_root<H: HashFunction>(leaves: &[(Key, Hash32)], depth: usize) -> Hash32 {
    match leaves.len() {
        0 => hash_parts_with::<H>(Domain::StateEmpty, &[]),
        1 => hash_parts_with::<H>(Domain::StateLeaf, &[&leaves[0].0, &leaves[0].1]),
        _ => {
            let bit = |k: &Key| (k[depth / 8] >> (7 - depth % 8)) & 1;
            let l: Vec<_> = leaves.iter().filter(|(k, _)| bit(k) == 0).copied().collect();
            let r: Vec<_> = leaves.iter().filter(|(k, _)| bit(k) == 1).copied().collect();
            hash_parts_with::<H>(
                Domain::StateNode,
                &[&spec_root::<H>(&l, depth + 1), &spec_root::<H>(&r, depth + 1)],
            )
        }
    }
}

fn sorted(m: &BTreeMap<Key, Hash32>) -> Vec<(Key, Hash32)> {
    m.iter().map(|(k, v)| (*k, *v)).collect()
}

/// Random batches of inserts, updates and deletes; the incremental root
/// matches the definition after every batch.
fn incremental_matches_spec<H: HashFunction>() {
    let mut r = Rng::new(5);
    let mut tree = Tree::<H>::new();
    let mut model: BTreeMap<Key, Hash32> = BTreeMap::new();
    // A shared prefix forces long single-child chains near the leaves.
    let prefix: [u8; 30] = std::array::from_fn(|i| i as u8);
    for round in 0..300 {
        let mut cs = ChangeSet::new();
        for _ in 0..r.range(1, 60) {
            let k = match r.below(4) {
                0 if !model.is_empty() => *model.keys().nth(r.below(model.len() as u64) as usize).unwrap(),
                1 => {
                    let mut k = [0u8; 32];
                    k[..30].copy_from_slice(&prefix);
                    k[30] = r.next_u64() as u8;
                    k[31] = r.below(4) as u8;
                    k
                }
                _ => key(&mut r),
            };
            if r.below(4) == 0 {
                cs.delete(k);
                model.remove(&k);
            } else {
                let v = key(&mut r);
                cs.put(k, v);
                model.insert(k, v);
            }
        }
        let root = tree.apply(&cs.into_sorted());
        assert_eq!(root, spec_root::<H>(&sorted(&model), 0), "round {round}");
        assert_eq!(tree.len(), model.len());
        tree.check();
    }
    // Delete everything: back to the empty root, with no nodes left.
    let mut cs = ChangeSet::new();
    for k in model.keys() {
        cs.delete(*k);
    }
    assert_eq!(tree.apply(&cs.into_sorted()), spec_root::<H>(&[], 0));
    assert_eq!(tree.node_count(), 0);
}

#[test]
fn incremental_root_matches_the_definition() {
    incremental_matches_spec::<Sha256>();
    incremental_matches_spec::<Blake3>();
}

/// Gate: the same final state reached by different histories has the same
/// root, including incremental vs bulk-built vs root-only parallel.
#[test]
fn history_independence() {
    let mut r = Rng::new(9);
    let finals: Vec<(Key, Hash32)> = {
        let mut m = BTreeMap::new();
        for _ in 0..5_000 {
            m.insert(key(&mut r), key(&mut r));
        }
        sorted(&m)
    };
    let bulk = Tree::<Sha256>::from_sorted(&finals).root();
    assert_eq!(root_of_sorted::<Sha256>(&finals, 1), bulk);
    assert_eq!(root_of_sorted::<Sha256>(&finals, 8), bulk);
    for seed in 0..4 {
        let mut r = Rng::new(100 + seed);
        let mut tree = Tree::<Sha256>::new();
        // Insert in a random order, in random batch sizes, with decoys that
        // are later deleted and values that are later overwritten.
        let mut order: Vec<usize> = (0..finals.len()).collect();
        for i in (1..order.len()).rev() {
            order.swap(i, r.below(i as u64 + 1) as usize);
        }
        let mut decoys = Vec::new();
        let mut i = 0;
        while i < order.len() {
            let n = r.range(1, 400) as usize;
            let mut cs = ChangeSet::new();
            for &j in &order[i..(i + n).min(order.len())] {
                cs.put(finals[j].0, if r.below(3) == 0 { key(&mut r) } else { finals[j].1 });
            }
            for _ in 0..r.below(20) {
                let d = key(&mut r);
                decoys.push(d);
                cs.put(d, key(&mut r));
            }
            tree.apply(&cs.into_sorted());
            i += n;
        }
        let mut cs = ChangeSet::new();
        for d in decoys {
            cs.delete(d);
        }
        for (k, v) in &finals {
            cs.put(*k, *v);
        }
        assert_eq!(tree.apply(&cs.into_sorted()), bulk, "seed {seed}");
        tree.check();
    }
}

fn proofs<H: HashFunction>() {
    let mut r = Rng::new(21);
    let mut m = BTreeMap::new();
    for _ in 0..3_000 {
        m.insert(key(&mut r), key(&mut r));
    }
    let leaves = sorted(&m);
    let tree = Tree::<H>::from_sorted(&leaves);
    let root = tree.root();
    let mut max_depth = 0;
    for (k, v) in &leaves {
        let p = tree.prove(k);
        max_depth = max_depth.max(p.siblings.len());
        assert!(p.verify::<H>(&root, k, Some(v)));
        assert!(!p.verify::<H>(&root, k, None), "a presence proof can't prove absence");
        let mut wrong = *v;
        wrong[0] ^= 1;
        assert!(!p.verify::<H>(&root, k, Some(&wrong)));
        if !p.siblings.is_empty() {
            let mut bad = p.clone();
            bad.siblings.pop();
            assert!(!bad.verify::<H>(&root, k, Some(v)), "truncated proof");
        }
    }
    let (mut via_empty, mut via_leaf) = (0, 0);
    for _ in 0..3_000 {
        let k = key(&mut r);
        let p = tree.prove(&k);
        assert!(p.verify::<H>(&root, &k, None));
        assert!(!p.verify::<H>(&root, &k, Some(&[0; 32])));
        match p.terminal {
            Terminal::Empty => via_empty += 1,
            Terminal::Leaf { .. } => via_leaf += 1,
        }
        // The neighbor leaf's own key isn't proven absent by this proof.
        if let Terminal::Leaf { key: other, .. } = p.terminal {
            assert!(!p.verify::<H>(&root, &other, None));
        }
    }
    assert!(via_empty > 0 && via_leaf > 0, "both absence shapes exercised");
    println!("{}: max proof depth {max_depth} for {} leaves", H::NAME, leaves.len());
    assert!(max_depth < 40);

    // A proof against a stale root fails once the value changed.
    let (k, v) = leaves[7];
    let p = tree.prove(&k);
    let mut t2 = Tree::<H>::from_sorted(&leaves);
    t2.apply(&[(k, Some([9; 32]))]);
    assert!(!p.verify::<H>(&t2.root(), &k, Some(&v)));
    assert!(t2.prove(&k).verify::<H>(&t2.root(), &k, Some(&[9; 32])));
}

#[test]
fn proofs_verify_presence_and_absence() {
    proofs::<Sha256>();
    proofs::<Blake3>();
}

#[test]
fn blinding_separates_equal_values() {
    let b = Blinding::new([7; 32]);
    let k1 = state_key::<Sha256>(Namespace::Balance, &[1, 0, 0, 0, 0, 0]);
    let k2 = state_key::<Sha256>(Namespace::Balance, &[2, 0, 0, 0, 0, 0]);
    let v = 1_000u128.to_le_bytes();
    let h = |k: &Key, ver| b.value_hash::<Sha256>(k, ver, &v);
    assert_ne!(h(&k1, 5), h(&k2, 5), "same value at different keys");
    assert_ne!(h(&k1, 5), h(&k1, 6), "same value written back later");
    assert_eq!(h(&k1, 5), h(&k1, 5));
    assert_ne!(
        h(&k1, 5),
        Blinding::new([8; 32]).value_hash::<Sha256>(&k1, 5, &v),
        "different blinding key"
    );
    assert_ne!(
        state_key::<Sha256>(Namespace::Balance, &[1]),
        state_key::<Sha256>(Namespace::Account, &[1]),
        "namespaces separate keys"
    );
}

/// Gate: golden roots for fixed leaf sets, under both hashes.
#[test]
fn golden_roots() {
    fn fixed() -> Vec<(Key, Hash32)> {
        let mut m = BTreeMap::new();
        for i in 0u32..1_000 {
            let k = state_key::<Sha256>(Namespace::Order, &i.to_le_bytes());
            m.insert(
                k,
                Blinding::new([3; 32]).value_hash::<Sha256>(&k, i as u64, &i.to_le_bytes()),
            );
        }
        m.into_iter().collect()
    }
    let hex = |h: Hash32| h.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let got = [
        hex(Tree::<Sha256>::new().root()),
        hex(Tree::<Sha256>::from_sorted(&fixed()[..1]).root()),
        hex(Tree::<Sha256>::from_sorted(&fixed()).root()),
        hex(Tree::<Blake3>::new().root()),
        hex(Tree::<Blake3>::from_sorted(&fixed()).root()),
    ];
    let want = GOLDEN;
    assert_eq!(got.map(|s| s), want.map(|s| s.to_string()), "state tree roots changed");
}

const GOLDEN: [&str; 5] = [
    "6af49e1133b4293950c3320613753be66a330307248f94ba5c2d0488377b6949",
    "9891eff828b85beec65ea8df84f0e846ae185f9701372dc5ae06c56d03a77a00",
    "39951a118b081e02463559fbde02ec648f2789a89cc51575039abef3b9e3cb17",
    "521460fbc07a9655f1e07e3e1f22b215097dce54c62e04ebe3d2e3aec6b477d1",
    "e7f65c1e01a37c1fddcab7e6d65c9b285fd145fc9e5ded82fda2773c069f53dc",
];

#[test]
fn worker_matches_synchronous_application() {
    let mut r = Rng::new(31);
    let mut sync = Tree::<Sha256>::new();
    let worker = CommitWorker::spawn(Tree::<Sha256>::new());
    let mut expected = Vec::new();
    for h in 1..=50u64 {
        let mut cs = ChangeSet::new();
        for _ in 0..r.range(0, 500) {
            cs.put(key(&mut r), key(&mut r));
        }
        let changes: Vec<Change> = cs.into_sorted();
        expected.push(sync.apply(&changes));
        worker.submit(h, changes);
    }
    for (i, want) in expected.iter().enumerate() {
        let c = worker.recv();
        assert_eq!((c.height, c.root), (i as u64 + 1, *want));
    }
}
