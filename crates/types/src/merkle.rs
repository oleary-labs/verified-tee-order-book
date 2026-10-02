//! Ordered binary Merkle trees for `data_root` and `outcomes_root`.
//!
//! The shape is RFC 6962's: a tree of `n` leaves splits at the largest power
//! of two below `n`. Built bottom-up, that is the same as pairing nodes level
//! by level and promoting an unpaired last node unchanged. Unlike
//! duplicating the last node (Bitcoin's construction), this gives every list
//! a distinct root. Leaves and internal nodes use different domain tags.
//!
//! This is not the sparse state tree; that is the `merkle` crate (chunk 4).

use crate::hash::{Domain, Hash32, HashFunction, ProtocolHash, hash_parts_with};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreeDomains {
    pub leaf: Domain,
    pub node: Domain,
    pub empty: Domain,
}

/// Batch transactions, committed by `BatchBody::data_root`.
pub const DATA: TreeDomains = TreeDomains {
    leaf: Domain::DataLeaf,
    node: Domain::DataNode,
    empty: Domain::DataEmpty,
};
/// A block's ordered outcomes, committed by `BlockCommitment::outcomes_root`.
pub const OUTCOMES: TreeDomains = TreeDomains {
    leaf: Domain::OutcomeLeaf,
    node: Domain::OutcomeNode,
    empty: Domain::OutcomeEmpty,
};

pub fn leaf_hash_with<H: HashFunction>(d: TreeDomains, item: &[u8]) -> Hash32 {
    hash_parts_with::<H>(d.leaf, &[item])
}

pub fn leaf_hash(d: TreeDomains, item: &[u8]) -> Hash32 {
    leaf_hash_with::<ProtocolHash>(d, item)
}

pub fn node_hash_with<H: HashFunction>(d: TreeDomains, left: &Hash32, right: &Hash32) -> Hash32 {
    hash_parts_with::<H>(d.node, &[left, right])
}

/// Root over leaf hashes.
pub fn root_with<H: HashFunction>(d: TreeDomains, leaves: &[Hash32]) -> Hash32 {
    if leaves.is_empty() {
        return hash_parts_with::<H>(d.empty, &[]);
    }
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        for i in 0..next_len {
            level[i] = match (level.get(2 * i), level.get(2 * i + 1)) {
                (Some(l), Some(r)) => node_hash_with::<H>(d, l, r),
                (Some(l), None) => *l,
                _ => unreachable!(),
            };
        }
        level.truncate(next_len);
    }
    level[0]
}

pub fn root(d: TreeDomains, leaves: &[Hash32]) -> Hash32 {
    root_with::<ProtocolHash>(d, leaves)
}

/// Sibling hashes from leaf `index` to the root. Levels where the node is
/// promoted contribute no sibling.
pub fn proof_with<H: HashFunction>(d: TreeDomains, leaves: &[Hash32], index: usize) -> Vec<Hash32> {
    assert!(index < leaves.len(), "index out of range");
    let mut path = Vec::new();
    let mut level = leaves.to_vec();
    let mut idx = index;
    while level.len() > 1 {
        let sibling = idx ^ 1;
        if sibling < level.len() {
            path.push(level[sibling]);
        }
        let next: Vec<Hash32> = level
            .chunks(2)
            .map(|c| {
                if c.len() == 2 {
                    node_hash_with::<H>(d, &c[0], &c[1])
                } else {
                    c[0]
                }
            })
            .collect();
        level = next;
        idx /= 2;
    }
    path
}

pub fn proof(d: TreeDomains, leaves: &[Hash32], index: usize) -> Vec<Hash32> {
    proof_with::<ProtocolHash>(d, leaves, index)
}

/// Every level of the tree, leaves first and the root last. Build once to
/// extract many proofs with [`proof_from_levels`] in O(log n) each.
pub fn levels_with<H: HashFunction>(d: TreeDomains, leaves: &[Hash32]) -> Vec<Vec<Hash32>> {
    let mut out = vec![leaves.to_vec()];
    while out.last().expect("non-empty").len() > 1 {
        let next = out
            .last()
            .expect("non-empty")
            .chunks(2)
            .map(|c| {
                if c.len() == 2 {
                    node_hash_with::<H>(d, &c[0], &c[1])
                } else {
                    c[0]
                }
            })
            .collect();
        out.push(next);
    }
    out
}

pub fn levels(d: TreeDomains, leaves: &[Hash32]) -> Vec<Vec<Hash32>> {
    levels_with::<ProtocolHash>(d, leaves)
}

/// The proof for leaf `index`, from precomputed levels.
pub fn proof_from_levels(levels: &[Vec<Hash32>], index: usize) -> Vec<Hash32> {
    let mut path = Vec::new();
    let mut idx = index;
    for level in &levels[..levels.len().saturating_sub(1)] {
        let sibling = idx ^ 1;
        if sibling < level.len() {
            path.push(level[sibling]);
        }
        idx /= 2;
    }
    path
}

/// Checks that `leaf` is at `index` in a tree of `len` leaves with `root`.
pub fn verify_with<H: HashFunction>(
    d: TreeDomains,
    leaf: &Hash32,
    index: usize,
    len: usize,
    path: &[Hash32],
    root: &Hash32,
) -> bool {
    if index >= len {
        return false;
    }
    let (mut acc, mut idx, mut n, mut used) = (*leaf, index, len, 0);
    while n > 1 {
        let sibling = idx ^ 1;
        if sibling < n {
            let Some(s) = path.get(used) else { return false };
            used += 1;
            acc = if idx % 2 == 0 {
                node_hash_with::<H>(d, &acc, s)
            } else {
                node_hash_with::<H>(d, s, &acc)
            };
        }
        idx /= 2;
        n = n.div_ceil(2);
    }
    used == path.len() && acc == *root
}

pub fn verify(d: TreeDomains, leaf: &Hash32, index: usize, len: usize, path: &[Hash32], root: &Hash32) -> bool {
    verify_with::<ProtocolHash>(d, leaf, index, len, path, root)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6962's recursive definition, for comparison.
    fn rfc6962(d: TreeDomains, leaves: &[Hash32]) -> Hash32 {
        match leaves.len() {
            0 => hash_parts_with::<ProtocolHash>(d.empty, &[]),
            1 => leaves[0],
            n => {
                let k = 1 << (usize::BITS - 1 - (n - 1).leading_zeros());
                node_hash_with::<ProtocolHash>(d, &rfc6962(d, &leaves[..k]), &rfc6962(d, &leaves[k..]))
            }
        }
    }

    fn leaves(n: usize) -> Vec<Hash32> {
        (0..n as u32).map(|i| leaf_hash(DATA, &i.to_le_bytes())).collect()
    }

    #[test]
    fn matches_rfc6962_shape() {
        for n in 0..130 {
            let l = leaves(n);
            assert_eq!(root(DATA, &l), rfc6962(DATA, &l), "n={n}");
        }
    }

    #[test]
    fn proofs_verify_and_reject_tampering() {
        for n in 1..70 {
            let l = leaves(n);
            let r = root(DATA, &l);
            for i in 0..n {
                let p = proof(DATA, &l, i);
                assert!(verify(DATA, &l[i], i, n, &p, &r), "n={n} i={i}");
                assert!(!verify(DATA, &l[i], (i + 1) % n.max(2), n, &p, &r) || n == 1 || l[i] == l[(i + 1) % n]);
                let mut bad = l[i];
                bad[0] ^= 1;
                assert!(!verify(DATA, &bad, i, n, &p, &r));
                assert!(!verify(OUTCOMES, &l[i], i, n, &p, &r) || n == 1);
            }
        }
    }

    #[test]
    fn proofs_from_levels_match() {
        for n in 1..70 {
            let l = leaves(n);
            let lv = levels(DATA, &l);
            assert_eq!(lv.last().unwrap()[0], root(DATA, &l));
            for i in 0..n {
                assert_eq!(proof_from_levels(&lv, i), proof(DATA, &l, i), "n={n} i={i}");
            }
        }
    }

    #[test]
    fn distinct_lists_have_distinct_roots() {
        // Duplicating the last leaf must not reproduce the root (the Bitcoin mutation).
        let l = leaves(3);
        let mut dup = l.clone();
        dup.push(l[2]);
        assert_ne!(root(DATA, &l), root(DATA, &dup));
        assert_ne!(root(DATA, &[]), root(OUTCOMES, &[]));
    }
}
