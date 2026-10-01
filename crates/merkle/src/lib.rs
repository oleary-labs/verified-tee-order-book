//! State tree (implementation plan, chunk 4).
//!
//! A binary sparse Merkle tree over 256-bit keys, with one compression: a
//! subtree that holds exactly one leaf is represented by that leaf. Its
//! shape therefore depends only on the set of keys, never on the order of
//! updates (history independence), so a tree rebuilt from a snapshot has the
//! same root as one maintained incrementally.
//!
//! The root of a subtree at bit depth `d` holding sorted leaves `L` is:
//!
//! ```text
//! root(L, d) = EMPTY                                   if L is empty
//!            = H_leaf(key || value_hash)               if L = {(key, value_hash)}
//!            = H_node(root(L0, d+1) || root(L1, d+1))  otherwise
//! ```
//!
//! where `L0` and `L1` are the leaves whose key bit `d` (most significant
//! first) is 0 and 1. Leaves, nodes and the empty subtree hash under
//! different domains.
//!
//! Updates arrive once per block as a sorted change set, so a leaf written
//! many times in a block is hashed once, and paths shared within the batch
//! are rehashed once. Values are committed through [`Blinding`], so proofs
//! don't expose guessable neighbor values.

mod blind;
mod proof;
mod worker;

use std::marker::PhantomData;

use types::hash::{Domain, Hash32, HashFunction, ProtocolHash, hash_parts_with};

pub use blind::{Blinding, Namespace, state_key};
pub use proof::{Proof, Terminal};
pub use worker::{CommitWorker, Committed};

pub type Key = [u8; 32];

/// One change: set a key's value hash, or delete the key (`None`).
pub type Change = (Key, Option<Hash32>);

/// The final value of every key touched in one block.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChangeSet {
    changes: std::collections::BTreeMap<Key, Option<Hash32>>,
}

impl ChangeSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Later writes to the same key replace earlier ones.
    pub fn put(&mut self, key: Key, value_hash: Hash32) {
        self.changes.insert(key, Some(value_hash));
    }

    pub fn delete(&mut self, key: Key) {
        self.changes.insert(key, None);
    }

    pub fn len(&self) -> usize {
        self.changes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    /// Sorted by key, one entry per key.
    pub fn into_sorted(self) -> Vec<Change> {
        self.changes.into_iter().collect()
    }
}

/// Key bit `depth`, most significant bit first.
#[inline]
pub fn bit(key: &Key, depth: usize) -> bool {
    (key[depth / 8] >> (7 - depth % 8)) & 1 == 1
}

pub fn empty_hash<H: HashFunction>() -> Hash32 {
    hash_parts_with::<H>(Domain::StateEmpty, &[])
}

pub fn leaf_hash<H: HashFunction>(key: &Key, value_hash: &Hash32) -> Hash32 {
    hash_parts_with::<H>(Domain::StateLeaf, &[key, value_hash])
}

pub fn node_hash<H: HashFunction>(left: &Hash32, right: &Hash32) -> Hash32 {
    hash_parts_with::<H>(Domain::StateNode, &[left, right])
}

/// Node references: `EMPTY`, a leaf (`LEAF` bit set, index into `leaves`)
/// or an internal node (index into `internals`). Separate slabs keep
/// internal nodes, about 1.4 per leaf, at 40 bytes instead of a leaf's 96.
const EMPTY: u32 = u32::MAX;
const LEAF: u32 = 1 << 31;

#[derive(Clone, Copy, Debug)]
struct LeafNode {
    key: Key,
    value: Hash32,
    hash: Hash32,
}

#[derive(Clone, Copy, Debug)]
struct InternalNode {
    left: u32,
    right: u32,
    hash: Hash32,
}

enum View {
    Empty,
    Leaf(LeafNode),
    Internal(InternalNode),
}

/// The in-memory state tree. The empty subtree is not stored.
pub struct Tree<H: HashFunction = ProtocolHash> {
    leaves: Vec<LeafNode>,
    internals: Vec<InternalNode>,
    free_leaves: Vec<u32>,
    free_internals: Vec<u32>,
    root: u32,
    len: usize,
    empty: Hash32,
    _hash: PhantomData<H>,
}

impl<H: HashFunction> Default for Tree<H> {
    fn default() -> Self {
        Self::new()
    }
}

impl<H: HashFunction> Tree<H> {
    pub fn new() -> Self {
        Tree {
            leaves: Vec::new(),
            internals: Vec::new(),
            free_leaves: Vec::new(),
            free_internals: Vec::new(),
            root: EMPTY,
            len: 0,
            empty: empty_hash::<H>(),
            _hash: PhantomData,
        }
    }

    /// Builds a tree from leaves sorted by key, with no duplicate keys.
    pub fn from_sorted(leaves: &[(Key, Hash32)]) -> Self {
        assert!(
            leaves.windows(2).all(|w| w[0].0 < w[1].0),
            "leaves must be sorted with unique keys"
        );
        let mut t = Self::new();
        t.leaves.reserve_exact(leaves.len());
        // Random keys give about 1.44 internal nodes per leaf.
        t.internals.reserve_exact(leaves.len() * 3 / 2 + 16);
        t.root = t.build(0, leaves);
        t.len = leaves.len();
        t
    }

    pub fn root(&self) -> Hash32 {
        self.hash_of(self.root)
    }

    /// Number of leaves.
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Live nodes (leaves plus internal nodes), for memory accounting.
    pub fn node_count(&self) -> usize {
        self.leaves.len() - self.free_leaves.len() + self.internals.len() - self.free_internals.len()
    }

    fn view(&self, r: u32) -> View {
        if r == EMPTY {
            View::Empty
        } else if r & LEAF != 0 {
            View::Leaf(self.leaves[(r & !LEAF) as usize])
        } else {
            View::Internal(self.internals[r as usize])
        }
    }

    pub fn get(&self, key: &Key) -> Option<Hash32> {
        let mut r = self.root;
        let mut depth = 0;
        loop {
            match self.view(r) {
                View::Empty => return None,
                View::Leaf(l) => return (l.key == *key).then_some(l.value),
                View::Internal(n) => {
                    r = if bit(key, depth) { n.right } else { n.left };
                    depth += 1;
                }
            }
        }
    }

    /// Applies one block's changes, sorted by key with unique keys.
    /// Returns the new root.
    pub fn apply(&mut self, changes: &[Change]) -> Hash32 {
        debug_assert!(
            changes.windows(2).all(|w| w[0].0 < w[1].0),
            "changes must be sorted with unique keys"
        );
        let root = self.root;
        self.root = self.update(root, 0, changes);
        self.root()
    }

    fn hash_of(&self, r: u32) -> Hash32 {
        match self.view(r) {
            View::Empty => self.empty,
            View::Leaf(l) => l.hash,
            View::Internal(n) => n.hash,
        }
    }

    fn leaf(&mut self, key: Key, value: Hash32) -> u32 {
        let node = LeafNode {
            key,
            value,
            hash: leaf_hash::<H>(&key, &value),
        };
        let i = match self.free_leaves.pop() {
            Some(i) => {
                self.leaves[i as usize] = node;
                i
            }
            None => {
                assert!(self.leaves.len() < LEAF as usize - 1, "leaf slab full");
                self.leaves.push(node);
                (self.leaves.len() - 1) as u32
            }
        };
        i | LEAF
    }

    fn internal(&mut self, left: u32, right: u32) -> u32 {
        let node = InternalNode {
            left,
            right,
            hash: node_hash::<H>(&self.hash_of(left), &self.hash_of(right)),
        };
        match self.free_internals.pop() {
            Some(i) => {
                self.internals[i as usize] = node;
                i
            }
            None => {
                assert!(self.internals.len() < LEAF as usize - 1, "internal slab full");
                self.internals.push(node);
                (self.internals.len() - 1) as u32
            }
        }
    }

    fn release(&mut self, r: u32) {
        if r == EMPTY {
        } else if r & LEAF != 0 {
            self.free_leaves.push(r & !LEAF);
        } else {
            self.free_internals.push(r);
        }
    }

    /// Builds the subtree at `depth` for sorted, present leaves.
    fn build(&mut self, depth: usize, leaves: &[(Key, Hash32)]) -> u32 {
        match leaves.len() {
            0 => EMPTY,
            1 => self.leaf(leaves[0].0, leaves[0].1),
            _ => {
                let split = leaves.partition_point(|(k, _)| !bit(k, depth));
                let l = self.build(depth + 1, &leaves[..split]);
                let r = self.build(depth + 1, &leaves[split..]);
                self.internal(l, r)
            }
        }
    }

    fn update(&mut self, r: u32, depth: usize, changes: &[Change]) -> u32 {
        if changes.is_empty() {
            return r;
        }
        match self.view(r) {
            View::Empty => {
                let inserts: Vec<(Key, Hash32)> = changes.iter().filter_map(|(k, v)| v.map(|v| (*k, v))).collect();
                self.len += inserts.len();
                self.build(depth, &inserts)
            }
            View::Leaf(LeafNode { key, value, .. }) => {
                // Merge the existing leaf into the changes; a change to the same key overrides it.
                let mut leaves = Vec::with_capacity(changes.len() + 1);
                let mut existing = Some((key, value));
                for (k, v) in changes {
                    if let Some((ek, ev)) = existing {
                        if ek < *k {
                            leaves.push((ek, ev));
                            existing = None;
                        } else if ek == *k {
                            existing = None;
                        }
                    }
                    if let Some(v) = v {
                        leaves.push((*k, *v));
                    }
                }
                leaves.extend(existing);
                self.len = self.len + leaves.len() - 1;
                self.release(r);
                self.build(depth, &leaves)
            }
            View::Internal(InternalNode { left, right, .. }) => {
                let split = changes.partition_point(|(k, _)| !bit(k, depth));
                let nl = self.update(left, depth + 1, &changes[..split]);
                let nr = self.update(right, depth + 1, &changes[split..]);
                let is_leaf = |x: u32| x != EMPTY && x & LEAF != 0;
                // Keep the representation canonical: no internal node over a lone leaf.
                if nl == EMPTY && nr == EMPTY {
                    self.release(r);
                    EMPTY
                } else if nl == EMPTY && is_leaf(nr) {
                    self.release(r);
                    nr
                } else if nr == EMPTY && is_leaf(nl) {
                    self.release(r);
                    nl
                } else {
                    let hash = node_hash::<H>(&self.hash_of(nl), &self.hash_of(nr));
                    self.internals[r as usize] = InternalNode {
                        left: nl,
                        right: nr,
                        hash,
                    };
                    r
                }
            }
        }
    }

    /// Proof of `key`'s presence (with its value hash) or absence.
    pub fn prove(&self, key: &Key) -> Proof {
        let mut siblings = Vec::new();
        let mut r = self.root;
        let mut depth = 0;
        loop {
            match self.view(r) {
                View::Empty => {
                    return Proof {
                        siblings,
                        terminal: Terminal::Empty,
                    };
                }
                View::Leaf(l) => {
                    return Proof {
                        siblings,
                        terminal: Terminal::Leaf {
                            key: l.key,
                            value: l.value,
                        },
                    };
                }
                View::Internal(n) => {
                    let (next, sib) = if bit(key, depth) {
                        (n.right, n.left)
                    } else {
                        (n.left, n.right)
                    };
                    siblings.push(self.hash_of(sib));
                    r = next;
                    depth += 1;
                }
            }
        }
    }

    /// Checks internal consistency; for tests.
    pub fn check(&self) {
        let mut count = 0;
        let mut live = 0;
        if self.root != EMPTY {
            self.check_node(self.root, &mut count, &mut live, &mut Vec::new());
        }
        assert_eq!(count, self.len, "leaf count");
        assert_eq!(live, self.node_count(), "slab leak");
    }

    fn check_node(&self, r: u32, count: &mut usize, live: &mut usize, prefix: &mut Vec<bool>) -> bool {
        *live += 1;
        match self.view(r) {
            View::Empty => unreachable!("empty subtrees aren't nodes"),
            View::Leaf(l) => {
                assert_eq!(l.hash, leaf_hash::<H>(&l.key, &l.value));
                for (d, b) in prefix.iter().enumerate() {
                    assert_eq!(bit(&l.key, d), *b, "leaf under the wrong prefix");
                }
                *count += 1;
                true
            }
            View::Internal(n) => {
                assert_eq!(n.hash, node_hash::<H>(&self.hash_of(n.left), &self.hash_of(n.right)));
                let mut leaf_child = false;
                let mut children = 0;
                for (child, b) in [(n.left, false), (n.right, true)] {
                    if child != EMPTY {
                        prefix.push(b);
                        leaf_child |= self.check_node(child, count, live, prefix);
                        prefix.pop();
                        children += 1;
                    }
                }
                assert!(children == 2 || !leaf_child, "internal node over a lone leaf");
                assert!(children > 0, "internal node with no children");
                false
            }
        }
    }
}

/// The root of sorted leaves, computed without building a tree. With
/// `threads > 1`, the top levels are hashed in parallel; the result is the
/// same either way.
pub fn root_of_sorted<H: HashFunction>(leaves: &[(Key, Hash32)], threads: usize) -> Hash32 {
    fn go<H: HashFunction>(leaves: &[(Key, Hash32)], depth: usize, par_depth: usize) -> Hash32 {
        match leaves.len() {
            0 => empty_hash::<H>(),
            1 => leaf_hash::<H>(&leaves[0].0, &leaves[0].1),
            _ => {
                let split = leaves.partition_point(|(k, _)| !bit(k, depth));
                let (l, r) = (&leaves[..split], &leaves[split..]);
                let (hl, hr) = if depth < par_depth {
                    std::thread::scope(|s| {
                        let right = s.spawn(|| go::<H>(r, depth + 1, par_depth));
                        (go::<H>(l, depth + 1, par_depth), right.join().expect("hashing thread"))
                    })
                } else {
                    (go::<H>(l, depth + 1, par_depth), go::<H>(r, depth + 1, par_depth))
                };
                node_hash::<H>(&hl, &hr)
            }
        }
    }
    let par_depth = if threads > 1 {
        threads.next_power_of_two().trailing_zeros() as usize
    } else {
        0
    };
    go::<H>(leaves, 0, par_depth)
}
