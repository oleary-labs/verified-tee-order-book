use types::hash::{Hash32, HashFunction};

use crate::{Key, bit, empty_hash, leaf_hash, node_hash};

/// Where a proof's path ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Terminal {
    /// An empty subtree: the key is absent.
    Empty,
    /// A leaf. If its key is the queried key, it proves presence; otherwise
    /// it proves absence (the leaf occupies the subtree the key would be in).
    Leaf { key: Key, value: Hash32 },
}

/// Siblings from the root down, then the terminal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    pub siblings: Vec<Hash32>,
    pub terminal: Terminal,
}

impl Proof {
    /// Checks that `key` has `value` (`Some`) or is absent (`None`) in the
    /// tree with `root`.
    pub fn verify<H: HashFunction>(&self, root: &Hash32, key: &Key, value: Option<&Hash32>) -> bool {
        let depth = self.siblings.len();
        if depth > 256 {
            return false;
        }
        let start = match (&self.terminal, value) {
            (Terminal::Leaf { key: k, value: v }, Some(want)) => {
                if k != key || v != want {
                    return false;
                }
                leaf_hash::<H>(k, v)
            }
            (Terminal::Leaf { key: k, value: v }, None) => {
                // A different leaf alone in this subtree: it must share the path's prefix.
                if k == key || (0..depth).any(|d| bit(k, d) != bit(key, d)) {
                    return false;
                }
                leaf_hash::<H>(k, v)
            }
            (Terminal::Empty, None) => empty_hash::<H>(),
            (Terminal::Empty, Some(_)) => return false,
        };
        let mut acc = start;
        for d in (0..depth).rev() {
            let sib = &self.siblings[d];
            acc = if bit(key, d) {
                node_hash::<H>(sib, &acc)
            } else {
                node_hash::<H>(&acc, sib)
            };
        }
        acc == *root
    }
}
