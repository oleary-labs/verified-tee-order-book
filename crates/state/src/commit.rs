//! Turning a block's leaf changes into roots.

use std::collections::BTreeMap;

use merkle::{Blinding, ChangeSet, Namespace, Tree, state_key};
use types::hash::{Domain, Hash32, HashFunction, ProtocolHash, hash_parts_with};
use types::system::{KeySchedule, NotarySetChange};
use types::{ChannelId, Height};

/// Leaf changes from one block, keyed by `(namespace, entity id)`. The
/// committer derives tree keys and blinded value hashes from these.
///
/// Also carries the changes to state the tree doesn't commit to (channel
/// keys, and the full notary set, of which only the hash is committed), so a
/// snapshot [`Image`](crate::snapshot::Image) can be maintained from change
/// sets alone, off the apply thread.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StateChanges {
    leaves: BTreeMap<(u8, Vec<u8>), Option<Vec<u8>>>,
    /// A channel's key, or `None` once the channel is gone.
    pub(crate) channel_keys: BTreeMap<ChannelId, Option<[u8; 32]>>,
    pub(crate) notary_set: Option<NotarySetChange>,
    pub(crate) key_schedule: Option<KeySchedule>,
}

impl StateChanges {
    pub fn insert(&mut self, ns: Namespace, id: Vec<u8>, value: Option<Vec<u8>>) {
        self.leaves.insert((ns as u8, id), value);
    }

    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (u8, &[u8], Option<&[u8]>)> {
        self.leaves
            .iter()
            .map(|((ns, id), v)| (*ns, id.as_slice(), v.as_deref()))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateRoots {
    pub accounts: Hash32,
    pub orders: Hash32,
    pub markets: Hash32,
    pub channels: Hash32,
    pub state_root: Hash32,
}

/// Owns the four state subtrees.
pub struct Committer<H: HashFunction = ProtocolHash> {
    pub(crate) trees: [Tree<H>; 4],
    pub(crate) blinding: Blinding,
}

pub(crate) fn subtree(ns: u8) -> usize {
    match ns {
        n if n == Namespace::Balance as u8
            || n == Namespace::Account as u8
            || n == Namespace::Deposit as u8
            || n == Namespace::Position as u8
            || n == Namespace::Margin as u8
            || n == Namespace::Trigger as u8
            || n == Namespace::Twap as u8 =>
        {
            0
        }
        n if n == Namespace::Order as u8 || n == Namespace::Queued as u8 => 1,
        n if n == Namespace::Market as u8
            || n == Namespace::Global as u8
            || n == Namespace::Collateral as u8
            || n == Namespace::Oracle as u8
            || n == Namespace::Funding as u8
            || n == Namespace::TriggerDue as u8 =>
        {
            2
        }
        _ => 3,
    }
}

impl<H: HashFunction> Committer<H> {
    pub fn new(blinding: Blinding) -> Self {
        Committer {
            trees: std::array::from_fn(|_| Tree::new()),
            blinding,
        }
    }

    /// Applies one block's changes, blinded with the block's height as version.
    pub fn commit(&mut self, height: Height, changes: &StateChanges) -> StateRoots {
        let mut sets: [ChangeSet; 4] = Default::default();
        for (ns, id, value) in changes.iter() {
            let ns_enum = namespace(ns);
            let key = state_key::<H>(ns_enum, id);
            let set = &mut sets[subtree(ns)];
            match value {
                Some(v) => set.put(key, self.blinding.value_hash::<H>(&key, height, v)),
                None => set.delete(key),
            }
        }
        for (tree, set) in self.trees.iter_mut().zip(sets) {
            if !set.is_empty() {
                tree.apply(&set.into_sorted());
            }
        }
        self.roots()
    }

    pub fn roots(&self) -> StateRoots {
        let [a, o, m, c] = [0, 1, 2, 3].map(|i| self.trees[i].root());
        StateRoots {
            accounts: a,
            orders: o,
            markets: m,
            channels: c,
            state_root: hash_parts_with::<H>(Domain::StateRoot, &[&a, &o, &m, &c]),
        }
    }

    /// Leaves across all subtrees.
    pub fn leaves(&self) -> usize {
        self.trees.iter().map(|t| t.len()).sum()
    }
}

pub(crate) fn namespace(ns: u8) -> Namespace {
    match ns {
        1 => Namespace::Balance,
        2 => Namespace::Account,
        3 => Namespace::Order,
        4 => Namespace::Market,
        5 => Namespace::Channel,
        6 => Namespace::Global,
        7 => Namespace::Deposit,
        8 => Namespace::Position,
        9 => Namespace::Margin,
        10 => Namespace::Collateral,
        11 => Namespace::Oracle,
        12 => Namespace::Funding,
        13 => Namespace::Trigger,
        14 => Namespace::Twap,
        15 => Namespace::Queued,
        16 => Namespace::TriggerDue,
        _ => unreachable!("unknown namespace {ns}"),
    }
}
