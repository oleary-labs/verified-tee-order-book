use types::hash::{Domain, Hash32, HashFunction, hash_parts_with};

use crate::Key;

/// What a state key names. One byte, so keys from different namespaces can
/// never collide.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Namespace {
    /// `(account, asset)`: balance and locked amount.
    Balance = 1,
    /// `account`: nonce window, registered key.
    Account = 2,
    /// `(market, order id)`: a resting order.
    Order = 3,
    /// `market`: configuration and status.
    Market = 4,
    /// `channel`: order channel metadata (never the key).
    Channel = 5,
    /// Singletons: admin sequence, channel policy, next channel ID.
    Global = 6,
    /// `deposit id`: a deposit already credited, for replay protection.
    Deposit = 7,
    /// `(account, market)`: a perp position's size and entry cost.
    Position = 8,
    /// `account`: perps cash, which is never positive (a debt backed by collateral).
    Margin = 9,
    /// `asset`: a collateral asset's haircut and price source.
    Collateral = 10,
    /// `market`: oracle config, latest quote per source, index, basis EMA, mark.
    Oracle = 11,
    /// `market`: funding config, cumulative index, premium samples, last tick.
    Funding = 12,
    /// `(account, trigger id)`: a resting stop or take-profit trigger.
    Trigger = 13,
    /// `(account, twap id)`: a live TWAP and its progress.
    Twap = 14,
    /// `(target height, queued at, position)`: an order waiting out a speed
    /// bump, and what it reserves.
    Queued = 15,
    /// `(market, direction)`: how far the mark has fired triggers that the
    /// per-block cap still holds back.
    TriggerDue = 16,
}

/// The tree key for an entity: `H(state-key, namespace || id)`. `id` is the
/// entity's fixed-width encoding.
pub fn state_key<H: HashFunction>(ns: Namespace, id: &[u8]) -> Key {
    hash_parts_with::<H>(Domain::StateKey, &[&[ns as u8], id])
}

/// Leaf blinding. Leaf values (balances, prices, quantities) have little
/// entropy, so a proof's sibling hashes would let a holder guess neighbors'
/// values. Each value is committed with a blind derived from a secret key,
/// the leaf key, and the version (the height of the write), so a value
/// written back unchanged at a later height also gets a fresh commitment.
///
/// The blinding key must be identical across replicas and survive restarts
/// and upgrades: it is released by the KMS.
#[derive(Clone)]
pub struct Blinding {
    secret: [u8; 32],
}

impl Blinding {
    pub fn new(secret: [u8; 32]) -> Self {
        Blinding { secret }
    }

    pub fn blind<H: HashFunction>(&self, key: &Key, version: u64) -> Hash32 {
        hash_parts_with::<H>(Domain::StateBlind, &[&self.secret, key, &version.to_le_bytes()])
    }

    /// The value hash stored in the tree for `value` at `key`, written at `version`.
    pub fn value_hash<H: HashFunction>(&self, key: &Key, version: u64, value: &[u8]) -> Hash32 {
        hash_parts_with::<H>(Domain::StateValue, &[&self.blind::<H>(key, version), value])
    }
}
