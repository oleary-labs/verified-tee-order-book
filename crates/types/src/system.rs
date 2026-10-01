//! Transactions from deposit attestors, administrators, oracles and notaries.

use borsh::{BorshDeserialize, BorshSerialize};

use crate::canonical::{Canonical, Error, strictly_increasing};
use crate::hash::{Domain, signing_message};
use crate::{AccountId, AssetId, ChainId, MarketId, PublicKey, Signature};

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Attestation {
    pub attestor: u16,
    pub sig: Signature,
}

/// Credits an account with funds observed on the settlement chain, signed
/// by a quorum of deposit attestors. Attestations are sorted by attestor.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Deposit {
    pub account: AccountId,
    pub asset: AssetId,
    pub amount: u64,
    /// Unique per deposit on the settlement chain; replays are rejected.
    pub deposit_id: u64,
    pub attestations: Vec<Attestation>,
}

#[derive(BorshSerialize)]
struct DepositPayload {
    account: AccountId,
    asset: AssetId,
    amount: u64,
    deposit_id: u64,
}

impl Deposit {
    pub fn signing_message(&self, chain: &ChainId) -> Vec<u8> {
        let p = DepositPayload {
            account: self.account,
            asset: self.asset,
            amount: self.amount,
            deposit_id: self.deposit_id,
        };
        signing_message(Domain::Deposit, chain, &p)
    }
}

impl Canonical for Deposit {
    fn validate(&self) -> Result<(), Error> {
        strictly_increasing(
            self.attestations.iter().map(|a| a.attestor),
            "attestations not sorted by attestor",
        )
    }
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MarketStatus {
    Active,
    CancelOnly,
    Halted,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MarketConfig {
    pub market: MarketId,
    pub base_asset: AssetId,
    pub quote_asset: AssetId,
    /// Quote units per price tick.
    pub tick_size: u64,
    /// Base units per lot.
    pub lot_size: u64,
    /// Negative for a rebate.
    pub maker_fee_bps: i16,
    pub taker_fee_bps: u16,
    pub status: MarketStatus,
}

/// Order channel collection policy (see the design doc).
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ChannelPolicy {
    pub max_lifetime_blocks: u32,
    pub idle_timeout_blocks: u32,
    pub max_per_account: u16,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AdminAction {
    MarketConfig(MarketConfig),
    ChannelPolicy(ChannelPolicy),
}

/// A configuration change signed by the admin key pinned at genesis. `seq`
/// increases by one per admin tx.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AdminTx {
    pub seq: u64,
    pub action: AdminAction,
    pub sig: Signature,
}

#[derive(BorshSerialize)]
struct AdminPayload {
    seq: u64,
    action: AdminAction,
}

impl AdminTx {
    pub fn signing_message(&self, chain: &ChainId) -> Vec<u8> {
        signing_message(
            Domain::Admin,
            chain,
            &AdminPayload {
                seq: self.seq,
                action: self.action,
            },
        )
    }
}

/// A price from a pinned oracle key. A stub until perps (post-PoC).
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OracleUpdate {
    pub oracle: u16,
    pub market: MarketId,
    pub price_ticks: u64,
    pub publish_time_ns: u64,
    pub sig: Signature,
}

#[derive(BorshSerialize)]
struct OraclePayload {
    oracle: u16,
    market: MarketId,
    price_ticks: u64,
    publish_time_ns: u64,
}

impl OracleUpdate {
    pub fn signing_message(&self, chain: &ChainId) -> Vec<u8> {
        let p = OraclePayload {
            oracle: self.oracle,
            market: self.market,
            price_ticks: self.price_ticks,
            publish_time_ns: self.publish_time_ns,
        };
        signing_message(Domain::Oracle, chain, &p)
    }
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NotaryInfo {
    pub pubkey: PublicKey,
    pub power: u64,
}

/// Replaces the notary set. Authorized by the outgoing set's commit
/// certificate on the block that carries it. A notary's position in the list
/// is its `NotaryIndex`.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq, Hash)]
pub struct NotarySetChange {
    pub notaries: Vec<NotaryInfo>,
}

impl NotarySetChange {
    /// What `Block::notary_set_hash` commits to.
    pub fn set_hash(&self) -> crate::Hash32 {
        crate::hash::hash_value(Domain::NotarySet, &self.notaries)
    }
}

impl Canonical for NotarySetChange {
    fn validate(&self) -> Result<(), Error> {
        if self.notaries.is_empty() || self.notaries.len() > u16::MAX as usize {
            return Err(Error::NonCanonical("notary set size out of range"));
        }
        if self.notaries.iter().any(|n| n.power == 0) {
            return Err(Error::NonCanonical("notary with zero voting power"));
        }
        let mut keys: Vec<_> = self.notaries.iter().map(|n| n.pubkey).collect();
        keys.sort_unstable();
        if keys.windows(2).any(|w| w[0] == w[1]) {
            return Err(Error::NonCanonical("duplicate notary key"));
        }
        Ok(())
    }
}

impl Canonical for AdminTx {}
impl Canonical for OracleUpdate {}
