//! Transactions from deposit attestors, administrators, oracles and notaries.

use borsh::{BorshDeserialize, BorshSerialize};

use crate::canonical::{Canonical, Error, strictly_increasing};
use crate::hash::{Domain, signing_message};
use crate::{AccountId, AssetId, ChainId, KeyEpoch, MarketId, PublicKey, Signature};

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

/// Brackets a perp market may have.
pub const MAX_RISK_TIERS: usize = 16;
/// Ceiling on any bracket's notional, so requirements and P&L fit in `i128`
/// with room to spare.
pub const MAX_TIER_NOTIONAL: u128 = 1 << 112;

/// One leverage bracket of a perp market. Rates apply bracket by bracket:
/// each one to the part of a position's notional between the previous
/// bracket's ceiling and its own. This is the same requirement as the usual
/// `notional × rate − cumulative offset` form, continuous across brackets.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RiskTier {
    /// Notional, in quote units, up to which this bracket's rates apply.
    pub notional_ceiling: u128,
    /// The initial rate bounds leverage: 500 bps is at most 20×.
    pub initial_bps: u16,
    pub maintenance_bps: u16,
}

/// A perp market's risk parameters. A notional above the last ceiling is
/// never allowed.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq, Hash)]
pub struct PerpRisk {
    pub tiers: Vec<RiskTier>,
    /// Charged on the notional a liquidation closes, paid to the insurance
    /// fund and capped at the account's equity above maintenance after the
    /// close (all its remaining equity once it's flat). Below the first
    /// bracket's maintenance rate, so closing more never leaves an account
    /// further below maintenance.
    pub liquidation_fee_bps: u16,
}

impl PerpRisk {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.tiers.is_empty() || self.tiers.len() > MAX_RISK_TIERS {
            return Err("tier count out of range");
        }
        let mut prev: Option<&RiskTier> = None;
        for t in &self.tiers {
            if t.notional_ceiling == 0 || t.notional_ceiling > MAX_TIER_NOTIONAL {
                return Err("tier ceiling out of range");
            }
            if t.maintenance_bps == 0 || t.maintenance_bps >= t.initial_bps || t.initial_bps > 10_000 {
                return Err("tier rates out of order");
            }
            if let Some(p) = prev
                && (t.notional_ceiling <= p.notional_ceiling
                    || t.initial_bps < p.initial_bps
                    || t.maintenance_bps < p.maintenance_bps)
            {
                return Err("tiers must rise");
            }
            prev = Some(t);
        }
        if self.liquidation_fee_bps >= self.tiers[0].maintenance_bps {
            return Err("liquidation fee must be below the first maintenance rate");
        }
        Ok(())
    }
}

/// How a collateral asset is priced.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CollateralPrice {
    /// The settlement asset: perps settle in it, and it is worth its face value.
    Settlement,
    /// By the oracle price of a spot market quoting this asset in the settlement asset.
    Market(MarketId),
}

/// An asset that counts toward perps margin, at its price less a haircut.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CollateralConfig {
    pub asset: AssetId,
    pub haircut_bps: u16,
    pub price: CollateralPrice,
}

/// Sources a market's oracle may list.
pub const MAX_ORACLE_SOURCES: usize = 32;

/// How a market's index and mark are derived from per-source oracle quotes
/// (perps plan, P2). Aggregation runs once per block, after the block's
/// inputs, against the block's BFT time.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq, Hash)]
pub struct OracleConfig {
    pub market: MarketId,
    /// Pinned oracle indexes whose quotes count, ascending.
    pub sources: Vec<u16>,
    /// With fewer fresh sources than this, the market is stale and keeps
    /// its last index.
    pub min_sources: u8,
    /// A quote older than this, against block time, isn't fresh.
    pub max_age_ns: u64,
    /// A quote further than this behind the freshest source's isn't fresh.
    pub max_lag_ns: u64,
    /// Quotes timestamped later than block time plus this are rejected.
    pub future_tolerance_ns: u64,
    /// The index may move at most this far per block; 0 for no limit.
    pub max_move_bps: u16,
    /// The mark's basis EMA moves `1 / ema_blocks` of the way each block.
    pub ema_blocks: u32,
}

impl OracleConfig {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.sources.is_empty() || self.sources.len() > MAX_ORACLE_SOURCES {
            return Err("source count out of range");
        }
        if self.sources.windows(2).any(|w| w[0] >= w[1]) {
            return Err("sources not ascending");
        }
        if self.min_sources == 0 || self.min_sources as usize > self.sources.len() {
            return Err("minimum source count out of range");
        }
        if self.ema_blocks == 0 || self.max_move_bps > 10_000 {
            return Err("EMA length or move limit out of range");
        }
        Ok(())
    }
}

/// Funding for a perp market (perps plan, P4). Each block samples the
/// premium of the book over the index; at every boundary of block time
/// that is a multiple of `interval_ns` since the epoch, the market's
/// cumulative funding index advances by the interval's rate times the mark.
/// Rates are in parts per 10^9 ([`FUNDING_SCALE`]); a positive rate means
/// longs pay shorts.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FundingConfig {
    pub market: MarketId,
    pub interval_ns: u64,
    /// Added to the interval's average premium (within ±5 bps of it).
    pub interest_ppb: i64,
    /// The rate's bound per interval, either way.
    pub cap_ppb: u64,
    /// The premium is measured on a fill of this many quote units on each
    /// side of the book (the impact bid and ask).
    pub impact_notional: u128,
}

/// Parts per 10^9: the unit of funding rates and of the funding index.
pub const FUNDING_SCALE: i128 = 1_000_000_000;

impl FundingConfig {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.interval_ns < 1_000_000_000 {
            return Err("funding interval under a second");
        }
        if self.cap_ppb == 0 || self.cap_ppb > FUNDING_SCALE as u64 || self.interest_ppb.unsigned_abs() > self.cap_ppb {
            return Err("funding cap or interest out of range");
        }
        if self.impact_notional == 0 || self.impact_notional > 1 << 100 {
            return Err("impact notional out of range");
        }
        Ok(())
    }
}

/// Order channel collection policy (see the design doc).
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ChannelPolicy {
    pub max_lifetime_blocks: u32,
    pub idle_timeout_blocks: u32,
    pub max_per_account: u16,
}

/// Variants may be added at the end without changing existing encodings.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq, Hash)]
pub enum AdminAction {
    /// Creates a spot market, or changes any market's status.
    MarketConfig(MarketConfig),
    ChannelPolicy(ChannelPolicy),
    /// Creates a perp market. `config.quote_asset` must be the settlement
    /// asset; `base_asset` names the underlying and is never held.
    PerpMarket {
        config: MarketConfig,
        risk: PerpRisk,
    },
    /// Adds a collateral asset or changes its haircut. The settlement asset
    /// comes first, and is set once.
    Collateral(CollateralConfig),
    /// Sets or replaces a market's oracle aggregation. Perp markets need one
    /// before they accept orders.
    OracleConfig(OracleConfig),
    /// Sets the most liquidation orders one block may place; the rest wait
    /// for the next block, in order.
    LiquidationCap(u32),
    /// Sets or replaces a perp market's funding.
    FundingConfig(FundingConfig),
    /// Sets a market's speed bump (perps plan, P5): orders that can match
    /// on arrival wait this many blocks before they execute. 0 turns it off.
    SpeedBump {
        market: MarketId,
        blocks: u8,
    },
    /// Sets the most fired triggers and TWAP children one block may run;
    /// the rest run in the next blocks, in order. At least 2.
    ScheduledCap(u32),
}

/// A configuration change signed by the admin key pinned at genesis. `seq`
/// increases by one per admin tx.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq, Hash)]
pub struct AdminTx {
    pub seq: u64,
    pub action: AdminAction,
    pub sig: Signature,
}

#[derive(BorshSerialize)]
struct AdminPayload<'a> {
    seq: u64,
    action: &'a AdminAction,
}

impl AdminTx {
    pub fn signing_message(&self, chain: &ChainId) -> Vec<u8> {
        signing_message(
            Domain::Admin,
            chain,
            &AdminPayload {
                seq: self.seq,
                action: &self.action,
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

/// Custody-set data carried in blocks (chunk 13).
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq, Hash)]
pub enum CustodyTx {
    /// A link of the custodians' announcement chain (a borsh
    /// `kms_node::chain::ChainLink`). Anyone may submit one; every TD
    /// verifies it against the chain head in state, so the key schedule is
    /// the same on every replica.
    Link(Vec<u8>),
}

/// The largest link accepted: an announcement plus a credential per member.
pub const MAX_LINK_BYTES: usize = 1 << 20;

impl Canonical for CustodyTx {
    fn validate(&self) -> Result<(), Error> {
        match self {
            CustodyTx::Link(b) if b.is_empty() || b.len() > MAX_LINK_BYTES => {
                Err(Error::NonCanonical("custody link size out of range"))
            }
            CustodyTx::Link(_) => Ok(()),
        }
    }
}

/// Which key epochs are valid when, as every replica derives it from the
/// links in blocks.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct KeySchedule {
    /// The chain head: the encoded latest announcement, which the next link
    /// is verified against. Opaque to the state machine.
    pub head: Vec<u8>,
    /// Recent epochs and when each starts (BFT time, ns), ascending.
    pub epochs: Vec<(KeyEpoch, u64)>,
}

/// Epochs a schedule remembers: enough for the grace window and replay
/// from a recent snapshot.
pub const SCHEDULE_KEEP: usize = 4;

impl KeySchedule {
    pub fn hash(&self) -> crate::Hash32 {
        crate::hash::hash_value(Domain::KeySchedule, self)
    }

    /// The epoch in force at `time_ns`: the latest one that has started.
    pub fn active(&self, time_ns: u64) -> Option<KeyEpoch> {
        self.epochs.iter().rev().find(|(_, s)| *s <= time_ns).map(|(e, _)| *e)
    }

    /// Epochs an envelope may use at `time_ns`: the active one, and the one
    /// before it for `grace_ns` after the switch.
    pub fn allowed(&self, time_ns: u64, grace_ns: u64) -> Vec<KeyEpoch> {
        let Some(i) = self.epochs.iter().rposition(|(_, s)| *s <= time_ns) else {
            return Vec::new();
        };
        let (e, start) = self.epochs[i];
        let mut v = vec![e];
        if i > 0 && time_ns < start.saturating_add(grace_ns) {
            v.push(self.epochs[i - 1].0);
        }
        v
    }

    /// Adds the next epoch (later than every known one).
    pub fn schedule(&mut self, epoch: KeyEpoch, start_ns: u64, head: Vec<u8>) -> bool {
        if self.epochs.last().is_some_and(|(e, _)| *e >= epoch) {
            return false;
        }
        self.epochs.push((epoch, start_ns));
        if self.epochs.len() > SCHEDULE_KEEP {
            self.epochs.remove(0);
        }
        self.head = head;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_schedule_grace_and_order() {
        let mut s = KeySchedule::default();
        assert!(s.allowed(5, 10).is_empty(), "nothing before the first link");
        assert!(s.schedule(1, 100, vec![1]));
        assert!(s.schedule(2, 200, vec![2]));
        assert!(!s.schedule(2, 300, vec![3]), "epochs only move forward");
        assert_eq!(s.head, vec![2]);
        assert!(s.allowed(99, 10).is_empty());
        assert_eq!(s.allowed(150, 10), vec![1]);
        // Epoch 2 starts at 200; epoch 1 stays valid for the 10 ns grace.
        assert_eq!(s.allowed(205, 10), vec![2, 1]);
        assert_eq!(s.allowed(210, 10), vec![2]);
        for e in 3..10 {
            assert!(s.schedule(e, u64::from(e) * 100, vec![]));
        }
        assert_eq!(s.epochs.len(), SCHEDULE_KEEP);
        assert_eq!(s.active(950), Some(9));
    }
}
