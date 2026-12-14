//! What `apply` records: exactly one outcome per input, plus effects.

use borsh::{BorshDeserialize, BorshSerialize};
use types::hash::Hash32;
use types::merkle::{OUTCOMES, leaf_hash, root};
use types::order::OrderId;
use types::{AccountId, AssetId, ChannelId, Height, KeyEpoch, MarketId, PublicKey};

/// Rejection codes. Replicas must agree on the code at every position.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Code {
    /// Ciphertext didn't decrypt (sender unknown, so public).
    Decrypt,
    /// Signature didn't verify.
    Sig,
    /// Nonce or channel sequence number already used or below the window.
    Nonce,
    /// Past its expiry height.
    Expired,
    /// Unknown account or market, market not accepting this action, or wrong key epoch.
    Context,
    /// Insufficient free balance.
    Funds,
    /// Rejected by the book: post-only would cross, unknown order, bad quantity or price.
    Book,
    /// Unknown, inactive, expired or closed order channel, or channel limit reached.
    Channel,
    /// A malformed system or account transaction (bad admin sequence, replayed deposit, ...).
    Invalid,
    /// A withdrawal of more of a token than the vault holds: another
    /// account's debt in it isn't repaid yet.
    Vault,
    /// A reduce-only order with no position to reduce on its side, or in a
    /// spot market, or of a kind that could rest (only IOC and market
    /// orders may be reduce-only).
    ReduceOnly,
    /// A trigger that would fire at once, isn't an IOC or market order, is
    /// out of range or past the account's limit; or a cancel naming a
    /// trigger the account doesn't have.
    Trigger,
    /// A TWAP that isn't an IOC or market order kind, has a total, slice
    /// count or interval out of range, or is past the account's limit; or a
    /// cancel naming a TWAP the account doesn't have.
    Twap,
}

/// Why a TWAP ended.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum TwapEnd {
    /// Its last slice ran, or its total filled.
    Completed,
    /// Cancelled by its owner.
    Cancelled,
    /// A cancel-all in its market.
    CancelAll,
    /// Its owner was liquidated.
    Liquidated,
    /// Too many children refused or filling nothing.
    Failed,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Accepted,
    Rejected(Code),
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OrderKey {
    pub account: AccountId,
    pub id: OrderId,
}

/// Why an order left the book without filling (mirrors `book::CancelReason`).
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum CancelReason {
    User,
    CancelAll,
    Unfilled,
    SelfTrade,
    Expired,
    /// Its owner is being liquidated.
    Liquidation,
}

/// Why an account below maintenance margin wasn't brought back above it
/// this block. It is found again by the next block's scan.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Deferral {
    /// A market it holds a position in, or one pricing its collateral, is stale.
    Stale,
    /// A market it holds a position in isn't active.
    Halted,
    /// The block's liquidation orders ran out.
    Cap,
    /// The book couldn't fill its closing orders within their bankruptcy prices.
    NoLiquidity,
    /// Bankrupt, with a deficit the insurance fund couldn't cover: bad debt,
    /// left as the account's debt.
    Bankrupt,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelEnd {
    Closed,
    Expired,
    Idle,
    KeyRotated,
}

/// Amounts are in asset units (ticks and lots scaled by the market config).
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    Fill {
        market: MarketId,
        maker: OrderKey,
        taker: OrderKey,
        /// 0 for a bid, 1 for an ask.
        taker_side: u8,
        price_ticks: u64,
        qty_lots: u64,
        quote_amount: u128,
        maker_fee: i128,
        taker_fee: u128,
    },
    Rested {
        market: MarketId,
        order: OrderKey,
        price_ticks: u64,
        qty_lots: u64,
    },
    Cancelled {
        market: MarketId,
        order: OrderKey,
        qty_lots: u64,
        reason: CancelReason,
    },
    Deposited {
        account: AccountId,
        asset: AssetId,
        amount: u64,
    },
    Withdrawn {
        account: AccountId,
        asset: AssetId,
        amount: u64,
        destination: [u8; 32],
    },
    AccountRegistered {
        account: AccountId,
    },
    ChannelOpened {
        channel: ChannelId,
        account: AccountId,
        expires_at: u64,
        ingress_pk: PublicKey,
    },
    ChannelClosed {
        channel: ChannelId,
        /// The channel's account.
        account: AccountId,
        end: ChannelEnd,
    },
    MarketConfigured {
        market: MarketId,
    },
    ChannelPolicySet,
    OraclePrice {
        market: MarketId,
        price_ticks: u64,
    },
    NotarySetChanged,
    /// A custody link scheduled the next key epoch.
    KeyEpochScheduled {
        epoch: KeyEpoch,
    },
    /// One side of a perp fill: the account's position after it, and the
    /// P&L it realized (before fees).
    Position {
        market: MarketId,
        account: AccountId,
        size: i64,
        realized: i128,
    },
    CollateralConfigured {
        asset: AssetId,
    },
    /// A quote recorded for a market with an oracle config; it moves the
    /// index and mark at the end of the block.
    OracleQuote {
        market: MarketId,
        oracle: u16,
        price_ticks: u64,
    },
    OracleConfigured {
        market: MarketId,
    },
    /// A closing order placed to liquidate `account`: it asked for
    /// `qty_lots` no worse than `limit_ticks` (the bankruptcy price) and
    /// filled `filled_lots`. Its fills, positions and unfilled remainder
    /// precede this effect. `fee` went to the insurance fund, capped at the
    /// account's equity above maintenance after the close.
    Liquidation {
        market: MarketId,
        account: AccountId,
        seq: u32,
        /// 0 for a bid (closing a short), 1 for an ask (closing a long).
        side: u8,
        qty_lots: u64,
        limit_ticks: u64,
        filled_lots: u64,
        fee: u128,
    },
    LiquidationDeferred {
        account: AccountId,
        reason: Deferral,
    },
    LiquidationCapSet {
        cap: u32,
    },
    /// Auto-deleveraging: `account`'s opposing position was reduced by
    /// `qty_lots` against bankrupt `bankrupt`'s, at `price` quote units per
    /// lot (the mark, or past it by what the insurance fund couldn't
    /// cover). Position effects for both follow.
    Adl {
        market: MarketId,
        bankrupt: AccountId,
        account: AccountId,
        /// The bankrupt account's side: 0 bought (closing a short), 1 sold
        /// (closing a long). `account` took the other.
        side: u8,
        qty_lots: u64,
        price: u128,
    },
    /// A bankrupt account's collateral passed to the insurance fund at its
    /// haircut index value, and the fund took on that much of its debt.
    CollateralSeized {
        account: AccountId,
        asset: AssetId,
        amount: u128,
        value: u128,
    },
    /// The insurance fund covered a bankrupt account's deficit.
    InsurancePayout {
        account: AccountId,
        amount: u128,
    },
    /// A funding interval ended: the rate (ppb of the mark; positive, longs
    /// pay shorts) and the market's cumulative index after it.
    FundingTick {
        market: MarketId,
        rate_ppb: i64,
        index: i128,
    },
    /// A position's pending funding was paid (negative) or received, as
    /// the position changed.
    FundingSettled {
        market: MarketId,
        account: AccountId,
        amount: i128,
    },
    FundingConfigured {
        market: MarketId,
    },
    /// A stop or take-profit trigger now rests, named by its operation's
    /// nonce.
    TriggerPlaced {
        market: MarketId,
        account: AccountId,
        trigger: u64,
    },
    /// A trigger left without firing: by its owner, or by a cancel-all in
    /// its market.
    TriggerCancelled {
        market: MarketId,
        account: AccountId,
        trigger: u64,
        cancel_all: bool,
    },
    /// The mark crossed a trigger, and its order was placed, as order
    /// `OrderId::Nonce(trigger)`: its fills precede this. A refused order
    /// (no margin, nothing to reduce) still uses the trigger up.
    TriggerFired {
        market: MarketId,
        account: AccountId,
        trigger: u64,
        status: Status,
    },
    /// A TWAP started, named by its operation's nonce; its first child runs
    /// the next block.
    TwapPlaced {
        market: MarketId,
        account: AccountId,
        twap: u64,
    },
    /// A TWAP child ran, as order `OrderId::Nonce(twap)`: its fills precede
    /// this. `slice` counts from 1.
    TwapSlice {
        market: MarketId,
        account: AccountId,
        twap: u64,
        slice: u16,
        qty_lots: u64,
        filled_lots: u64,
        status: Status,
    },
    TwapEnded {
        market: MarketId,
        account: AccountId,
        twap: u64,
        end: TwapEnd,
    },
    /// An order that can match on arrival, in a market with a speed bump:
    /// checked and its margin (or lock) reserved now, it executes at the
    /// start of block `until`.
    Queued {
        market: MarketId,
        order: OrderKey,
        until: Height,
    },
    /// A queued order reached its block: its reservation released, it was
    /// placed (its fills precede this) or refused with `status`.
    QueuedReleased {
        market: MarketId,
        order: OrderKey,
        status: Status,
    },
    SpeedBumpSet {
        market: MarketId,
        blocks: u8,
    },
    ScheduledCapSet {
        cap: u32,
    },
}

/// The outcome of one input, or (with `index == u32::MAX`) of block-level
/// work: channel collection and TWAP children before the inputs; triggers,
/// funding and liquidation after them. Each has its own record, in that
/// order.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct OutcomeRecord {
    pub index: u32,
    pub status: Status,
    pub effects: Vec<Effect>,
}

/// Index of the block-level record.
pub const BLOCK_LEVEL: u32 = u32::MAX;

/// `outcomes_root`: an ordered Merkle tree over the encoded records.
pub fn outcomes_root(records: &[OutcomeRecord]) -> Hash32 {
    let leaves: Vec<Hash32> = records
        .iter()
        .map(|r| leaf_hash(OUTCOMES, &borsh::to_vec(r).expect("encodable")))
        .collect();
    root(OUTCOMES, &leaves)
}
