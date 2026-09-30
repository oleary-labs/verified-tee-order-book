//! Abstract order flow. These are intents, not wire formats: a later adapter
//! turns each entry into a signed, encrypted envelope, and realizes its
//! `Fault` (for example by corrupting the signature).

use borsh::{BorshDeserialize, BorshSerialize};

pub type AccountId = u32;
pub type MarketId = u16;
pub type AssetId = u16;

/// The quote asset shared by every market.
pub const QUOTE_ASSET: AssetId = 0;

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Side {
    Bid,
    Ask,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PlaceKind {
    Limit,
    PostOnly,
    Ioc,
    /// `price_ticks` is the protection limit.
    Market,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Op {
    Place {
        market: MarketId,
        side: Side,
        kind: PlaceKind,
        price_ticks: u64,
        qty_lots: u64,
        client_id: u64,
    },
    Cancel {
        market: MarketId,
        client_id: u64,
    },
    CancelAll {
        market: MarketId,
    },
}

impl Op {
    pub fn market(&self) -> MarketId {
        match *self {
            Op::Place { market, .. } | Op::Cancel { market, .. } | Op::CancelAll { market } => market,
        }
    }
}

/// How the adapter should corrupt this entry, if at all. Each fault maps to
/// the rejection the TD must record for it.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Fault {
    None,
    /// Signature does not verify. Expect `SIG`.
    BadSignature,
    /// Ciphertext is garbage. Expect `DECRYPT`.
    Undecryptable,
    /// Byte-identical resubmission of an earlier entry. Expect `NONCE`.
    ReplayOf {
        entry: u64,
    },
    /// Nonce below the account's window. Expect `NONCE`.
    StaleNonce,
    /// Expiry before block time. Expect `EXPIRED`.
    Expired,
    /// Encrypted to a non-current key epoch. Expect `CONTEXT`.
    WrongEpoch,
    /// Market ID that doesn't exist. Expect `CONTEXT`.
    UnknownMarket,
}

impl Fault {
    pub fn is_none(&self) -> bool {
        matches!(self, Fault::None)
    }
}

/// One submitted order intent. `delta_ns` is the gap since the previous
/// entry's arrival, so arrival times are monotonic by construction.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Entry {
    pub delta_ns: u64,
    pub account: AccountId,
    pub op: Op,
    pub fault: Fault,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    MarketMaker,
    Taker,
    Retail,
    Whale,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct MarketSpec {
    pub id: MarketId,
    pub base_asset: AssetId,
    pub quote_asset: AssetId,
    pub initial_mid_ticks: u64,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct AccountSpec {
    pub id: AccountId,
    pub role: Role,
    pub balances: Vec<(AssetId, u64)>,
}

/// Initial state every consumer of the workload starts from.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct Genesis {
    pub markets: Vec<MarketSpec>,
    pub accounts: Vec<AccountSpec>,
}
