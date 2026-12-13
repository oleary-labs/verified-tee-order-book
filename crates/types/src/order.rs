//! Orders: the plaintext that only ever exists inside a TD.

use std::io;

use borsh::{BorshDeserialize, BorshSerialize};

use crate::canonical::Canonical;
use crate::hash::{Domain, signing_message};
use crate::{AccountId, ChainId, ChannelId, MarketId, Signature};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Side {
    Bid,
    Ask,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OrderKind {
    Limit,
    PostOnly,
    Ioc,
    /// `price_ticks` is the protection limit.
    Market,
}

/// Self-trade prevention: what happens when an order would match one of
/// its own account's resting orders. Clients default to `CancelMaker`
/// (perps plan, P5): the stale resting order goes, and the incoming order
/// keeps matching.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Stp {
    CancelTaker,
    CancelMaker,
    CancelBoth,
}

/// Side, kind and self-trade mode packed into one byte: bit 0 side, bits
/// 1–2 kind, bits 3–4 STP mode (3 is invalid), bit 5 reduce-only, bits 6–7
/// zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SideKind(u8);

impl SideKind {
    pub fn new(side: Side, kind: OrderKind, stp: Stp) -> Self {
        let s = match side {
            Side::Bid => 0,
            Side::Ask => 1,
        };
        let k = match kind {
            OrderKind::Limit => 0,
            OrderKind::PostOnly => 1,
            OrderKind::Ioc => 2,
            OrderKind::Market => 3,
        };
        let t = match stp {
            Stp::CancelTaker => 0,
            Stp::CancelMaker => 1,
            Stp::CancelBoth => 2,
        };
        SideKind(s | (k << 1) | (t << 3))
    }

    pub fn from_byte(b: u8) -> Option<Self> {
        (b & 0b1100_0000 == 0 && (b >> 3) & 0b11 != 3).then_some(SideKind(b))
    }

    /// The same order, reduce-only: it may only shrink a perp position
    /// (perps plan, P5). Only IOC and market orders may carry it.
    pub fn reduce_only(self) -> Self {
        SideKind(self.0 | 1 << 5)
    }

    pub fn is_reduce_only(self) -> bool {
        self.0 & 1 << 5 != 0
    }

    pub fn byte(self) -> u8 {
        self.0
    }

    pub fn side(self) -> Side {
        if self.0 & 1 == 0 { Side::Bid } else { Side::Ask }
    }

    pub fn kind(self) -> OrderKind {
        match (self.0 >> 1) & 0b11 {
            0 => OrderKind::Limit,
            1 => OrderKind::PostOnly,
            2 => OrderKind::Ioc,
            _ => OrderKind::Market,
        }
    }

    pub fn stp(self) -> Stp {
        match (self.0 >> 3) & 0b11 {
            0 => Stp::CancelTaker,
            1 => Stp::CancelMaker,
            _ => Stp::CancelBoth,
        }
    }
}

impl BorshSerialize for SideKind {
    fn serialize<W: io::Write>(&self, w: &mut W) -> io::Result<()> {
        self.0.serialize(w)
    }
}

impl BorshDeserialize for SideKind {
    fn deserialize_reader<R: io::Read>(r: &mut R) -> io::Result<Self> {
        let b = u8::deserialize_reader(r)?;
        SideKind::from_byte(b)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("invalid side/kind byte {b:#04x}")))
    }
}

/// How a cancel names the order it targets.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum OrderId {
    /// An order sent in a per-order HPKE envelope: the account nonce it used.
    Nonce(u64),
    /// An order sent on an order channel.
    Channel { channel: ChannelId, seq: u32 },
    /// A closing order the state machine placed to liquidate the account:
    /// its sequence number within the block. Never rests.
    Liquidation { seq: u32 },
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OrderBody {
    /// 20 bytes encoded, the largest body.
    Place {
        market: MarketId,
        side_kind: SideKind,
        price_ticks: u64,
        qty_lots: u64,
    },
    Cancel {
        target: OrderId,
    },
    CancelAll {
        market: MarketId,
    },
}

/// An order on the per-order HPKE path. At most 36 bytes encoded.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Order {
    pub account: AccountId,
    /// Replay protection, and this order's ID. Nonces start at 1.
    pub nonce: u64,
    /// Last block height at which the order may execute.
    pub expiry_height: u32,
    pub body: OrderBody,
}

impl Order {
    pub fn signing_message(&self, chain: &ChainId) -> Vec<u8> {
        signing_message(Domain::Order, chain, self)
    }
}

/// Plaintext of an [`Envelope`](crate::envelope::Envelope). Exactly 100
/// bytes at its largest.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SignedOrder {
    pub order: Order,
    pub sig: Signature,
}

/// Plaintext of a [`ChannelEnvelope`](crate::envelope::ChannelEnvelope). The
/// account and the order ID come from the channel and its header.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ChannelOrder {
    pub expiry_height: u32,
    pub body: OrderBody,
    pub sig: Signature,
}

#[derive(BorshSerialize)]
struct ChannelOrderPayload {
    channel: ChannelId,
    seq: u32,
    expiry_height: u32,
    body: OrderBody,
}

impl ChannelOrder {
    /// The account key signs the channel header together with the order.
    pub fn signing_message(&self, chain: &ChainId, channel: ChannelId, seq: u32) -> Vec<u8> {
        let payload = ChannelOrderPayload {
            channel,
            seq,
            expiry_height: self.expiry_height,
            body: self.body,
        };
        signing_message(Domain::ChannelOrder, chain, &payload)
    }
}

impl Canonical for SignedOrder {}
impl Canonical for ChannelOrder {}
impl Canonical for Order {}
