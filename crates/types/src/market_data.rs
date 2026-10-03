//! The public market-data feed (implementation plan, chunk 8).
//!
//! One [`MarketData`] message per block, produced by `apply` and identical
//! on every replica. Its hash is `BlockCommitment::market_data_hash`, so
//! anyone holding a signed commitment can check a message from any relay.
//!
//! It carries only aggregates and trades: no account, order ID, channel or
//! key. Per market it has the trades in execution order, the price levels
//! whose aggregate changed (absolute new values, so applying them is
//! idempotent), and, every [`IMAGE_EVERY`] state heights, a full image of
//! both sides so a late joiner can start without history.

use borsh::{BorshDeserialize, BorshSerialize};

use crate::canonical::{Canonical, Error, strictly_increasing};
use crate::hash::{Domain, Hash32, hash_value};
use crate::{Height, MarketId};

/// A full book image is included at state heights divisible by this.
pub const IMAGE_EVERY: Height = 50;

pub const BID: u8 = 0;
pub const ASK: u8 = 1;

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Trade {
    pub price_ticks: u64,
    pub qty_lots: u64,
    /// [`BID`] or [`ASK`]: the aggressor's side.
    pub taker_side: u8,
}

/// A level's new aggregate. `count == 0` (and `qty_lots == 0`) removes it.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LevelUpdate {
    pub side: u8,
    pub price_ticks: u64,
    pub qty_lots: u128,
    pub count: u32,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Level {
    pub price_ticks: u64,
    pub qty_lots: u128,
    pub count: u32,
}

/// Both sides, best price first.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct BookImage {
    pub bids: Vec<Level>,
    pub asks: Vec<Level>,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq, Hash)]
pub struct MarketUpdate {
    pub market: MarketId,
    pub trades: Vec<Trade>,
    /// Sorted by side, then price.
    pub levels: Vec<LevelUpdate>,
    /// The book after this block's changes.
    pub image: Option<BookImage>,
}

/// Sorted by market; markets with nothing to report are left out, except
/// at image heights, where every market is present.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct MarketData {
    pub markets: Vec<MarketUpdate>,
}

impl MarketData {
    pub fn hash(&self) -> Hash32 {
        hash_value(Domain::MarketData, self)
    }
}

impl Canonical for MarketData {
    fn validate(&self) -> Result<(), Error> {
        strictly_increasing(self.markets.iter().map(|m| m.market), "markets not sorted")?;
        for m in &self.markets {
            if m.trades.iter().any(|t| t.taker_side > ASK || t.qty_lots == 0) {
                return Err(Error::NonCanonical("bad trade"));
            }
            strictly_increasing(m.levels.iter().map(|l| (l.side, l.price_ticks)), "levels not sorted")?;
            if m.levels
                .iter()
                .any(|l| l.side > ASK || (l.count == 0) != (l.qty_lots == 0))
            {
                return Err(Error::NonCanonical("bad level update"));
            }
            if let Some(img) = &m.image {
                strictly_increasing(
                    img.bids.iter().map(|l| std::cmp::Reverse(l.price_ticks)),
                    "bids not best first",
                )?;
                strictly_increasing(img.asks.iter().map(|l| l.price_ticks), "asks not best first")?;
                if img
                    .bids
                    .iter()
                    .chain(&img.asks)
                    .any(|l| l.count == 0 || l.qty_lots == 0)
                {
                    return Err(Error::NonCanonical("empty level in image"));
                }
            }
        }
        Ok(())
    }
}
