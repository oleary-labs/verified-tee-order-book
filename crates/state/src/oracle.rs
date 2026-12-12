//! Oracle aggregation and the mark price (perps plan, chunk P2).
//!
//! A market with an [`OracleConfig`] keeps each source's latest quote. Once
//! per block, after the block's inputs, [`Oracle::aggregate`] derives:
//!
//! - the **index**: the median of the fresh sources' prices. A source is
//!   fresh if its quote is no older than `max_age_ns` against block time and
//!   no further than `max_lag_ns` behind the freshest source's. With fewer
//!   than `min_sources` fresh, the market is *stale* and keeps its last
//!   index. An optional clamp bounds the index's move per block;
//! - the **basis EMA**: an exponential average of (book mid − index);
//! - the **mark**: the median of the index, the index plus the basis EMA,
//!   and the book mid (the index, if the book isn't two-sided).
//!
//! Quotes arriving in a block take effect at its end, so every input in a
//! block sees the mark the previous block set. Integer arithmetic only.

use std::collections::BTreeMap;

use types::system::OracleConfig;

use crate::perp::MAX_PERP_PRICE_TICKS;

/// Fixed-point scale of the basis EMA, in fractions of a tick.
pub const EMA_SCALE: i128 = 1 << 16;

/// Why a quote was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum QuoteError {
    /// Not one of the market's sources.
    Source,
    /// Zero, or above the largest price the market accepts.
    Price,
    /// Timestamped later than block time plus the tolerance.
    Future,
    /// Not newer than the source's last quote.
    Old,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Oracle {
    pub config: OracleConfig,
    /// Latest quote per source: `(price_ticks, publish_time_ns)`.
    pub quotes: BTreeMap<u16, (u64, u64)>,
    pub index: Option<u64>,
    pub stale: bool,
    /// The basis EMA, scaled by [`EMA_SCALE`].
    pub ema: i128,
    pub mark: Option<u64>,
}

impl Oracle {
    pub fn new(config: OracleConfig) -> Self {
        Oracle {
            config,
            quotes: BTreeMap::new(),
            index: None,
            stale: true,
            ema: 0,
            mark: None,
        }
    }

    /// Replaces the config, keeping the quotes of sources it still lists.
    pub fn reconfigure(&mut self, config: OracleConfig) {
        self.quotes.retain(|s, _| config.sources.binary_search(s).is_ok());
        self.config = config;
    }

    /// Records a quote, if it's acceptable at block time `now_ns`.
    pub fn quote(&mut self, source: u16, price: u64, publish_ns: u64, now_ns: u64) -> Result<(), QuoteError> {
        if self.config.sources.binary_search(&source).is_err() {
            return Err(QuoteError::Source);
        }
        if !(1..=MAX_PERP_PRICE_TICKS).contains(&price) {
            return Err(QuoteError::Price);
        }
        if publish_ns > now_ns.saturating_add(self.config.future_tolerance_ns) {
            return Err(QuoteError::Future);
        }
        if self.quotes.get(&source).is_some_and(|&(_, t)| t >= publish_ns) {
            return Err(QuoteError::Old);
        }
        self.quotes.insert(source, (price, publish_ns));
        Ok(())
    }

    /// The prices of fresh sources at block time `now_ns`, in source order.
    fn fresh(&self, now_ns: u64) -> Vec<u64> {
        let Some(newest) = self.quotes.values().map(|&(_, t)| t).max() else {
            return Vec::new();
        };
        self.quotes
            .values()
            .filter(|&&(_, t)| {
                now_ns.saturating_sub(t) <= self.config.max_age_ns && newest - t <= self.config.max_lag_ns
            })
            .map(|&(p, _)| p)
            .collect()
    }

    /// Derives the index, basis EMA and mark at block time `now_ns`, given
    /// the book's best bid and ask. Returns whether any of them changed.
    pub fn aggregate(&mut self, now_ns: u64, best: (Option<u64>, Option<u64>)) -> bool {
        let before = (self.index, self.stale, self.ema, self.mark);
        let mut fresh = self.fresh(now_ns);
        if fresh.len() < self.config.min_sources as usize {
            self.stale = true;
        } else {
            fresh.sort_unstable();
            let n = fresh.len();
            let median = if n % 2 == 1 {
                fresh[n / 2]
            } else {
                // Floor of the mean of the middle two, without overflow.
                let (a, b) = (fresh[n / 2 - 1], fresh[n / 2]);
                a / 2 + b / 2 + (a % 2 + b % 2) / 2
            };
            self.index = Some(match self.index {
                Some(p) if self.config.max_move_bps > 0 => {
                    let step = (p as u128 * self.config.max_move_bps as u128 / 10_000).max(1) as u64;
                    median.clamp(p.saturating_sub(step).max(1), p.saturating_add(step))
                }
                _ => median,
            });
            self.stale = false;
        }
        let mid = match best {
            (Some(b), Some(a)) => Some(b / 2 + a / 2 + (b % 2 + a % 2) / 2),
            _ => None,
        };
        if let Some(index) = self.index {
            if let Some(mid) = mid {
                let target = (mid as i128 - index as i128) * EMA_SCALE;
                self.ema += (target - self.ema) / self.config.ema_blocks as i128;
            }
            let basis = (index as i128 + self.ema / EMA_SCALE).clamp(1, MAX_PERP_PRICE_TICKS as i128) as u64;
            let mut parts = [index, basis, mid.unwrap_or(index)];
            parts.sort_unstable();
            self.mark = Some(parts[1]);
        }
        before != (self.index, self.stale, self.ema, self.mark)
    }

    /// The leaf encoding's quote list.
    pub fn quote_list(&self) -> Vec<(u16, u64, u64)> {
        self.quotes.iter().map(|(&s, &(p, t))| (s, p, t)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: u64 = 1_000_000_000;

    fn config(sources: &[u16], min: u8) -> OracleConfig {
        OracleConfig {
            market: 1,
            sources: sources.to_vec(),
            min_sources: min,
            max_age_ns: 10 * S,
            max_lag_ns: 5 * S,
            future_tolerance_ns: S,
            max_move_bps: 0,
            ema_blocks: 4,
        }
    }

    #[test]
    fn quotes_are_checked() {
        let mut o = Oracle::new(config(&[1, 3], 1));
        assert_eq!(o.quote(2, 100, 0, 0), Err(QuoteError::Source));
        assert_eq!(o.quote(1, 0, 0, 0), Err(QuoteError::Price));
        assert_eq!(o.quote(1, MAX_PERP_PRICE_TICKS + 1, 0, 0), Err(QuoteError::Price));
        assert_eq!(o.quote(1, 100, 2 * S + 1, S), Err(QuoteError::Future));
        assert_eq!(o.quote(1, 100, 2 * S, S), Ok(()));
        assert_eq!(o.quote(1, 101, 2 * S, S), Err(QuoteError::Old));
    }

    #[test]
    fn index_is_the_median_of_fresh_sources() {
        let mut o = Oracle::new(config(&[0, 1, 2, 3], 2));
        let now = 20 * S;
        o.quote(0, 100, now, now).unwrap();
        o.quote(1, 104, now, now).unwrap();
        o.quote(2, 1_000_000, now - 6 * S, now).unwrap(); // lags the freshest by 6 s
        o.quote(3, 103, now - S, now).unwrap();
        assert!(o.aggregate(now, (None, None)));
        // Fresh: 100, 104, 103. Source 2 is excluded however wild its price.
        assert_eq!((o.index, o.stale, o.mark), (Some(103), false, Some(103)));
        // An even count takes the floor of the middle two's mean.
        o.quote(2, 108, now, now).unwrap();
        o.aggregate(now, (None, None));
        assert_eq!(o.index, Some(103)); // 100, 103, 104, 108 → (103 + 104) / 2
    }

    #[test]
    fn too_few_fresh_sources_hold_the_last_index() {
        let mut o = Oracle::new(config(&[0, 1, 2], 2));
        o.quote(0, 100, 0, 0).unwrap();
        o.quote(1, 102, 0, 0).unwrap();
        o.aggregate(0, (None, None));
        assert_eq!((o.index, o.stale), (Some(101), false));
        // Every source freezes: past the maximum age, the market goes stale.
        o.aggregate(10 * S, (None, None));
        assert!(!o.stale);
        o.aggregate(10 * S + 1, (None, None));
        assert_eq!((o.index, o.stale), (Some(101), true));
        // One fresh source isn't enough.
        o.quote(2, 500, 11 * S, 11 * S).unwrap();
        o.aggregate(11 * S, (None, None));
        assert_eq!((o.index, o.stale), (Some(101), true));
    }

    #[test]
    fn the_index_moves_at_most_the_clamp_per_block() {
        let mut o = Oracle::new(OracleConfig {
            max_move_bps: 100,
            ..config(&[0], 1)
        });
        o.quote(0, 1_000, 0, 0).unwrap();
        o.aggregate(0, (None, None));
        o.quote(0, 2_000, 1, 1).unwrap();
        o.aggregate(1, (None, None));
        assert_eq!(o.index, Some(1_010));
        o.aggregate(2, (None, None));
        assert_eq!(o.index, Some(1_020));
    }

    #[test]
    fn mark_is_the_median_of_index_basis_and_mid() {
        let mut o = Oracle::new(config(&[0], 1));
        o.quote(0, 1_000, 0, 0).unwrap();
        // Book mid 1,040: the EMA moves a quarter of the way to the basis
        // of 40 each block.
        o.aggregate(0, (Some(1_030), Some(1_050)));
        assert_eq!(o.ema, 10 * EMA_SCALE);
        // Index 1,000, basis 1,010, mid 1,040: the mark is 1,010.
        assert_eq!(o.mark, Some(1_010));
        o.aggregate(0, (Some(1_030), Some(1_050)));
        assert_eq!(o.mark, Some(1_017)); // EMA 17.5 truncates to 17
        // A one-sided book leaves the EMA alone and stands in the index for
        // the mid, so the mark falls back to the index.
        o.aggregate(0, (Some(1_030), None));
        assert_eq!((o.ema, o.mark), (35 * EMA_SCALE / 2, Some(1_000)));
        // A manipulated mid alone can't move the mark past the basis.
        o.aggregate(0, (Some(5_000), Some(5_002)));
        assert!(o.mark.unwrap() < 2_100);
    }

    #[test]
    fn reconfiguring_drops_unlisted_sources() {
        let mut o = Oracle::new(config(&[0, 1], 1));
        o.quote(0, 100, 0, 0).unwrap();
        o.quote(1, 200, 0, 0).unwrap();
        o.reconfigure(config(&[1, 2], 1));
        assert_eq!(o.quote_list(), vec![(1, 200, 0)]);
    }
}
