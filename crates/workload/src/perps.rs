//! Perps workloads (perps plan, P6): seeded, versioned order flow for perp
//! and spot markets, with positions, leverage, triggers, TWAPs, oracle
//! quotes and collateral deposits. Integer-only, like the spot generator,
//! whose logs these leave untouched: they have their own format and version.
//!
//! - **Setup** comes first, without arrival times. Accounts deposit
//!   collateral; traders open positions by trading with each other at each
//!   perp's starting price, at leverages drawn from the profile's
//!   distribution; makers lay out their ladders; stops and TWAPs are placed.
//! - **Timed entries** follow, in beats of `quote_ms`. Each beat opens with
//!   every oracle source quoting every market, around an index that
//!   random-walks; arrivals fall between beats at the configured rate.
//! - **One event**, at `event_ms`, gives the stress profiles their shape.
//!   Everything in it arrives at one instant, so it lands in one block: the
//!   index jumps, makers pull their ladders and re-quote thinner, and a
//!   burst of ordinary flow arrives with them.
//!
//! Orders, triggers and TWAPs are named by the nonce the sender's next
//! signed operation uses, which the generator counts, so a cancel names its
//! target directly.

use std::collections::VecDeque;
use std::fmt;
use std::str::FromStr;

use borsh::{BorshDeserialize, BorshSerialize};
use detrand::{Rng, Zipf};

use crate::log::sha256;
use crate::model::{AccountId, AssetId, MarketId, PlaceKind, Side};

pub const PERPS_LOG_MAGIC: [u8; 8] = *b"VTOBPERP";
/// Version of the layout and of the generator's behavior. Bump on any change
/// that alters a log, and update the golden digests in `tests/perps.rs`.
pub const PERPS_GENERATOR_VERSION: u16 = 1;

/// The asset perps settle in and spot markets quote in.
pub const USDC: AssetId = 0;

/// Named shapes of perps load.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PerpsProfile {
    /// Market makers, takers and retail across perps and spot, with a
    /// spread of leverage, some protective stops and a few TWAPs.
    Realistic,
    /// One perp's index drops in one block while makers pull their quotes.
    PriceShock,
    /// Every perp and the spot markets pricing collateral drop together.
    CorrelatedShock,
    /// Nine sources quote every market every beat, with little other flow.
    MarkStorm,
    /// A funding interval ends in the middle of a burst.
    FundingTick,
    /// Accounts holding positions in most markets.
    ManyPositions,
    /// Stops clustered at one price, all reached at once.
    TriggerCluster,
    /// Many TWAPs on short intervals.
    TwapHeavy,
    /// A correlated shock, a stop cluster, due TWAPs, a funding tick and a
    /// burst of orders, all in one block.
    PerfectStorm,
}

impl PerpsProfile {
    pub const ALL: [PerpsProfile; 9] = [
        PerpsProfile::Realistic,
        PerpsProfile::PriceShock,
        PerpsProfile::CorrelatedShock,
        PerpsProfile::MarkStorm,
        PerpsProfile::FundingTick,
        PerpsProfile::ManyPositions,
        PerpsProfile::TriggerCluster,
        PerpsProfile::TwapHeavy,
        PerpsProfile::PerfectStorm,
    ];

    pub fn name(&self) -> &'static str {
        match self {
            PerpsProfile::Realistic => "realistic",
            PerpsProfile::PriceShock => "price-shock",
            PerpsProfile::CorrelatedShock => "correlated-shock",
            PerpsProfile::MarkStorm => "mark-storm",
            PerpsProfile::FundingTick => "funding-tick",
            PerpsProfile::ManyPositions => "many-positions",
            PerpsProfile::TriggerCluster => "trigger-cluster",
            PerpsProfile::TwapHeavy => "twap-heavy",
            PerpsProfile::PerfectStorm => "perfect-storm",
        }
    }

    /// The profile's parameters, before any overrides.
    pub fn params(&self) -> PerpsParams {
        let p = PerpsParams::default();
        match self {
            PerpsProfile::Realistic => p,
            PerpsProfile::PriceShock => PerpsParams {
                event_ms: 2_000,
                shock_bps: 1_000,
                shock_perps: 1,
                pull_ppm: 700_000,
                ..p
            },
            PerpsProfile::CorrelatedShock => PerpsParams {
                event_ms: 2_000,
                shock_bps: 1_000,
                shock_perps: u64::MAX,
                shock_spots: 1,
                pull_ppm: 700_000,
                alt_collateral_ppm: 500_000,
                ..p
            },
            PerpsProfile::MarkStorm => PerpsParams {
                sources: 9,
                quote_ms: 100,
                drift_ppm: 500,
                ..p
            },
            PerpsProfile::FundingTick => PerpsParams {
                event_ms: 2_000,
                funding_ms: 2_000,
                burst_x: 10,
                ..p
            },
            PerpsProfile::ManyPositions => PerpsParams {
                positions_min: 1 << 16,
                positions_max: 1 << 16,
                ..p
            },
            PerpsProfile::TriggerCluster => PerpsParams {
                event_ms: 2_000,
                shock_bps: 150,
                shock_perps: 1,
                cluster: 20_000,
                cluster_bps: 100,
                ..p
            },
            PerpsProfile::TwapHeavy => PerpsParams {
                twaps: 20_000,
                twap_interval: 5,
                ..p
            },
            PerpsProfile::PerfectStorm => PerpsParams {
                event_ms: 2_000,
                shock_bps: 1_000,
                shock_perps: u64::MAX,
                shock_spots: 1,
                pull_ppm: 700_000,
                alt_collateral_ppm: 500_000,
                cluster: 20_000,
                cluster_bps: 500,
                twaps: 20_000,
                twap_interval: 5,
                funding_ms: 2_000,
                burst_x: 10,
                ..p
            },
        }
    }
}

impl fmt::Display for PerpsProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for PerpsProfile {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        PerpsProfile::ALL.into_iter().find(|p| p.name() == s).ok_or_else(|| {
            let names: Vec<_> = PerpsProfile::ALL.iter().map(|p| p.name()).collect();
            format!("unknown perps profile {s:?}; expected one of {}", names.join(", "))
        })
    }
}

macro_rules! params {
    ($($(#[$doc:meta])* $name:ident = $default:expr,)*) => {
        /// Everything a profile sets. Each is a whole number that a profile
        /// file can override by name.
        #[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
        pub struct PerpsParams {
            $($(#[$doc])* pub $name: u64,)*
        }

        impl Default for PerpsParams {
            fn default() -> Self {
                PerpsParams { $($name: $default,)* }
            }
        }

        impl PerpsParams {
            /// Every parameter and its value, in declaration order.
            pub fn fields(&self) -> Vec<(&'static str, u64)> {
                vec![$((stringify!($name), self.$name),)*]
            }

            fn set(&mut self, name: &str, value: u64) -> bool {
                match name {
                    $(stringify!($name) => self.$name = value,)*
                    _ => return false,
                }
                true
            }
        }
    };
}

params! {
    /// Perps each trader starts with a position in: uniform in this range,
    /// at most every perp.
    positions_min = 1,
    positions_max = 5,
    /// Weights of each range of leverage a trader's positions add up to.
    leverage_1_3 = 450,
    leverage_3_10 = 350,
    leverage_10_20 = 150,
    leverage_20_38 = 50,
    /// A trader's collateral, in quote units: log-uniform in this range. A
    /// perp lot starts near 10,000.
    collateral_min = 1_000_000,
    collateral_max = 10_000_000_000,
    /// Share of traders holding half their collateral in a spot asset.
    alt_collateral_ppm = 200_000,
    /// The insurance fund, per account.
    insurance_per_account = 100_000,
    /// Makers per market (fewer if they'd exceed a quarter of accounts),
    /// price levels each quotes a side, the gap between levels, and the
    /// largest size of a level in lots.
    makers = 8,
    maker_levels = 10,
    level_ppm = 300,
    maker_lots = 200_000,
    /// Oracle sources per perp, the beat they quote on, how far a quote may
    /// stray from the index, and how far the index may walk in a beat.
    sources = 3,
    quote_ms = 200,
    quote_noise_ppm = 100,
    drift_ppm = 100,
    /// Arrivals by kind, as weights: a maker's requote (a cancel and a
    /// post-only), a taker's IOC, a retail limit order or cancel, a spot
    /// trade, a trigger placed or cancelled, a TWAP, a deposit, and a
    /// cancel-all.
    maker_weight = 600,
    taker_weight = 200,
    retail_weight = 120,
    spot_weight = 60,
    trigger_weight = 15,
    twap_weight = 1,
    deposit_weight = 3,
    cancel_all_weight = 1,
    /// Share of takers that only reduce.
    reduce_only_ppm = 300_000,
    /// Share of starting positions protected by a stop 1% to 10% away.
    stops_ppm = 300_000,
    /// TWAPs running from the start, and the blocks between their children.
    twaps = 100,
    twap_interval = 50,
    /// Funding interval. The timed part starts on a boundary.
    funding_ms = 60_000,
    /// Speed bump on every perp, in blocks.
    speed_bump = 0,
    /// When the event happens, from the start of the timed part; 0 for none.
    event_ms = 0,
    /// The event's fall, how many perps it hits (first ones first), and
    /// whether the spot markets pricing collateral fall too.
    shock_bps = 0,
    shock_perps = 0,
    shock_spots = 0,
    /// Share of their levels makers leave empty after the event.
    pull_ppm = 0,
    /// Ordinary arrivals at the event's instant, in beats' worth.
    burst_x = 0,
    /// Extra one-lot stops on the first perp, all this far below its start.
    cluster = 0,
    cluster_bps = 0,
}

impl PerpsParams {
    /// Applies a profile file: one `name = value` a line; `#` starts a
    /// comment, and `_` may separate digits.
    pub fn apply_file(&mut self, text: &str) -> Result<(), String> {
        for (i, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let at = |why: &str| format!("profile file, line {}: {why}", i + 1);
            let (name, value) = line.split_once('=').ok_or_else(|| at("expected name = value"))?;
            let value = value.trim().replace('_', "");
            let value = value.parse().map_err(|_| at("the value isn't a whole number"))?;
            if !self.set(name.trim(), value) {
                return Err(at(&format!("no parameter named {:?}", name.trim())));
            }
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), String> {
        let check = |ok: bool, why: &str| if ok { Ok(()) } else { Err(why.to_string()) };
        check(
            1 <= self.positions_min && self.positions_min <= self.positions_max,
            "positions_min must be between 1 and positions_max",
        )?;
        check(
            self.leverage().iter().map(|l| l.0).sum::<u64>() > 0,
            "the leverage weights are all zero",
        )?;
        check(
            100_000 <= self.collateral_min
                && self.collateral_min <= self.collateral_max
                && self.collateral_max <= 1 << 45,
            "collateral must be between 100,000 and 2^45, smallest first",
        )?;
        check((1..=64).contains(&self.sources), "sources must be 1 to 64")?;
        check((1..=64).contains(&self.makers), "makers must be 1 to 64")?;
        check(
            (1..=50).contains(&self.maker_levels) && self.maker_levels * self.level_ppm < 500_000,
            "a maker's ladder must have 1 to 50 levels, within 50% of the index",
        )?;
        check((1..=1 << 32).contains(&self.maker_lots), "maker_lots must be 1 to 2^32")?;
        check(
            (1..=1_000).contains(&self.quote_ms),
            "quote_ms must be 1 to 1,000: marks go stale after 3 s",
        )?;
        check(
            self.quote_noise_ppm <= 100_000 && self.drift_ppm <= 100_000,
            "quote noise and drift must be at most 10%",
        )?;
        check(self.funding_ms >= 1_000, "funding_ms must be at least 1,000")?;
        check(self.speed_bump <= 20, "speed_bump must be at most 20")?;
        check(
            self.event_ms.is_multiple_of(self.quote_ms),
            "event_ms must be a multiple of quote_ms",
        )?;
        check(
            self.shock_bps <= 9_000 && self.cluster_bps <= 9_000,
            "a shock or cluster must be at most 90%",
        )?;
        check(
            (1..=10_000).contains(&self.twap_interval),
            "twap_interval must be 1 to 10,000 blocks",
        )?;
        check(
            self.weights().iter().sum::<u64>() > 0,
            "the arrival weights are all zero",
        )?;
        let ppms = [
            self.alt_collateral_ppm,
            self.reduce_only_ppm,
            self.stops_ppm,
            self.pull_ppm,
        ];
        check(ppms.iter().all(|&p| p <= 1_000_000), "a share is over 1,000,000 ppm")?;
        check(
            self.leverage()
                .iter()
                .map(|l| l.0)
                .chain(self.weights())
                .all(|w| w <= 1 << 32),
            "a weight is over 2^32",
        )
    }

    /// (weight, lowest, highest) leverage, in tenths.
    fn leverage(&self) -> [(u64, u64, u64); 4] {
        [
            (self.leverage_1_3, 10, 30),
            (self.leverage_3_10, 30, 100),
            (self.leverage_10_20, 100, 200),
            (self.leverage_20_38, 200, 380),
        ]
    }

    fn weights(&self) -> [u64; 8] {
        [
            self.maker_weight,
            self.taker_weight,
            self.retail_weight,
            self.spot_weight,
            self.trigger_weight,
            self.twap_weight,
            self.deposit_weight,
            self.cancel_all_weight,
        ]
    }
}

/// Everything that determines a perps workload.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct PerpsConfig {
    pub profile: PerpsProfile,
    pub seed: u64,
    pub duration_ms: u64,
    /// Arrivals a second, quotes aside. A maker's requote is one arrival of
    /// two entries.
    pub rate_per_sec: u64,
    /// Spot markets come first (IDs from 0), each pricing the collateral
    /// asset it trades; perps follow.
    pub spots: u16,
    pub perps: u16,
    pub accounts: u32,
    pub params: PerpsParams,
}

impl PerpsConfig {
    pub fn new(profile: PerpsProfile, seed: u64) -> Self {
        PerpsConfig {
            profile,
            seed,
            duration_ms: 5_000,
            rate_per_sec: 20_000,
            spots: 2,
            perps: 8,
            accounts: 10_000,
            params: profile.params(),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.duration_ms == 0 || self.duration_ms > 3_600_000 {
            return Err("duration must be between 1 ms and an hour".into());
        }
        if self.spots == 0 || self.perps == 0 || self.spots as u32 + self.perps as u32 > 1_000 {
            return Err("need a spot and a perp market, and at most 1,000 in all".into());
        }
        if self.accounts / 4 < self.markets() as u32 {
            return Err("need at least 4 accounts per market".into());
        }
        if self.rate_per_sec > 10_000_000 {
            return Err("rate must be at most 10,000,000".into());
        }
        self.params.validate()
    }

    pub fn markets(&self) -> u16 {
        self.spots + self.perps
    }

    pub fn is_perp(&self, market: MarketId) -> bool {
        market >= self.spots
    }

    /// The asset a spot market trades, which is collateral.
    pub fn base_asset(&self, spot: MarketId) -> AssetId {
        spot + 1
    }

    /// A market's starting price, in ticks.
    pub fn start_price(&self, market: MarketId) -> u64 {
        10_000 + 100 * (market as u64 % 50)
    }

    /// Makers per market. Maker accounts come first: `makers() × markets()`
    /// of them, in market order.
    pub fn makers(&self) -> u32 {
        (self.params.makers as u32).min(self.accounts / 4 / self.markets() as u32)
    }
}

/// One operation. `nonce` is the one the sender's signed operation uses; a
/// quote or a deposit has none.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum PerpsOp {
    Deposit {
        account: AccountId,
        asset: AssetId,
        amount: u64,
    },
    Quote {
        source: u16,
        market: MarketId,
        price_ticks: u64,
    },
    Place {
        account: AccountId,
        nonce: u64,
        market: MarketId,
        side: Side,
        kind: PlaceKind,
        reduce_only: bool,
        price_ticks: u64,
        qty_lots: u64,
    },
    Cancel {
        account: AccountId,
        nonce: u64,
        target: u64,
    },
    CancelAll {
        account: AccountId,
        nonce: u64,
        market: MarketId,
    },
    PlaceTrigger {
        account: AccountId,
        nonce: u64,
        market: MarketId,
        /// Fires at or above the trigger price; otherwise at or below it.
        above: bool,
        trigger_ticks: u64,
        side: Side,
        reduce_only: bool,
        limit_ticks: u64,
        qty_lots: u64,
    },
    CancelTrigger {
        account: AccountId,
        nonce: u64,
        target: u64,
    },
    PlaceTwap {
        account: AccountId,
        nonce: u64,
        market: MarketId,
        side: Side,
        reduce_only: bool,
        limit_ticks: u64,
        total_lots: u64,
        slices: u16,
        interval_blocks: u16,
    },
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct PerpsEntry {
    /// Arrival, from the start of the timed part.
    pub t_ns: u64,
    pub op: PerpsOp,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct PerpsWorkload {
    pub magic: [u8; 8],
    pub generator_version: u16,
    pub config: PerpsConfig,
    pub setup: Vec<PerpsOp>,
    pub entries: Vec<PerpsEntry>,
}

impl PerpsWorkload {
    /// The log: the workload, then the SHA-256 of everything before it.
    pub fn encode(&self) -> (Vec<u8>, [u8; 32]) {
        let mut bytes = borsh::to_vec(self).expect("encodable");
        let digest = sha256(&bytes);
        bytes.extend(digest);
        (bytes, digest)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        let (body, digest) = bytes.split_last_chunk::<32>().ok_or("shorter than its checksum")?;
        if sha256(body) != *digest {
            return Err("checksum mismatch: the log is corrupt, or isn't one".into());
        }
        let w: PerpsWorkload = borsh::from_slice(body).map_err(|e| e.to_string())?;
        if w.magic != PERPS_LOG_MAGIC || w.generator_version != PERPS_GENERATOR_VERSION {
            return Err(format!(
                "not a perps log of version {PERPS_GENERATOR_VERSION} (found {})",
                w.generator_version
            ));
        }
        Ok(w)
    }
}

pub fn generate_perps(config: &PerpsConfig) -> Result<PerpsWorkload, String> {
    config.validate()?;
    let mut g = Generator::new(config);
    g.setup();
    let setup = std::mem::take(&mut g.ops);
    g.run();
    Ok(PerpsWorkload {
        magic: PERPS_LOG_MAGIC,
        generator_version: PERPS_GENERATOR_VERSION,
        config: config.clone(),
        setup,
        entries: g.entries,
    })
}

const PPM: u64 = 1_000_000;
const MS: u64 = 1_000_000;
/// Orders a retail account keeps open at most.
const MAX_LIVE: usize = 8;
/// Triggers one account may rest, less a few to spare.
const MAX_TRIGGERS: usize = 60;
/// TWAPs one account may run.
const MAX_TWAPS: usize = 16;

#[derive(Clone, Default)]
struct Trader {
    collateral: u64,
    /// Starting positions: market and signed lots.
    positions: Vec<(MarketId, i64)>,
    live: VecDeque<u64>,
    triggers: Vec<u64>,
    twaps: usize,
}

struct Generator {
    cfg: PerpsConfig,
    rng: Rng,
    /// Each market's index, in millionths of a tick.
    index: Vec<u64>,
    nonce: Vec<u64>,
    /// Traders, from the first account after the makers.
    traders: Vec<Trader>,
    /// Each maker's ladder: the order resting at each level, bids then asks,
    /// and the level it requotes next.
    ladders: Vec<(Vec<Option<u64>>, usize)>,
    /// Setup operations, in order; then empty, with `entries` filling.
    ops: Vec<PerpsOp>,
    entries: Vec<PerpsEntry>,
    now: Option<u64>,
    market_zipf: Zipf,
}

impl Generator {
    fn new(cfg: &PerpsConfig) -> Self {
        let makers = cfg.makers() * cfg.markets() as u32;
        Generator {
            rng: Rng::new(cfg.seed),
            index: (0..cfg.markets()).map(|m| cfg.start_price(m) * PPM).collect(),
            nonce: vec![0; cfg.accounts as usize],
            traders: vec![Trader::default(); (cfg.accounts - makers) as usize],
            ladders: vec![(vec![None; 2 * cfg.params.maker_levels as usize], 0); makers as usize],
            ops: Vec::new(),
            entries: Vec::new(),
            now: None,
            market_zipf: Zipf::new(cfg.perps as usize),
            cfg: cfg.clone(),
        }
    }

    fn emit(&mut self, op: PerpsOp) {
        match self.now {
            None => self.ops.push(op),
            Some(t_ns) => self.entries.push(PerpsEntry { t_ns, op }),
        }
    }

    fn next_nonce(&mut self, account: AccountId) -> u64 {
        let n = &mut self.nonce[account as usize];
        *n += 1;
        *n
    }

    fn price(&self, market: MarketId) -> u64 {
        (self.index[market as usize] / PPM).max(1)
    }

    fn account(&self, trader: usize) -> AccountId {
        (self.ladders.len() + trader) as AccountId
    }

    fn any_trader(&mut self) -> usize {
        self.rng.below(self.traders.len() as u64) as usize
    }

    /// A perp, the first ones busiest.
    fn any_perp(&mut self) -> MarketId {
        self.cfg.spots + self.market_zipf.sample(&mut self.rng) as MarketId
    }

    fn side(&mut self) -> Side {
        if self.rng.below(2) == 0 { Side::Bid } else { Side::Ask }
    }

    #[allow(clippy::too_many_arguments)]
    fn place(
        &mut self,
        account: AccountId,
        market: MarketId,
        side: Side,
        kind: PlaceKind,
        reduce_only: bool,
        price_ticks: u64,
        qty_lots: u64,
    ) -> u64 {
        let nonce = self.next_nonce(account);
        self.emit(PerpsOp::Place {
            account,
            nonce,
            market,
            side,
            kind,
            reduce_only,
            price_ticks: price_ticks.max(1),
            qty_lots: qty_lots.max(1),
        });
        nonce
    }

    /// Uniform in the logarithm, octave by octave.
    fn log_uniform(&mut self, lo: u64, hi: u64) -> u64 {
        let octave = self.rng.range(lo.ilog2() as u64, hi.ilog2() as u64);
        self.rng.range(1 << octave, (2 << octave) - 1).clamp(lo, hi)
    }

    fn deposit(&mut self, account: AccountId, asset: AssetId, amount: u64) {
        self.emit(PerpsOp::Deposit { account, asset, amount });
    }

    // --- setup ---

    fn setup(&mut self) {
        self.quotes(false);
        self.fund_accounts();
        self.open_positions();
        for maker in 0..self.ladders.len() {
            for _ in 0..self.ladders[maker].0.len() {
                self.requote(maker);
            }
        }
        self.protect_positions();
        self.place_cluster();
        for _ in 0..self.cfg.params.twaps {
            self.twap();
        }
    }

    fn fund_accounts(&mut self) {
        let spots = self.cfg.spots;
        for maker in 0..self.ladders.len() as AccountId {
            self.deposit(maker, USDC, 1 << 50);
            for s in 0..spots {
                self.deposit(maker, self.cfg.base_asset(s), 1 << 40);
            }
        }
        for i in 0..self.traders.len() {
            let p = &self.cfg.params;
            let (lo, hi, alt) = (p.collateral_min, p.collateral_max, p.alt_collateral_ppm as u32);
            let c = self.log_uniform(lo, hi);
            self.traders[i].collateral = c;
            let account = self.account(i);
            if self.rng.chance_ppm(alt) {
                let s = self.rng.below(spots as u64) as MarketId;
                let units = c / 2 / self.cfg.start_price(s);
                self.deposit(account, self.cfg.base_asset(s), units.max(1));
                self.deposit(account, USDC, c - c / 2);
            } else {
                self.deposit(account, USDC, c);
            }
        }
    }

    /// Traders open positions at each perp's starting price, each taking
    /// the side that meets whoever is still waiting. The first maker of each
    /// market takes what's left at the end.
    fn open_positions(&mut self) {
        let perps = self.cfg.perps as u64;
        // Lots resting at the price: bids positive, asks negative.
        let mut waiting = vec![0i64; perps as usize];
        for i in 0..self.traders.len() {
            let p = self.cfg.params.clone();
            let n = self.rng.range(p.positions_min.min(perps), p.positions_max.min(perps));
            let leverage = self.leverage(&p);
            let notional = self.traders[i].collateral as u128 * leverage as u128 / 10 / n as u128;
            let first = self.market_zipf.sample(&mut self.rng) as u64;
            let account = self.account(i);
            for k in 0..n {
                let perp = (first + k) % perps;
                let market = self.cfg.spots + perp as MarketId;
                let price = self.price(market);
                let lots = (notional / price as u128).min(1 << 40) as i64;
                if lots == 0 {
                    continue;
                }
                let w = &mut waiting[perp as usize];
                let long = match *w {
                    0 => self.rng.below(2) == 0,
                    w => w < 0,
                };
                let signed = if long { lots } else { -lots };
                *w += signed;
                let side = if long { Side::Bid } else { Side::Ask };
                self.place(account, market, side, PlaceKind::Limit, false, price, lots as u64);
                self.traders[i].positions.push((market, signed));
            }
        }
        for (perp, w) in waiting.into_iter().enumerate().filter(|(_, w)| *w != 0) {
            let market = self.cfg.spots + perp as MarketId;
            let maker = market as u32 * self.cfg.makers();
            let side = if w > 0 { Side::Ask } else { Side::Bid };
            let price = self.price(market);
            self.place(maker, market, side, PlaceKind::Ioc, false, price, w.unsigned_abs());
        }
    }

    /// A leverage from the distribution, in tenths.
    fn leverage(&mut self, p: &PerpsParams) -> u64 {
        let ranges = p.leverage();
        let mut r = self.rng.below(ranges.iter().map(|l| l.0).sum());
        for (w, lo, hi) in ranges {
            if r < w {
                return self.rng.range(lo, hi);
            }
            r -= w;
        }
        unreachable!("the weights cover the draw")
    }

    fn protect_positions(&mut self) {
        let share = self.cfg.params.stops_ppm as u32;
        for i in 0..self.traders.len() {
            for k in 0..self.traders[i].positions.len() {
                if self.rng.chance_ppm(share) {
                    let away = self.rng.range(1, 10);
                    self.stop(i, k, away * 10_000, u64::MAX);
                }
            }
        }
    }

    /// A reduce-only stop on trader `i`'s `k`th position, about `away_ppm`
    /// from the index on its losing side, at a round price.
    fn stop(&mut self, i: usize, k: usize, away_ppm: u64, max_lots: u64) -> bool {
        if self.traders[i].triggers.len() >= MAX_TRIGGERS {
            return false;
        }
        let (market, lots) = self.traders[i].positions[k];
        let price = self.price(market);
        let account = self.account(i);
        let long = lots > 0;
        let off = price * away_ppm / PPM;
        let trigger_ticks = if long {
            (price - off).div_ceil(50) * 50
        } else {
            (price + off) / 50 * 50
        };
        if long == (trigger_ticks >= price) {
            return false;
        }
        let nonce = self.next_nonce(account);
        self.emit(PerpsOp::PlaceTrigger {
            account,
            nonce,
            market,
            above: !long,
            trigger_ticks,
            side: if long { Side::Ask } else { Side::Bid },
            reduce_only: true,
            limit_ticks: if long { trigger_ticks / 2 } else { trigger_ticks * 2 },
            qty_lots: lots.unsigned_abs().min(max_lots),
        });
        self.traders[i].triggers.push(nonce);
        true
    }

    /// One-lot stops on the first perp's longs, all at one price.
    fn place_cluster(&mut self) {
        let (mut left, away) = (self.cfg.params.cluster, self.cfg.params.cluster_bps * 100);
        let first = self.cfg.spots;
        let longs: Vec<(usize, usize)> = (0..self.traders.len())
            .filter_map(|i| {
                let k = self.traders[i].positions.iter().position(|p| p.0 == first && p.1 > 0)?;
                Some((i, k))
            })
            .collect();
        let mut placed = true;
        while left > 0 && placed {
            placed = false;
            for &(i, k) in &longs {
                if left > 0 && self.stop(i, k, away, 1) {
                    (left, placed) = (left - 1, true);
                }
            }
        }
    }

    // --- timed flow ---

    fn run(&mut self) {
        let p = self.cfg.params.clone();
        let beat = p.quote_ms * MS;
        let end = self.cfg.duration_ms * MS;
        let event = p.event_ms * MS;
        let mut next = self.gap();
        let mut start = 0;
        while start < end {
            self.now = Some(start);
            let is_event = event > 0 && start == event;
            self.walk(&p, is_event);
            self.quotes(true);
            if is_event {
                self.react(&p);
                let burst = p.burst_x as u128 * self.cfg.rate_per_sec as u128 * p.quote_ms as u128 / 1_000;
                for _ in 0..burst {
                    self.action(&p);
                }
            }
            while next < (start + beat).min(end) {
                self.now = Some(next);
                self.action(&p);
                next += self.gap();
            }
            start += beat;
        }
    }

    fn gap(&mut self) -> u64 {
        if self.cfg.rate_per_sec == 0 {
            return u64::MAX / 2;
        }
        let mean = 1_000_000_000 / self.cfg.rate_per_sec;
        (((self.rng.exp_q32() as u128 * mean as u128) >> 32) as u64).max(1)
    }

    fn walk(&mut self, p: &PerpsParams, shock: bool) {
        for m in 0..self.index.len() {
            let step = self.rng.range(0, 2 * p.drift_ppm);
            let mut v = self.index[m] as u128 * (PPM + step - p.drift_ppm) as u128 / PPM as u128;
            let hit = match m.checked_sub(self.cfg.spots as usize) {
                None => p.shock_spots > 0,
                Some(perp) => (perp as u64) < p.shock_perps,
            };
            if shock && hit {
                v = v * (10_000 - p.shock_bps) as u128 / 10_000;
            }
            self.index[m] = (v as u64).clamp(10 * PPM, 1 << 50);
        }
    }

    /// Every source quotes every perp, and source 0 every spot market.
    fn quotes(&mut self, noisy: bool) {
        let noise = if noisy { self.cfg.params.quote_noise_ppm } else { 0 };
        for market in 0..self.cfg.markets() {
            let sources = if self.cfg.is_perp(market) {
                self.cfg.params.sources as u16
            } else {
                1
            };
            for source in 0..sources {
                let off = self.rng.range(0, 2 * noise);
                let v = self.index[market as usize] as u128 * (PPM + off - noise) as u128;
                self.emit(PerpsOp::Quote {
                    source,
                    market,
                    price_ticks: (v / PPM as u128 / PPM as u128).max(1) as u64,
                });
            }
        }
    }

    /// Makers in every market the event hit pull their ladders and re-quote
    /// around the new index, leaving some levels empty.
    fn react(&mut self, p: &PerpsParams) {
        if p.shock_bps == 0 {
            return;
        }
        let per = self.cfg.makers();
        for maker in 0..self.ladders.len() {
            let market = (maker as u32 / per) as MarketId;
            let hit = match market.checked_sub(self.cfg.spots) {
                None => p.shock_spots > 0,
                Some(perp) => (perp as u64) < p.shock_perps,
            };
            if !hit {
                continue;
            }
            let account = maker as AccountId;
            let nonce = self.next_nonce(account);
            self.emit(PerpsOp::CancelAll { account, nonce, market });
            self.ladders[maker].0.fill(None);
            for level in 0..self.ladders[maker].0.len() {
                if !self.rng.chance_ppm(p.pull_ppm as u32) {
                    self.ladders[maker].1 = level;
                    self.requote(maker);
                }
            }
        }
    }

    fn action(&mut self, p: &PerpsParams) {
        let w = p.weights();
        let mut r = self.rng.below(w.iter().sum());
        let kind = w
            .iter()
            .position(|&w| {
                if r < w {
                    return true;
                }
                r -= w;
                false
            })
            .expect("the weights cover the draw");
        match kind {
            0 => {
                let maker = self.rng.below(self.ladders.len() as u64) as usize;
                self.requote(maker);
            }
            1 => self.taker(p),
            2 => self.retail(),
            3 => self.spot_trade(),
            4 => self.trigger(),
            5 => self.twap(),
            6 => {
                let i = self.any_trader();
                let amount = (self.traders[i].collateral / 20).max(1);
                let (account, spots) = (self.account(i), self.cfg.spots as u64);
                if self.rng.below(4) == 0 {
                    let s = self.rng.below(spots) as MarketId;
                    let units = (amount / self.price(s)).max(1);
                    self.deposit(account, self.cfg.base_asset(s), units);
                } else {
                    self.deposit(account, USDC, amount);
                }
            }
            _ => {
                let i = self.any_trader();
                let (account, market) = (self.account(i), self.any_perp());
                let nonce = self.next_nonce(account);
                self.emit(PerpsOp::CancelAll { account, nonce, market });
            }
        }
    }

    /// A maker replaces the order at its next level with one around the
    /// current index.
    fn requote(&mut self, maker: usize) {
        let account = maker as AccountId;
        let market = (maker as u32 / self.cfg.makers()) as MarketId;
        let (levels, gap, lots) = {
            let p = &self.cfg.params;
            (p.maker_levels as usize, p.level_ppm, p.maker_lots)
        };
        let (ladder, next) = &mut self.ladders[maker];
        let level = *next % ladder.len();
        *next = level + 1;
        if let Some(target) = ladder[level].take() {
            let nonce = self.next_nonce(account);
            self.emit(PerpsOp::Cancel { account, nonce, target });
        }
        let bid = level < levels;
        let index = self.index[market as usize];
        let off = index / PPM * gap * (level % levels + 1) as u64 / PPM;
        let off = off.max(1 + (level % levels) as u64);
        let price = self.price(market);
        let (side, price) = if bid {
            (Side::Bid, price.saturating_sub(off))
        } else {
            (Side::Ask, price + off)
        };
        let qty = self.rng.range(lots.div_ceil(10), lots);
        let nonce = self.place(account, market, side, PlaceKind::PostOnly, false, price, qty);
        self.ladders[maker].0[level] = Some(nonce);
    }

    /// Lots worth a slice of a trader's collateral.
    fn size(&mut self, i: usize, market: MarketId) -> u64 {
        let part = self.rng.range(10, 200);
        self.traders[i].collateral / part / self.price(market) + 1
    }

    fn taker(&mut self, p: &PerpsParams) {
        let i = self.any_trader();
        let account = self.account(i);
        let n = self.traders[i].positions.len();
        if n > 0 && self.rng.chance_ppm(p.reduce_only_ppm as u32) {
            let (market, lots) = self.traders[i].positions[self.rng.below(n as u64) as usize];
            let side = if lots > 0 { Side::Ask } else { Side::Bid };
            let qty = lots.unsigned_abs() / self.rng.range(1, 10);
            self.take(account, market, side, true, qty);
        } else {
            let (market, side) = (self.any_perp(), self.side());
            let qty = self.size(i, market);
            self.take(account, market, side, false, qty);
        }
    }

    /// An IOC reaching 0.5% past the index.
    fn take(&mut self, account: AccountId, market: MarketId, side: Side, reduce_only: bool, qty: u64) {
        let price = self.price(market);
        let price = match side {
            Side::Bid => price + price / 200 + 1,
            Side::Ask => price - price / 200,
        };
        self.place(account, market, side, PlaceKind::Ioc, reduce_only, price, qty);
    }

    fn retail(&mut self) {
        let i = self.any_trader();
        let account = self.account(i);
        let open = self.traders[i].live.len();
        if open > 0 && (open >= MAX_LIVE || self.rng.below(5) < 2) {
            let target = self.traders[i].live.pop_front().expect("open");
            let nonce = self.next_nonce(account);
            self.emit(PerpsOp::Cancel { account, nonce, target });
            return;
        }
        let (market, side) = (self.any_perp(), self.side());
        let price = self.price(market);
        let off = price * self.rng.range(1, 100) / 10_000 + 1;
        let price = match side {
            Side::Bid => price.saturating_sub(off),
            Side::Ask => price + off,
        };
        let qty = self.size(i, market);
        let nonce = self.place(account, market, side, PlaceKind::Limit, false, price, qty);
        self.traders[i].live.push_back(nonce);
    }

    fn spot_trade(&mut self) {
        let i = self.any_trader();
        let account = self.account(i);
        let market = self.rng.below(self.cfg.spots as u64) as MarketId;
        let side = self.side();
        let qty = self.size(i, market);
        self.take(account, market, side, false, qty);
    }

    fn trigger(&mut self) {
        let i = self.any_trader();
        let account = self.account(i);
        let resting = self.traders[i].triggers.len() as u64;
        if resting > 0 && self.rng.below(2) == 0 {
            let k = self.rng.below(resting) as usize;
            let target = self.traders[i].triggers.swap_remove(k);
            let nonce = self.next_nonce(account);
            self.emit(PerpsOp::CancelTrigger { account, nonce, target });
        } else if !self.traders[i].positions.is_empty() {
            let k = self.rng.below(self.traders[i].positions.len() as u64) as usize;
            let away = self.rng.range(5_000, 100_000);
            self.stop(i, k, away, u64::MAX);
        }
    }

    fn twap(&mut self) {
        let i = self.any_trader();
        if self.traders[i].twaps >= MAX_TWAPS {
            return;
        }
        self.traders[i].twaps += 1;
        let (market, side) = (self.any_perp(), self.side());
        let account = self.account(i);
        let price = self.price(market);
        let slice = self.size(i, market).div_ceil(20);
        let nonce = self.next_nonce(account);
        self.emit(PerpsOp::PlaceTwap {
            account,
            nonce,
            market,
            side,
            reduce_only: false,
            limit_ticks: match side {
                Side::Bid => price * 2,
                Side::Ask => price / 2,
            },
            total_lots: slice * 1_000,
            slices: 1_000,
            interval_blocks: self.cfg.params.twap_interval as u16,
        });
    }
}
