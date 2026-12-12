use std::fmt;
use std::str::FromStr;

use borsh::{BorshDeserialize, BorshSerialize};

/// Named workload shapes from the implementation plan (chunk 0).
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Profile {
    /// Quote churn: 95% of market-maker actions are cancel/replace.
    MarketMaker,
    /// IOC and market orders against resting depth.
    Taker,
    /// Realistic proportions across roles, markets and accounts.
    Mixed,
    /// Mixed, with 10x arrival rate for 1 s out of every 10 s.
    Burst,
    /// All bids at one price, all asks one tick above: one enormous queue per side.
    SingleLevel,
    /// Large resting orders on a few levels, light taker flow: very deep queues.
    DeepLevels,
    /// Mixed, where bursts are dominated by CancelAll.
    CancelAllStorm,
    /// One account generates about 80% of the flow.
    Whale,
    /// Arrivals come in simultaneous clumps of 1000, so blocks hit their size cap.
    MaxBlocks,
    /// Mixed, with 10% of entries carrying a fault.
    Adversarial,
    /// Mixed's order flow on perp markets (perps plan, P1). The entries are
    /// identical to Mixed's for the same seed; only the genesis differs, so
    /// the two compare directly.
    PerpsMixed,
}

impl Profile {
    pub const ALL: [Profile; 11] = [
        Profile::MarketMaker,
        Profile::Taker,
        Profile::Mixed,
        Profile::Burst,
        Profile::SingleLevel,
        Profile::DeepLevels,
        Profile::CancelAllStorm,
        Profile::Whale,
        Profile::MaxBlocks,
        Profile::Adversarial,
        Profile::PerpsMixed,
    ];

    pub fn name(&self) -> &'static str {
        match self {
            Profile::MarketMaker => "market-maker",
            Profile::Taker => "taker",
            Profile::Mixed => "mixed",
            Profile::Burst => "burst",
            Profile::SingleLevel => "single-level",
            Profile::DeepLevels => "deep-levels",
            Profile::CancelAllStorm => "cancel-all-storm",
            Profile::Whale => "whale",
            Profile::MaxBlocks => "max-blocks",
            Profile::Adversarial => "adversarial",
            Profile::PerpsMixed => "perps-mixed",
        }
    }

    /// Whether the profile's markets are perps.
    pub fn is_perps(&self) -> bool {
        matches!(self, Profile::PerpsMixed)
    }

    pub(crate) fn params(&self) -> Params {
        let mixed = Params {
            share: RoleShare {
                mm: 450,
                taker: 200,
                retail: 350,
                whale: 0,
            },
            requote_ppm: 950_000,
            cancel_all_ppm: 2_000,
            retail_cancel_ppm: 200_000,
            prices: PriceMode::Walk,
            qty: QtyMode::Normal,
            burst: None,
            clump: 1,
            fault_ppm: 0,
        };
        match self {
            Profile::MarketMaker => Params {
                share: RoleShare {
                    mm: 1000,
                    taker: 0,
                    retail: 0,
                    whale: 0,
                },
                ..mixed
            },
            Profile::Taker => Params {
                share: RoleShare {
                    mm: 300,
                    taker: 700,
                    retail: 0,
                    whale: 0,
                },
                ..mixed
            },
            Profile::Mixed | Profile::PerpsMixed => mixed,
            Profile::Burst => Params {
                burst: Some(Burst {
                    period_ns: 10 * SEC,
                    len_ns: SEC,
                    multiplier: 10,
                    cancel_all_ppm: 0,
                }),
                ..mixed
            },
            Profile::SingleLevel => Params {
                prices: PriceMode::SingleLevel,
                ..mixed
            },
            Profile::DeepLevels => Params {
                share: RoleShare {
                    mm: 300,
                    taker: 50,
                    retail: 650,
                    whale: 0,
                },
                retail_cancel_ppm: 20_000,
                prices: PriceMode::FewLevels { levels: 3 },
                qty: QtyMode::Large,
                ..mixed
            },
            Profile::CancelAllStorm => Params {
                burst: Some(Burst {
                    period_ns: 5 * SEC,
                    len_ns: SEC / 2,
                    multiplier: 5,
                    cancel_all_ppm: 500_000,
                }),
                ..mixed
            },
            Profile::Whale => Params {
                share: RoleShare {
                    mm: 100,
                    taker: 50,
                    retail: 50,
                    whale: 800,
                },
                ..mixed
            },
            Profile::MaxBlocks => Params { clump: 1000, ..mixed },
            Profile::Adversarial => Params {
                fault_ppm: 100_000,
                ..mixed
            },
        }
    }
}

impl fmt::Display for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Profile {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Profile::ALL.into_iter().find(|p| p.name() == s).ok_or_else(|| {
            let names: Vec<_> = Profile::ALL.iter().map(|p| p.name()).collect();
            format!("unknown profile {s:?}; expected one of {}", names.join(", "))
        })
    }
}

pub(crate) const SEC: u64 = 1_000_000_000;

/// Per-mille share of arrivals by role. Sums to 1000.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RoleShare {
    pub mm: u32,
    pub taker: u32,
    pub retail: u32,
    pub whale: u32,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum PriceMode {
    /// Mid price random-walks per market.
    Walk,
    /// Bids at mid, asks at mid + 1.
    SingleLevel,
    /// Passive prices within `levels` ticks of a fixed mid.
    FewLevels { levels: u64 },
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum QtyMode {
    Normal,
    Large,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Burst {
    pub period_ns: u64,
    pub len_ns: u64,
    pub multiplier: u64,
    /// Probability that an action during a burst is a CancelAll.
    pub cancel_all_ppm: u32,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Params {
    pub share: RoleShare,
    /// Market maker: probability an action is cancel-oldest-then-requote.
    pub requote_ppm: u32,
    /// Market maker: probability an action is a CancelAll.
    pub cancel_all_ppm: u32,
    /// Retail and whale: probability an action cancels one of their live orders.
    pub retail_cancel_ppm: u32,
    pub prices: PriceMode,
    pub qty: QtyMode,
    pub burst: Option<Burst>,
    /// Arrivals per clump; entries within a clump share one arrival time.
    pub clump: u32,
    pub fault_ppm: u32,
}
