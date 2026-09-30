use std::collections::{BTreeMap, VecDeque};

use borsh::{BorshDeserialize, BorshSerialize};
use detrand::{Rng, Zipf};

use crate::model::*;
use crate::profile::{Params, PriceMode, Profile, QtyMode, SEC};
use crate::{GENERATOR_VERSION, Header, LOG_FORMAT_VERSION, LOG_MAGIC, Workload};

/// Everything that determines a workload. Same config and same
/// `GENERATOR_VERSION` produce byte-identical logs.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct WorkloadConfig {
    pub profile: Profile,
    pub seed: u64,
    pub duration_ns: u64,
    /// Arrivals (actions) per second. A market-maker requote is one arrival
    /// that produces two entries (cancel, then place).
    pub rate_per_sec: u64,
    pub markets: u16,
    pub accounts: u32,
}

impl WorkloadConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.duration_ns == 0 {
            return Err("duration must be > 0".into());
        }
        if self.rate_per_sec == 0 {
            return Err("rate must be > 0".into());
        }
        if self.markets == 0 {
            return Err("need at least 1 market".into());
        }
        if self.accounts < 4 {
            return Err("need at least 4 accounts (one per role)".into());
        }
        Ok(())
    }
}

const MAX_QUOTES_PER_MARKET: usize = 20;
const MAX_LIVE_PER_ACCOUNT: usize = 50;
const MID_STEP_PPM: u32 = 50_000;
const MIN_MID: u64 = 100;

pub fn generate(config: &WorkloadConfig) -> Result<Workload, String> {
    config.validate()?;
    let mut g = Generator::new(config);
    g.run();
    Ok(Workload {
        header: Header {
            magic: LOG_MAGIC,
            format_version: LOG_FORMAT_VERSION,
            generator_version: GENERATOR_VERSION,
            config: config.clone(),
            genesis: g.genesis,
        },
        entries: g.entries,
    })
}

struct Generator {
    cfg: WorkloadConfig,
    p: Params,
    rng: Rng,
    genesis: Genesis,
    mm: Vec<AccountId>,
    takers: Vec<AccountId>,
    retail: Vec<AccountId>,
    whale: Vec<AccountId>,
    mm_zipf: Zipf,
    taker_zipf: Zipf,
    retail_zipf: Zipf,
    market_zipf: Zipf,
    mids: Vec<u64>,
    next_client_id: Vec<u64>,
    quotes: BTreeMap<(AccountId, MarketId), VecDeque<u64>>,
    live: BTreeMap<AccountId, VecDeque<(MarketId, u64)>>,
    entries: Vec<Entry>,
    last_t: u64,
}

impl Generator {
    fn new(cfg: &WorkloadConfig) -> Self {
        let p = cfg.profile.params();
        let n = cfg.accounts;
        let n_mm = (n * 5 / 100).max(1);
        let n_taker = (n * 10 / 100).max(1);
        let n_whale = u32::from(p.share.whale > 0);
        let n_retail = n - n_mm - n_taker - n_whale;

        let markets: Vec<MarketSpec> = (0..cfg.markets)
            .map(|id| MarketSpec {
                id,
                base_asset: id + 1,
                quote_asset: QUOTE_ASSET,
                initial_mid_ticks: 10_000 + 100 * id as u64,
            })
            .collect();
        let mut balances = vec![(QUOTE_ASSET, 1_000_000_000_000_000)];
        balances.extend(markets.iter().map(|m| (m.base_asset, 1_000_000_000_000)));

        let mut accounts = Vec::with_capacity(n as usize);
        let mut assign = |count: u32, role: Role| -> Vec<AccountId> {
            (0..count)
                .map(|_| {
                    let id = accounts.len() as AccountId;
                    accounts.push(AccountSpec {
                        id,
                        role,
                        balances: balances.clone(),
                    });
                    id
                })
                .collect()
        };
        let mm = assign(n_mm, Role::MarketMaker);
        let takers = assign(n_taker, Role::Taker);
        let whale = assign(n_whale, Role::Whale);
        let retail = assign(n_retail, Role::Retail);

        Generator {
            p,
            rng: Rng::new(cfg.seed),
            mm_zipf: Zipf::new(mm.len()),
            taker_zipf: Zipf::new(takers.len()),
            retail_zipf: Zipf::new(retail.len()),
            market_zipf: Zipf::new(markets.len()),
            mids: markets.iter().map(|m| m.initial_mid_ticks).collect(),
            next_client_id: vec![0; n as usize],
            quotes: BTreeMap::new(),
            live: BTreeMap::new(),
            entries: Vec::new(),
            last_t: 0,
            genesis: Genesis { markets, accounts },
            mm,
            takers,
            retail,
            whale,
            cfg: cfg.clone(),
        }
    }

    fn run(&mut self) {
        let clump = self.p.clump.max(1) as u64;
        let mut t = 0u64;
        loop {
            let rate = self.rate_at(t);
            let mean_gap_ns = (clump as u128 * SEC as u128 / rate as u128) as u64;
            let gap = ((self.rng.exp_q32() as u128 * mean_gap_ns as u128) >> 32) as u64;
            t = t.saturating_add(gap.max(1));
            if t >= self.cfg.duration_ns {
                break;
            }
            for _ in 0..clump {
                self.action(t);
            }
        }
    }

    fn in_burst(&self, t: u64) -> bool {
        self.p.burst.is_some_and(|b| t % b.period_ns < b.len_ns)
    }

    fn rate_at(&self, t: u64) -> u64 {
        match self.p.burst {
            Some(b) if self.in_burst(t) => self.cfg.rate_per_sec * b.multiplier,
            _ => self.cfg.rate_per_sec,
        }
    }

    fn action(&mut self, t: u64) {
        let market = self.market_zipf.sample(&mut self.rng) as MarketId;
        if matches!(self.p.prices, PriceMode::Walk) && self.rng.chance_ppm(MID_STEP_PPM) {
            let mid = &mut self.mids[market as usize];
            *mid = if self.rng.below(2) == 0 {
                mid.saturating_sub(1).max(MIN_MID)
            } else {
                *mid + 1
            };
        }

        let storm = self.p.burst.filter(|b| b.cancel_all_ppm > 0 && self.in_burst(t));
        let r = self.rng.below(1000) as u32;
        let s = self.p.share;
        if r < s.mm {
            let account = self.mm[self.mm_zipf.sample(&mut self.rng)];
            if storm.is_some_and(|b| self.rng.chance_ppm(b.cancel_all_ppm)) {
                self.cancel_all(t, account, market);
            } else {
                self.market_maker(t, account, market);
            }
        } else if r < s.mm + s.taker {
            let account = self.takers[self.taker_zipf.sample(&mut self.rng)];
            self.taker(t, account, market);
        } else {
            let account = if r < s.mm + s.taker + s.retail {
                self.retail[self.retail_zipf.sample(&mut self.rng)]
            } else {
                self.whale[0]
            };
            if storm.is_some_and(|b| self.rng.chance_ppm(b.cancel_all_ppm)) {
                self.cancel_all(t, account, market);
            } else {
                self.retail(t, account, market);
            }
        }
    }

    fn market_maker(&mut self, t: u64, account: AccountId, market: MarketId) {
        if self.rng.chance_ppm(self.p.cancel_all_ppm) {
            self.cancel_all(t, account, market);
            return;
        }
        let key = (account, market);
        let (len, oldest) = self
            .quotes
            .get(&key)
            .map_or((0, None), |q| (q.len(), q.front().copied()));
        if let Some(client_id) = oldest
            && (len >= MAX_QUOTES_PER_MARKET || self.rng.chance_ppm(self.p.requote_ppm))
        {
            self.quotes.get_mut(&key).expect("present").pop_front();
            self.emit(t, account, Op::Cancel { market, client_id });
        }
        let side = self.side();
        let price_ticks = self.passive_price(market, side, 5);
        let kind = if self.rng.below(2) == 0 {
            PlaceKind::PostOnly
        } else {
            PlaceKind::Limit
        };
        let qty_lots = self.passive_qty(100);
        let client_id = self.client_id(account);
        let op = Op::Place {
            market,
            side,
            kind,
            price_ticks,
            qty_lots,
            client_id,
        };
        if self.emit(t, account, op) {
            self.quotes.entry(key).or_default().push_back(client_id);
        }
    }

    fn taker(&mut self, t: u64, account: AccountId, market: MarketId) {
        let side = self.side();
        let mid = self.mids[market as usize];
        let price_ticks = match side {
            Side::Bid => mid + 10,
            Side::Ask => mid.saturating_sub(10).max(1),
        };
        let kind = if self.rng.below(10) < 7 {
            PlaceKind::Ioc
        } else {
            PlaceKind::Market
        };
        let qty_lots = self.rng.range(1, 200);
        let client_id = self.client_id(account);
        self.emit(
            t,
            account,
            Op::Place {
                market,
                side,
                kind,
                price_ticks,
                qty_lots,
                client_id,
            },
        );
    }

    fn retail(&mut self, t: u64, account: AccountId, market: MarketId) {
        let live_len = self.live.get(&account).map_or(0, VecDeque::len);
        if live_len > 0 && (live_len >= MAX_LIVE_PER_ACCOUNT || self.rng.chance_ppm(self.p.retail_cancel_ppm)) {
            let i = self.rng.below(live_len as u64) as usize;
            let (m, client_id) = self
                .live
                .get_mut(&account)
                .expect("present")
                .remove(i)
                .expect("in range");
            self.emit(t, account, Op::Cancel { market: m, client_id });
            return;
        }
        let side = self.side();
        let mid = self.mids[market as usize];
        let marketable = self.rng.below(10) == 0;
        let (price_ticks, kind) = if marketable {
            let price = match (self.p.prices, side) {
                // Cross the opposite level: asks rest at mid + 1, bids at mid.
                (PriceMode::SingleLevel, Side::Bid) => mid + 1,
                (PriceMode::SingleLevel, Side::Ask) => mid,
                (_, Side::Bid) => mid + self.rng.range(0, 2),
                (_, Side::Ask) => mid.saturating_sub(self.rng.range(0, 2)).max(1),
            };
            (price, PlaceKind::Limit)
        } else {
            let price = self.passive_price(market, side, 20);
            let kind = if self.rng.below(10) == 0 {
                PlaceKind::PostOnly
            } else {
                PlaceKind::Limit
            };
            (price, kind)
        };
        let qty_lots = self.passive_qty(50);
        let client_id = self.client_id(account);
        let op = Op::Place {
            market,
            side,
            kind,
            price_ticks,
            qty_lots,
            client_id,
        };
        if self.emit(t, account, op) {
            self.live.entry(account).or_default().push_back((market, client_id));
        }
    }

    fn cancel_all(&mut self, t: u64, account: AccountId, market: MarketId) {
        if self.emit(t, account, Op::CancelAll { market }) {
            self.quotes.remove(&(account, market));
            if let Some(live) = self.live.get_mut(&account) {
                live.retain(|&(m, _)| m != market);
            }
        }
    }

    fn side(&mut self) -> Side {
        if self.rng.below(2) == 0 { Side::Bid } else { Side::Ask }
    }

    fn passive_price(&mut self, market: MarketId, side: Side, max_offset: u64) -> u64 {
        let mid = self.mids[market as usize];
        let offset = match self.p.prices {
            PriceMode::Walk => self.rng.range(1, max_offset),
            PriceMode::SingleLevel => return if side == Side::Bid { mid } else { mid + 1 },
            PriceMode::FewLevels { levels } => self.rng.range(1, levels),
        };
        match side {
            Side::Bid => mid.saturating_sub(offset).max(1),
            Side::Ask => mid + offset,
        }
    }

    fn passive_qty(&mut self, normal_max: u64) -> u64 {
        match self.p.qty {
            QtyMode::Normal => self.rng.range(1, normal_max),
            QtyMode::Large => self.rng.range(1_000, 100_000),
        }
    }

    fn client_id(&mut self, account: AccountId) -> u64 {
        let id = &mut self.next_client_id[account as usize];
        *id += 1;
        *id
    }

    /// Appends an entry, possibly with a fault. Returns true if the entry is
    /// valid, so the generator should track it as a live order.
    fn emit(&mut self, t: u64, account: AccountId, op: Op) -> bool {
        let mut entry = Entry {
            delta_ns: t - self.last_t,
            account,
            op,
            fault: Fault::None,
        };
        self.last_t = t;
        if self.p.fault_ppm > 0 && self.rng.chance_ppm(self.p.fault_ppm) {
            entry.fault = match self.rng.below(7) {
                0 => Fault::BadSignature,
                1 => Fault::Undecryptable,
                2 if !self.entries.is_empty() => {
                    let of = self.rng.below(self.entries.len() as u64);
                    let original = self.entries[of as usize];
                    entry.account = original.account;
                    entry.op = original.op;
                    Fault::ReplayOf { entry: of }
                }
                2 => Fault::BadSignature,
                3 => Fault::StaleNonce,
                4 => Fault::Expired,
                5 => Fault::WrongEpoch,
                _ => Fault::UnknownMarket,
            };
        }
        let valid = entry.fault.is_none();
        self.entries.push(entry);
        valid
    }
}
