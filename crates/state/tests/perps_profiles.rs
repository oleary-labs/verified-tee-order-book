//! Every P1–P5 gate on every perps profile (perps plan, P6). `apply` shows
//! each stage's state as it ends, so each reference checks the stage it
//! models from the state that stage really started from:
//! - **oracles:** every quote's acceptance, and every index, mark and stale
//!   flag, against `oracle_ref`;
//! - **triggers:** only those a fresh mark has reached fire, as many as the
//!   cap leaves room for, in the order the mark reached them;
//! - **funding:** every tick, settlement and pending amount, against
//!   `funding_ref`;
//! - **liquidation:** every effect and every balance, against
//!   `liquidation_ref`, and no account left below maintenance without a
//!   recorded reason;
//! - **conservation** and the state's own audit after every block; replay
//!   from scratch, and from snapshots along the way.

#[allow(dead_code)]
mod funding_ref;
#[allow(dead_code)]
mod liquidation_ref;
mod oracle_ref;

use std::collections::{BTreeMap, BTreeSet};

use adapter::perps::{Blocks, HAIRCUT_BPS, funding_config, market_config, oracle_config, risk};
use liquidation_ref::Ledger;
use merkle::Blinding;
use oracle_ref::RefOracle;
use state::snapshot::{Image, restore};
use state::*;
use types::account::{TriggerDirection, TriggerOrder};
use types::system::AdminAction;
use workload::perps::{PerpsConfig, PerpsProfile, generate_perps};

/// Small enough that the stress profiles run into them.
const LIQUIDATION_CAP: u32 = 25;
const SCHEDULED_CAP: u32 = 60;

type Stats = BTreeMap<&'static str, u64>;
type TriggerBook = (u16, TriggerDirection);

/// Rises in the order the mark reaches triggers.
fn order(t: &TriggerOrder) -> i64 {
    rank(t.direction, t.trigger_ticks)
}

fn rank(d: TriggerDirection, price: u64) -> i64 {
    match d {
        TriggerDirection::Above => price as i64,
        TriggerDirection::Below => -(price as i64),
    }
}

struct Checks<'a> {
    accounts: u32,
    params: &'a liquidation_ref::Params,
    oracles: BTreeMap<u16, RefOracle>,
    funding: BTreeMap<u16, funding_ref::Model>,
    /// Resting triggers a fresh mark has reached.
    reached: BTreeSet<(u32, u64)>,
    /// Outcome records already looked at.
    seen: usize,
    twap_children: usize,
    resting: BTreeMap<(u32, u64), TriggerOrder>,
    ticks: Vec<(u16, i64, i128)>,
    pass: Option<(Vec<Effect>, Ledger<'a>)>,
    /// Orders waiting out a speed bump when the liquidation pass starts.
    queued: BTreeSet<OrderKey>,
    deferred: BTreeSet<u32>,
    stats: Stats,
}

impl<'a> Checks<'a> {
    fn new(cfg: &PerpsConfig, params: &'a liquidation_ref::Params) -> Self {
        let perps: Vec<u16> = (cfg.spots..cfg.markets()).collect();
        Checks {
            accounts: cfg.accounts,
            params,
            oracles: perps
                .iter()
                .map(|&m| (m, RefOracle::new(oracle_config(cfg, m))))
                .collect(),
            funding: perps
                .iter()
                .map(|&m| (m, funding_ref::Model::new(funding_config(cfg, m), 1, cfg.accounts)))
                .collect(),
            reached: BTreeSet::new(),
            seen: 0,
            twap_children: 0,
            resting: BTreeMap::new(),
            ticks: Vec::new(),
            pass: None,
            queued: BTreeSet::new(),
            deferred: BTreeSet::new(),
            stats: BTreeMap::new(),
        }
    }

    fn count(&mut self, k: &'static str, n: u64) {
        *self.stats.entry(k).or_default() += n;
    }

    fn stage(&mut self, stage: Stage, s: &State, records: &[OutcomeRecord], block: &InputBlock) {
        let new = &records[self.seen..];
        self.seen = records.len();
        let fx: Vec<Effect> = new.iter().flat_map(|r| r.effects.iter().copied()).collect();
        // A position settles its funding before it changes, whatever
        // changes it.
        for e in &fx {
            match *e {
                Effect::FundingSettled {
                    market,
                    account,
                    amount,
                } => self.funding.get_mut(&market).unwrap().settle(account, amount),
                Effect::Position { market, account, .. } => self.funding.get_mut(&market).unwrap().changed(account),
                _ => {}
            }
        }
        match stage {
            Stage::Channels | Stage::Released | Stage::Output => {}
            Stage::Twaps => {
                let child = |e: &&Effect| matches!(e, Effect::TwapSlice { .. } | Effect::Queued { .. });
                self.twap_children = fx.iter().filter(child).count();
                assert!(self.twap_children <= SCHEDULED_CAP as usize / 2);
                self.count("TWAP children", self.twap_children as u64);
            }
            Stage::Inputs => self.inputs(s, new, block),
            Stage::Oracles => self.marks(s),
            Stage::Triggers => {
                self.triggers(s, &fx);
                for m in self.funding.values_mut() {
                    self.ticks
                        .extend(m.step(s, block.time_ns).map(|(r, i)| (m.market(), r, i)));
                }
            }
            Stage::Funding => {
                let got: Vec<(u16, i64, i128)> = fx
                    .iter()
                    .map(|e| match *e {
                        Effect::FundingTick {
                            market,
                            rate_ppb,
                            index,
                        } => (market, rate_ppb, index),
                        e => panic!("{e:?} in the funding step"),
                    })
                    .collect();
                assert_eq!(got, std::mem::take(&mut self.ticks), "funding ticks");
                self.count("funding ticks", got.len() as u64);
                self.pending(s);
                self.queued = (0..self.accounts).flat_map(|a| s.queued_of(a)).map(|q| q.1).collect();
                self.pass = Some(Ledger::new(self.params, s, block.height).run());
            }
            Stage::Liquidation => {
                let (want, ledger) = self.pass.take().unwrap();
                assert_eq!(fx, want, "liquidation pass");
                ledger.check(s);
                self.pending(s);
                self.liquidated(&fx);
                for a in 0..self.accounts {
                    let m = s.margin(a);
                    assert!(
                        m.meets_maintenance() || self.deferred.contains(&a),
                        "account {a} below maintenance without a reason: {m:?}"
                    );
                }
            }
        }
    }

    fn inputs(&mut self, s: &State, new: &[OutcomeRecord], block: &InputBlock) {
        assert_eq!(new.len(), block.inputs.len(), "one outcome per input");
        let mut ok = 0;
        for (r, input) in new.iter().zip(&block.inputs) {
            let accepted = r.status == Status::Accepted;
            ok += u64::from(accepted);
            if let Input::Oracle(o) = input
                && let Some(reference) = self.oracles.get_mut(&o.market)
            {
                let want = reference.quote(o.oracle, o.price_ticks, o.publish_time_ns, block.time_ns);
                assert_eq!(accepted, want, "{o:?}");
            }
        }
        self.count("inputs", new.len() as u64);
        self.count("inputs accepted", ok);
        for (&m, o) in &mut self.oracles {
            let book = s.book(m).unwrap();
            o.end_block(block.time_ns, book.best_bid(), book.best_ask());
        }
    }

    fn marks(&mut self, s: &State) {
        for (&m, o) in &self.oracles {
            assert_eq!(
                (s.index(m), s.mark(m), s.is_stale(m)),
                (o.index, o.mark, o.stale),
                "market {m}"
            );
        }
        self.resting.clear();
        for a in 0..self.accounts {
            self.resting
                .extend(s.triggers_of(a).into_iter().map(|(id, t)| ((a, id), t)));
        }
        self.reached.retain(|k| self.resting.contains_key(k));
        for (&k, t) in &self.resting {
            if !s.is_stale(t.market) && order(t) <= rank(t.direction, s.mark(t.market).unwrap()) {
                self.reached.insert(k);
            }
        }
    }

    fn triggers(&mut self, s: &State, fx: &[Effect]) {
        let mut due: BTreeMap<TriggerBook, Vec<(i64, u32, u64)>> = BTreeMap::new();
        for k in &self.reached {
            let t = &self.resting[k];
            if !s.is_stale(t.market) {
                due.entry((t.market, t.direction))
                    .or_default()
                    .push((order(t), k.0, k.1));
            }
        }
        let mut ran: BTreeMap<TriggerBook, Vec<(i64, u32, u64)>> = BTreeMap::new();
        for e in fx {
            if let Effect::TriggerFired { account, trigger, .. } = *e {
                let t = &self.resting[&(account, trigger)];
                ran.entry((t.market, t.direction))
                    .or_default()
                    .push((order(t), account, trigger));
            }
        }
        let all: usize = due.values().map(Vec::len).sum();
        let n: usize = ran.values().map(Vec::len).sum();
        let room = SCHEDULED_CAP as usize - self.twap_children;
        assert_eq!(n, all.min(room), "triggers run");
        for (book, rows) in &ran {
            let want = due.get_mut(book).expect("fired before the mark reached it");
            want.sort_unstable();
            assert_eq!(rows[..], want[..rows.len()], "order in {book:?}");
        }
        self.count("triggers fired", n as u64);
        self.count("blocks with triggers held back", u64::from(all > room));
    }

    fn pending(&self, s: &State) {
        for (&m, model) in &self.funding {
            for a in 0..self.accounts {
                assert_eq!(
                    s.pending_funding(a, m),
                    model.rounded(a),
                    "pending, account {a}, market {m}"
                );
            }
        }
    }

    fn liquidated(&mut self, fx: &[Effect]) {
        self.deferred.clear();
        for e in fx {
            match *e {
                Effect::Liquidation { .. } => self.count("closing orders", 1),
                Effect::Adl { .. } => self.count("deleveragings", 1),
                Effect::CollateralSeized { .. } => self.count("collateral takeovers", 1),
                Effect::InsurancePayout { .. } => self.count("insurance payouts", 1),
                Effect::Cancelled { order, .. } if self.queued.contains(&order) => {
                    self.count("queued orders cancelled by liquidation", 1);
                }
                Effect::TwapEnded { .. } => self.count("TWAPs ended by liquidation", 1),
                Effect::LiquidationDeferred { account, reason } => {
                    self.deferred.insert(account);
                    if reason == Deferral::Cap {
                        self.count("liquidations held back by the cap", 1);
                    }
                }
                _ => {}
            }
        }
    }
}

fn blinding() -> Blinding {
    Blinding::new([8; 32])
}

/// Runs a workload through every check; returns what it exercised.
fn run(cfg: &PerpsConfig) -> Stats {
    let w = generate_perps(cfg).unwrap();
    let params = liquidation_ref::Params {
        settlement: 0,
        perps: (cfg.spots..cfg.markets())
            .map(|m| (m, (market_config(cfg, m), risk())))
            .collect(),
        spots: (0..cfg.spots).map(|m| (m, market_config(cfg, m))).collect(),
        collateral: (0..cfg.spots).map(|m| (cfg.base_asset(m), (m, HAIRCUT_BPS))).collect(),
        cap: LIQUIDATION_CAP,
    };
    let caps = vec![
        AdminAction::LiquidationCap(LIQUIDATION_CAP),
        AdminAction::ScheduledCap(SCHEDULED_CAP),
    ];
    let mut s = State::new();
    let mut committer: Committer = Committer::new(blinding());
    let mut supply: BTreeMap<u16, i128> = BTreeMap::new();
    let mut checks = Checks::new(cfg, &params);
    let mut log = Vec::new();
    for block in Blocks::new(&w, 200, caps) {
        checks.seen = 0;
        let out = s
            .apply_observed(&block, |stage, s, records| checks.stage(stage, s, records, &block))
            .unwrap();
        for e in out.outcomes.iter().flat_map(|o| &o.effects) {
            if let Effect::Deposited { asset, amount, .. } = *e {
                *supply.entry(asset).or_default() += amount as i128;
            }
        }
        s.audit(&supply);
        let root = committer.commit(block.height, &out.changes).state_root;
        log.push((block, out, root));
    }

    // However the walks are split, and however small the batches ADL's
    // queues are sorted in, the outputs are the same.
    for (threads, adl_batch) in [(1, 1), (2, 3), (3, 1), (7, 64)] {
        let mut split = State::new();
        split.force_walks(threads, adl_batch);
        for (block, out, _) in &log {
            assert_eq!(
                &split.apply(block).unwrap(),
                out,
                "{threads} threads, batches of {adl_batch}, height {}",
                block.height
            );
        }
    }

    let mut fresh = State::new();
    let mut image = Image::new();
    for (i, (block, out, root)) in log.iter().enumerate() {
        assert_eq!(&fresh.apply(block).unwrap(), out, "replay, height {}", block.height);
        image.apply(block.height, &out.changes);
        if block.height % 5 == 2 {
            let r = restore(blinding(), &image.to_state_image(), root, 2).unwrap();
            let (mut state, mut c) = (r.state, r.committer);
            for (block, out, root) in log[i + 1..].iter().take(5) {
                assert_eq!(
                    &state.apply(block).unwrap(),
                    out,
                    "after a restore, height {}",
                    block.height
                );
                assert_eq!(c.commit(block.height, &out.changes).state_root, *root);
            }
        }
    }
    checks.stats
}

fn small(profile: PerpsProfile) -> PerpsConfig {
    let mut c = PerpsConfig::new(profile, 7);
    (c.duration_ms, c.rate_per_sec, c.perps, c.accounts) = (4_000, 1_500, 4, 300);
    (c.params.cluster, c.params.twaps) = (c.params.cluster.min(300), c.params.twaps.min(200));
    // Thin books, so liquidations run out of them.
    c.params.maker_lots = 20_000;
    c
}

/// What each profile is for: it must do at least this much of it, or the
/// gates it passes prove little.
fn exercises(profile: PerpsProfile) -> &'static [(&'static str, u64)] {
    match profile {
        PerpsProfile::Realistic | PerpsProfile::MarkStorm | PerpsProfile::ManyPositions => &[("TWAP children", 50)],
        PerpsProfile::PriceShock => &[("closing orders", 10), ("deleveragings", 10), ("triggers fired", 10)],
        PerpsProfile::CorrelatedShock => &[
            ("closing orders", 25),
            ("deleveragings", 10),
            ("collateral takeovers", 5),
            ("liquidations held back by the cap", 1),
        ],
        // A tick on each of 4 perps at the start, and again at the event.
        PerpsProfile::FundingTick => &[("funding ticks", 8)],
        PerpsProfile::TriggerCluster => &[("triggers fired", 200), ("blocks with triggers held back", 2)],
        PerpsProfile::TwapHeavy => &[("TWAP children", 400)],
        PerpsProfile::PerfectStorm => &[
            ("triggers fired", 200),
            ("blocks with triggers held back", 2),
            ("TWAP children", 400),
            ("TWAPs ended by liquidation", 5),
            ("funding ticks", 8),
            ("closing orders", 25),
            ("deleveragings", 10),
            ("collateral takeovers", 5),
            ("insurance payouts", 1),
            ("liquidations held back by the cap", 1),
        ],
    }
}

#[test]
fn every_profile_passes_every_gate() {
    for profile in PerpsProfile::ALL {
        let stats = run(&small(profile));
        println!("{profile}: {stats:?}");
        let n = |k| stats.get(k).copied().unwrap_or(0);
        assert!(
            n("inputs accepted") * 10 > n("inputs") * 7,
            "{profile}: most inputs should be accepted"
        );
        for &(k, least) in exercises(profile) {
            assert!(n(k) >= least, "{profile}: {k}: {} of at least {least}", n(k));
        }
    }
}

/// With a speed bump on every perp: takers, fired triggers and TWAP
/// children wait, and liquidation cancels what its accounts have waiting.
#[test]
fn the_worst_profile_passes_every_gate_behind_a_speed_bump() {
    let mut c = small(PerpsProfile::PerfectStorm);
    c.params.speed_bump = 2;
    let stats = run(&c);
    println!("perfect-storm, 2-block speed bump: {stats:?}");
    for (k, least) in [
        ("queued orders cancelled by liquidation", 5),
        ("closing orders", 25),
        ("triggers fired", 200),
    ] {
        let n = stats.get(k).copied().unwrap_or(0);
        assert!(n >= least, "{k}: {n} of at least {least}");
    }
}
