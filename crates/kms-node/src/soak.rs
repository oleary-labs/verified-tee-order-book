//! The simulation soak: random scenarios, each checked for safety, the
//! announcement chain, liveness within the fault budget, and releases to
//! TDs. `examples/soak.rs` runs thousands of seeds in parallel; any failure
//! reproduces exactly from its seed.
//!
//! **Liveness rule.** Epoch e must get a key when the faulty members (one
//! each, whatever their behaviour) plus the honest members unavailable
//! during its DKG window number at most f = (n-1)/3. An honest member is
//! unavailable if it was down at any point from the window's snapshot to its
//! ready deadline, counting a restart as down until its re-key has had time
//! to land; one restarted with a refused ticket or an unapproved image never
//! comes back. Beyond the budget, only safety is required.
//!
//! The simulation's `LateRound1` behaviour is left out: it costs two members
//! of budget by design (the step 1 finding), which the ordered round-1 log
//! is meant to fix.

use std::collections::BTreeSet;

use crate::msg::{Epoch, NodeId};
use crate::node::{Params, epoch_of, epoch_start};
use rand_core::RngCore;

use crate::rng::SeededRng;
use crate::sim::{Behaviour, Config, Crash, Emergency, Report, Restart, Stall, TdRelease, TdTicketKind};

/// What a run demanded and got.
#[derive(Clone, Debug, Default)]
pub struct Stats {
    pub epochs: u64,
    /// Epochs within the fault budget: they had to get a key.
    pub required: u64,
    pub ready: u64,
    pub releases_required: u64,
    pub releases_ok: u64,
    pub messages: u64,
}

fn pick<T: Copy>(rng: &mut SeededRng, xs: &[T]) -> T {
    xs[(rng.next_u64() % xs.len() as u64) as usize]
}

fn below(rng: &mut SeededRng, n: u64) -> u64 {
    if n == 0 { 0 } else { rng.next_u64() % n }
}

/// A random scenario for `seed`.
pub fn scenario(seed: u64) -> Config {
    let mut rng = SeededRng::new(&[b"soak".as_slice(), &seed.to_le_bytes()].concat());
    let n = pick(&mut rng, &[4u32, 4, 5, 7, 7, 10, 13, 16]);
    let f = (n - 1) / 3;
    let epochs = 8 + below(&mut rng, 10);
    let mut cfg = Config::new(n, 1_000_000 + seed, epochs);
    // A DKG window that fits f + 2 attempts (the deployment rule): the
    // proportional 20 s epochs fit four, enough up to n = 7.
    let need = u64::from(f + 2);
    if cfg.params.attempts_that_fit() < need || below(&mut rng, 3) == 0 {
        // windowed() spends 5/12 of the window between DKG start and the
        // link deadline.
        let window = (need * 3 * 400 * 12).div_ceil(5) + 2_000;
        cfg.params = Params::windowed((2 * window).max(30_000), 400, window);
    }
    assert!(cfg.params.attempts_that_fit() >= need);
    cfg.params.retention_ms = 1_000 * cfg.params.epoch_ms;
    cfg.delay_ms = (1, 20 + below(&mut rng, 130));
    let len = cfg.params.epoch_ms;
    let end = (epochs + 1) * len;

    // Faulty members: up to f, each with a random behaviour.
    let mut faulty = BTreeSet::new();
    for _ in 0..below(&mut rng, u64::from(f) + 1) {
        let node = below(&mut rng, u64::from(n)) as NodeId;
        if !faulty.insert(node) {
            continue;
        }
        let other = below(&mut rng, u64::from(n)) as NodeId;
        let b = match below(&mut rng, 7) {
            0 => Behaviour::Silent,
            1 => Behaviour::BadShareTo(vec![other]),
            2 => Behaviour::BadShareRevealed(vec![other]),
            3 => Behaviour::WithholdFrom(vec![other]),
            4 => Behaviour::Equivocate,
            5 => Behaviour::FalseComplaint(other),
            _ => Behaviour::WrongLink,
        };
        cfg.behaviours.insert(node, b);
    }

    // Crashes of honest members, most of them restarting.
    for _ in 0..below(&mut rng, 5) {
        let node = below(&mut rng, u64::from(n)) as NodeId;
        if faulty.contains(&node) || cfg.crashes.iter().any(|c| c.node == node) {
            continue;
        }
        let at = (len / 2 + below(&mut rng, end - len)) / 20 * 20;
        let restart = (below(&mut rng, 10) != 0).then(|| (at + 200 + below(&mut rng, 15_000)) / 20 * 20);
        let how = match below(&mut rng, 20) {
            0 => Restart::WrongImage,
            1 => Restart::BadTicket,
            2 => Restart::WrongRotation,
            3..=7 => Restart::Upgrade,
            _ => Restart::Rekey,
        };
        cfg.crashes.push(Crash { node, at, restart, how });
    }

    // Starved processes: an honest node's timers stop for a while (it still
    // receives messages).
    for _ in 0..below(&mut rng, 3) {
        let node = below(&mut rng, u64::from(n)) as NodeId;
        if faulty.contains(&node) {
            continue;
        }
        let from = (len / 2 + below(&mut rng, end - len)) / 20 * 20;
        cfg.stalls.push(Stall {
            node,
            from,
            until: from + 100 + below(&mut rng, 4_000),
        });
    }

    // Sometimes an emergency epoch, with a lead of at least the DKG window.
    if below(&mut rng, 5) == 0 {
        let at = (len + below(&mut rng, end - 3 * len)) / 20 * 20;
        let lead = (cfg.params.snapshot_lead + 1_000 + below(&mut rng, 4_000)) / 20 * 20;
        cfg.emergencies.push(Emergency { at, lead });
    }

    // TDs asking for keys now and then, one with a ticket from no one, and
    // one a host configured with another committee.
    for _ in 0..3 + below(&mut rng, 4) {
        let at = (len + below(&mut rng, end - len)) / 20 * 20;
        cfg.td_releases.push(TdRelease {
            at,
            ticket: TdTicketKind::Listed,
        });
    }
    cfg.td_releases.push(TdRelease {
        at: (len + below(&mut rng, end - len)) / 20 * 20,
        ticket: TdTicketKind::Unlisted,
    });
    cfg.td_releases.push(TdRelease {
        at: (len + below(&mut rng, end - len)) / 20 * 20,
        ticket: TdTicketKind::OtherRoots,
    });
    cfg
}

/// When `c`'s node is out: from its crash until its re-key has had time to
/// land, or for good.
fn down(cfg: &Config, c: &Crash) -> (u64, u64) {
    let back = match (c.restart, c.how) {
        (Some(t), Restart::Rekey | Restart::Upgrade) => t + cfg.block_ms + 2_000,
        _ => u64::MAX,
    };
    (c.at, back)
}

/// Checks a run against everything it must satisfy.
pub fn evaluate(cfg: &Config, r: &Report) -> Result<Stats, String> {
    crate::check::safety(cfg, r)?;
    let chain = crate::check::chain(r)?;
    let p = &cfg.params;
    let n = cfg.n;
    let f = (n - 1) / 3;
    let faulty = cfg.behaviours.values().filter(|b| **b != Behaviour::Honest).count() as u32;
    let mut s = Stats {
        epochs: cfg.epochs,
        messages: r.messages,
        ..Stats::default()
    };
    for e in 1..=cfg.epochs {
        let start = epoch_start(&r.anchors, p.epoch_ms, e);
        let (snap, ready_by) = (
            start.saturating_sub(p.snapshot_lead),
            start.saturating_sub(p.ready_lead),
        );
        let unavailable = cfg
            .crashes
            .iter()
            .filter(|c| cfg.honest(c.node))
            .filter(|c| {
                let (from, to) = down(cfg, c);
                from <= ready_by && to > snap
            })
            .map(|c| c.node)
            // A stall during the window can cost a member its place.
            .chain(
                cfg.stalls
                    .iter()
                    .filter(|x| cfg.honest(x.node) && x.from <= ready_by && x.until > snap)
                    .map(|x| x.node),
            )
            .collect::<BTreeSet<_>>()
            .len() as u32;
        let generation = r.anchors.iter().filter(|a| a.epoch <= e).count() as u64;
        let ok = chain.best(e).is_some_and(|a| a.generation == generation);
        if faulty + unavailable <= f {
            s.required += 1;
            if !ok {
                return Err(format!(
                    "epoch {e}: no key, with {faulty} faulty and {unavailable} unavailable (f = {f})"
                ));
            }
        }
        s.ready += u64::from(ok);
    }
    for o in &r.releases {
        if o.ticket != TdTicketKind::Listed {
            if !o.epochs.is_empty() {
                return Err(format!("release at {}: a bad ticket got keys {:?}", o.at, o.epochs));
            }
            continue;
        }
        let x = o;
        let cur = epoch_of(&r.anchors, p.epoch_ms, x.at);
        let Some(a) = chain.best(cur).filter(|_| cur > 0) else {
            continue;
        };
        // Holders that kept their share: not crashed since the DKG.
        let snap = epoch_start(&r.anchors, p.epoch_ms, cur).saturating_sub(p.snapshot_lead);
        let live = a
            .holders
            .iter()
            .filter(|h| {
                *cfg.behaviour(**h) != Behaviour::Silent
                    && !cfg
                        .crashes
                        .iter()
                        .any(|c| c.node == **h && c.at <= x.at && down(cfg, c).1 > snap)
                    && !cfg
                        .stalls
                        .iter()
                        .any(|s| s.node == **h && s.from <= x.at && x.at < s.until)
            })
            .count();
        // Only when the TD learns this epoch's announcement in time.
        if live >= a.threshold as usize && x.at >= epoch_start(&r.anchors, p.epoch_ms, cur) + 1_000 {
            s.releases_required += 1;
            if !o.epochs.contains(&(cur, true)) {
                return Err(format!(
                    "release at {}: epoch {cur} not released with {live} live holders (t = {}): {o:?}",
                    x.at, a.threshold
                ));
            }
            s.releases_ok += 1;
        }
    }
    Ok(s)
}

/// Runs and checks one seed.
pub fn run(seed: u64) -> Result<Stats, Box<(Config, String)>> {
    let cfg = scenario(seed);
    let r = crate::sim::run(&cfg);
    evaluate(&cfg, &r).map_err(|e| Box::new((cfg, e)))
}

/// The epochs a scenario simulates, for planning a run.
pub fn epochs_of(seed: u64) -> Epoch {
    scenario(seed).epochs
}
