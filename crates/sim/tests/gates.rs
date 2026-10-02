//! Gates (chunk 6), in simulation: availability, durability, forced
//! inclusion, offline proposers, receipts, equivocation, crash recovery,
//! degraded mode, and many seeded runs with random faults.

use std::collections::BTreeSet;

use detrand::Rng;
use notary::SEQUENCER;
use sim::corpus::corpus;
use sim::{Config, Faults, MS, Report, run};
use workload::Fault;

/// Transactions the system must finalize: everything except envelopes to an
/// unknown key epoch, which producers refuse at admission.
fn must_finalize(i: usize) -> bool {
    corpus().workload.entries[i].fault != Fault::WrongEpoch
}

fn unfinalized(r: &Report) -> Vec<usize> {
    (0..r.txs.len())
        .filter(|&i| must_finalize(i) && r.txs[i].finalized_at.is_none())
        .collect()
}

/// Every TD applied the same blocks with the same roots, reaching every
/// height decided at least a second before the run ended, and none halted.
fn tds_agree(r: &Report, label: &str) {
    let settled = r.decided_at.iter().filter(|t| **t + 1_000 * MS <= r.end_ns).count() as u64;
    if r.td_roots.iter().any(|x| (x.len() as u64) < settled) {
        for line in r.td_rejections.iter().take(8) {
            println!("{label}: {line}");
        }
    }
    assert!(r.td_halted.iter().all(|h| !h), "{label}: a TD halted");
    let first = &r.td_roots[0];
    for (j, roots) in r.td_roots.iter().enumerate() {
        let n = roots.len().min(first.len());
        assert_eq!(roots[..n], first[..n], "{label}: TD {j} diverged");
        assert!(
            roots.len() as u64 >= settled,
            "{label}: TD {j} applied {} of {settled} settled heights",
            roots.len()
        );
    }
}

fn basic(r: &Report, label: &str) {
    tds_agree(r, label);
    assert_eq!(
        r.unavailable_refs, 0,
        "{label}: a finalized block referenced unavailable data"
    );
    let missing = unfinalized(r);
    assert!(
        missing.is_empty(),
        "{label}: {} transactions never finalized: {:?}",
        missing.len(),
        &missing[..missing.len().min(10)]
    );
    for (i, m) in &r.notary_missing_recent {
        assert_eq!(*m, 0, "{label}: notary {i} is missing recent batches");
    }
}

fn pct(mut v: Vec<u64>, q: f64) -> f64 {
    v.sort_unstable();
    v[((v.len() - 1) as f64 * q) as usize] as f64 / 1e6
}

#[test]
fn no_faults() {
    let r = run(Config::default());
    basic(&r, "no faults");
    assert_eq!(r.failed_rounds, 0);
    // Every receipt names the exact position the transaction was finalized at.
    for t in r.txs.iter().filter(|t| t.receipt.is_some()) {
        let (h, idx) = t.receipt.as_ref().unwrap();
        assert_eq!(t.finalized_in, Some((h.body.id(), *idx)), "receipted position");
    }
    let rec: Vec<u64> = r
        .txs
        .iter()
        .filter_map(|t| t.receipt_at.map(|a| a - t.submitted_at))
        .collect();
    let fin: Vec<u64> = r
        .txs
        .iter()
        .filter_map(|t| t.finalized_at.map(|a| a - t.submitted_at))
        .collect();
    println!(
        "no faults: {} heights; submit->receipt p50 {:.1} ms p99 {:.1} ms; submit->final p50 {:.1} ms p99 {:.1} ms",
        r.heights,
        pct(rec.clone(), 0.5),
        pct(rec, 0.99),
        pct(fin.clone(), 0.5),
        pct(fin, 0.99)
    );
}

#[test]
fn runs_are_deterministic() {
    let cfg = Config {
        seed: 9,
        faults: Faults {
            drop_ppm: 50_000,
            ..Faults::default()
        },
        ..Config::default()
    };
    let (a, b) = (run(cfg.clone()), run(cfg));
    assert_eq!(a.td_roots, b.td_roots);
    assert_eq!(a.decided_at, b.decided_at);
}

/// Gate: a censoring sequencer and a proposer that omits notary batches each
/// fail to censor. Censored clients fall back to notaries, and their
/// transactions are finalized within f + 1 heights of being batched (plus
/// one for the height in progress).
#[test]
fn forced_inclusion() {
    let censored: BTreeSet<u32> = (0..10).collect();
    let cfg = Config {
        faults: Faults {
            censored: censored.clone(),
            faulty_proposers: BTreeSet::from([1]),
            ..Faults::default()
        },
        ..Config::default()
    };
    let r = run(cfg);
    basic(&r, "forced inclusion");
    let f = 1;
    let c = corpus();
    let mut checked = 0;
    for (i, t) in r.txs.iter().enumerate() {
        if !censored.contains(&c.accounts[i]) || !must_finalize(i) {
            continue;
        }
        assert!(t.via_notary, "censored tx {i} must have fallen back to a notary");
        let batched = t.notary_batched_height.expect("batched by a notary");
        let fin = t.finalized_height.expect("finalized");
        assert!(
            fin <= batched + f + 2,
            "tx {i}: batched at height {batched}, finalized at {fin}"
        );
        checked += 1;
    }
    assert!(
        checked > 30,
        "too few censored transactions to be meaningful: {checked}"
    );
}

/// Gate: a height whose proposer is offline completes within the propose
/// timeout plus one round.
#[test]
fn offline_proposer() {
    let cfg = Config {
        faults: Faults {
            notary_down: vec![(2, 300 * MS, 2_500 * MS)],
            ..Faults::default()
        },
        ..Config::default()
    };
    let p = cfg.propose_timeout_ns;
    let target = cfg.block_target_ns;
    let r = run(cfg);
    basic(&r, "offline proposer");
    assert!(
        r.failed_rounds > 0,
        "the offline proposer's heights must have timed out"
    );
    for (h, w) in r.decided_at.windows(2).enumerate() {
        if w[1] - w[0] > 600 * MS {
            println!(
                "height {}: gap {:.0} ms, decided in round {}",
                h + 2,
                (w[1] - w[0]) as f64 / 1e6,
                r.decided_round[h + 1]
            );
        }
    }
    let max_gap = r.decided_at.windows(2).map(|w| w[1] - w[0]).max().unwrap();
    assert!(
        max_gap <= target + p + 20 * MS,
        "max block gap {:.0} ms",
        max_gap as f64 / 1e6
    );
    println!(
        "offline proposer: {} failed rounds, max block gap {:.0} ms",
        r.failed_rounds,
        max_gap as f64 / 1e6
    );
}

/// Gate: a notary offline longer than the sequencer's buffer recovers what
/// it missed from peers, and a TD restarted from scratch replays to the tip
/// using only notaries and the archive.
#[test]
fn durability() {
    let cfg = Config {
        retention_blocks: 6,
        faults: Faults {
            notary_down: vec![(3, 200 * MS, 2_000 * MS)],
            td_down: vec![(1, 900 * MS, 2_600 * MS)],
            ..Faults::default()
        },
        ..Config::default()
    };
    let buffer_ms = cfg.sequencer_buffer as u64 * cfg.batch_interval_ns / MS;
    assert!(1_800 > buffer_ms, "the outage must outlast the sequencer's buffer");
    let r = run(cfg);
    basic(&r, "durability");
    assert!(
        r.notary_missing_recent.iter().any(|(i, _)| *i == 3),
        "notary 3 is back up"
    );
}

/// Gate: an equivocating sequencer is detected, every notary learns of it,
/// its later batches are never finalized, and clients still get through.
#[test]
fn equivocation_split_vote() {
    let cfg = Config {
        faults: Faults {
            equivocate_at: Some(5),
            ..Faults::default()
        },
        ..Config::default()
    };
    let r = run(cfg);
    basic(&r, "equivocation");
    assert_eq!(
        r.equivocation_known_to,
        (0..4).collect(),
        "every notary holds the evidence"
    );
    let late = r
        .refs
        .iter()
        .flatten()
        .filter(|x| x.producer == SEQUENCER && x.seq >= 5)
        .count();
    assert_eq!(late, 0, "no sequencer batch at or after the equivocation is finalized");
}

/// Gate: when the conflicting batch is the one finalized, clients holding
/// receipts for the other have verifiable evidence of the sequencer moving
/// their transaction.
#[test]
fn equivocation_contradicts_receipts() {
    let cfg = Config {
        faults: Faults {
            equivocate_at: Some(5),
            equivocate_split: Some(1),
            ..Faults::default()
        },
        ..Config::default()
    };
    let r = run(cfg);
    basic(&r, "equivocation, receipts");
    assert!(
        r.receipt_evidence > 0,
        "receipts contradicted by a finalized batch yield evidence"
    );
    assert_eq!(r.equivocation_known_to, (0..4).collect());
}

/// Gate: sequencer crashes lose no receipted transaction and never reuse a
/// sequence number.
#[test]
fn sequencer_crashes() {
    let cfg = Config {
        faults: Faults {
            sequencer_down: vec![(300 * MS, 450 * MS), (800 * MS, 1_100 * MS), (1_400 * MS, 1_450 * MS)],
            ..Faults::default()
        },
        ..Config::default()
    };
    let r = run(cfg);
    basic(&r, "sequencer crashes");
    for (seq, ids) in &r.sequencer_seqs {
        assert_eq!(ids.len(), 1, "sequence number {seq} was used for two batches");
    }
}

/// Gate: with the sequencer down for good, clients fall back to notaries
/// and blocks keep finalizing.
#[test]
fn degraded_mode() {
    let cfg = Config {
        faults: Faults {
            sequencer_down: vec![(200 * MS, u64::MAX)],
            ..Faults::default()
        },
        ..Config::default()
    };
    let r = run(cfg);
    basic(&r, "degraded");
    let via = r.txs.iter().filter(|t| t.via_notary).count();
    assert!(via > 300, "most transactions went through notaries: {via}");
}

fn runs() -> u64 {
    std::env::var("SIM_RUNS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(300)
}

/// Faults for one seeded run.
fn random_config(seed: u64) -> (Config, String) {
    let mut g = Rng::new(seed);
    let window = |g: &mut Rng, max: u64| {
        let a = g.range(100, 1_400) * MS;
        (a, a + g.range(50, max) * MS)
    };
    let mut faults = Faults {
        drop_ppm: g.below(80_000) as u32,
        ..Faults::default()
    };
    if g.below(2) == 0 {
        faults.sequencer_down.push(window(&mut g, 800));
    }
    if g.below(2) == 0 {
        let (a, b) = window(&mut g, 1_500);
        faults.notary_down.push((g.below(4) as u16, a, b));
    }
    if g.below(3) == 0 {
        let (a, b) = window(&mut g, 1_500);
        faults.td_down.push((g.below(2) as u16, a, b));
    }
    if g.below(3) == 0 {
        faults.faulty_proposers.insert(g.below(4) as u16);
    }
    if g.below(3) == 0 {
        faults.censored = (0..g.range(1, 10) as u32).collect();
    }
    let label = format!("seed {seed}: {faults:?}");
    (
        Config {
            seed,
            jitter_ns: g.range(1, 20) * MS,
            faults,
            ..Config::default()
        },
        label,
    )
}

/// Gate: across many seeded runs with drops, delays, crashes, censorship and
/// a faulty proposer, every TD applies the same blocks, nothing unavailable
/// is ever finalized, and every transaction gets through. Runs are spread
/// across cores; set `SIM_RUNS` for more (the plan's gate is 10,000).
#[test]
fn random_faults() {
    let n = runs();
    let threads = std::thread::available_parallelism().map_or(4, |t| t.get()) as u64;
    let totals: Vec<(u64, u64)> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..threads)
            .map(|k| {
                s.spawn(move || {
                    let (mut heights, mut failed) = (0, 0);
                    for seed in (k..n).step_by(threads as usize) {
                        let (cfg, label) = random_config(seed);
                        let r = run(cfg);
                        basic(&r, &label);
                        heights += r.heights;
                        failed += r.failed_rounds;
                    }
                    (heights, failed)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
            .collect()
    });
    let (h, f) = totals.iter().fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1));
    println!("{n} runs on {threads} threads: {h} heights, {f} failed rounds");
}
