//! Gates, in simulation. Chunk 6: availability, durability, forced
//! inclusion, offline proposers, receipts, equivocation, crash recovery and
//! degraded mode. Chunk 7: replica restarts from snapshots (including
//! corrupt ones), divergence detection, serving-role failover. And many
//! seeded runs with random faults.

use std::collections::{BTreeMap, BTreeSet};

use detrand::Rng;
use notary::SEQUENCER;
use sim::corpus::corpus;
use sim::{Config, Faults, MS, Report, run};
use td_node::Halt;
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

/// Every TD signed the same commitment at every height any two of them
/// signed, every TD reached every height decided at least a second before
/// the run ended, none halted, and clients were only ever answered by a
/// caught-up replica.
fn tds_agree(r: &Report, label: &str) {
    let settled = r.decided_at.iter().filter(|t| **t + 1_000 * MS <= r.end_ns).count() as u64;
    if r.td_heads.iter().any(|h| *h < settled) {
        for line in r.td_rejections.iter().take(8) {
            println!("{label}: {line}");
        }
    }
    assert!(
        r.td_halts.iter().all(Option::is_none),
        "{label}: a TD halted: {:?}",
        r.td_halts
    );
    let mut agreed = BTreeMap::new();
    for (j, signed) in r.td_commitments.iter().enumerate() {
        for (h, d) in signed {
            let first = *agreed.entry(*h).or_insert(*d);
            assert_eq!(first, *d, "{label}: TD {j} diverged at height {h}");
        }
    }
    for (j, head) in r.td_heads.iter().enumerate() {
        assert!(
            *head >= settled,
            "{label}: TD {j} reached {head} of {settled} settled heights"
        );
    }
    // Blocks in flight are fine; missing a block decided a second ago (a
    // replica restored from a stale snapshot answering early) is not.
    assert_eq!(r.max_served_stale, 0, "{label}: answered with a stale state");
    assert!(r.queries_ok > 0, "{label}: no query was answered");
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
    assert_eq!(a.td_commitments, b.td_commitments);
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
/// it missed from peers, and a TD restarted from scratch (every snapshot is
/// corrupt) replays to the tip using only notaries and the archive.
#[test]
fn durability() {
    let cfg = Config {
        retention_blocks: 6,
        faults: Faults {
            notary_down: vec![(3, 200 * MS, 2_000 * MS)],
            td_down: vec![(1, 900 * MS, 2_600 * MS)],
            corrupt_snapshot_ppm: 1_000_000,
            ..Faults::default()
        },
        ..Config::default()
    };
    let buffer_ms = cfg.sequencer_buffer as u64 * cfg.batch_interval_ns / MS;
    assert!(1_800 > buffer_ms, "the outage must outlast the sequencer's buffer");
    let r = run(cfg);
    basic(&r, "durability");
    assert!(
        r.restores.iter().all(|(_, h, skipped)| *h == 0 && *skipped > 0),
        "restarted from genesis after skipping corrupt snapshots: {:?}",
        r.restores
    );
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

/// Gate (chunk 7): a restarted replica resumes from the newest snapshot,
/// skipping corrupt ones, and catches up with the others.
#[test]
fn replicas_restart_from_snapshots() {
    for (ppm, label) in [(0, "clean"), (500_000, "half corrupt")] {
        let cfg = Config {
            faults: Faults {
                td_down: vec![
                    (1, 2_000 * MS, 2_400 * MS),
                    (2, 3_000 * MS, 3_900 * MS),
                    (1, 5_000 * MS, 5_100 * MS),
                ],
                corrupt_snapshot_ppm: ppm,
                ..Faults::default()
            },
            ..Config::default()
        };
        let r = run(cfg);
        basic(&r, label);
        assert_eq!(r.restores.len(), 3);
        assert!(r.restores.iter().all(|(_, h, _)| *h > 0), "{label}: {:?}", r.restores);
        if ppm > 0 {
            assert!(r.snapshots_corrupted > 0);
        }
        println!(
            "{label}: restores {:?}, {} snapshots written, {} corrupted",
            r.restores, r.snapshots_written, r.snapshots_corrupted
        );
    }
}

/// Gate (chunk 7): a nondeterminism bug in one replica is detected at the
/// first divergent height; every replica halts there and signs nothing more
/// than one block past it.
#[test]
fn divergence_halts_every_replica() {
    // Early: the corpus arrives in its first 1.5 s, so later blocks are empty.
    let at = 5;
    let cfg = Config {
        faults: Faults {
            diverge: Some((2, at)),
            drop_ppm: 20_000,
            ..Faults::default()
        },
        ..Config::default()
    };
    let r = run(cfg);
    assert!(r.heights > at + 10);
    for (j, halt) in r.td_halts.iter().enumerate() {
        assert_eq!(*halt, Some(Halt::Divergence { height: at }), "TD {j}");
        let last = r.td_commitments[j].keys().last().copied().unwrap_or(0);
        assert!(last <= at + 1, "TD {j} signed up to {last}");
    }
    // Before the bug, everyone agreed.
    let below = |j: usize| {
        r.td_commitments[j]
            .range(..at)
            .map(|(h, d)| (*h, *d))
            .collect::<Vec<_>>()
    };
    assert_eq!(below(0), below(2));
    assert_ne!(r.td_commitments[0][&at], r.td_commitments[2][&at]);
}

/// Gate (chunk 7): when the serving replica goes down, clients are served
/// by another caught-up replica after a query timeout and a reconnect.
#[test]
fn serving_role_fails_over() {
    let cfg = Config {
        faults: Faults {
            td_down: vec![(0, 2_000 * MS, 3_000 * MS), (1, 2_500 * MS, 4_000 * MS)],
            ..Faults::default()
        },
        ..Config::default()
    };
    let bound = cfg.query_timeout_ns + cfg.reconnect_ns + 2 * cfg.probe_interval_ns;
    let r = run(cfg);
    basic(&r, "failover");
    assert!(!r.serve_gaps.is_empty(), "the server went down");
    for g in &r.serve_gaps {
        assert!(*g <= bound, "client saw a {} ms gap", g / MS);
    }
    println!(
        "failover gaps: {:?} ms; {} queries answered, {} not",
        r.serve_gaps.iter().map(|g| g / MS).collect::<Vec<_>>(),
        r.queries_ok,
        r.queries_failed
    );
}

/// Gate (chunk 7): a replica restored from a stale snapshot doesn't answer
/// clients until it has caught up, even when it is the only one up.
#[test]
fn stale_replica_waits_before_serving() {
    let cfg = Config {
        snapshot_every: 8,
        faults: Faults {
            td_down: vec![
                (1, 500 * MS, u64::MAX),
                (2, 500 * MS, u64::MAX),
                (0, 4_000 * MS, 4_300 * MS),
            ],
            ..Faults::default()
        },
        ..Config::default()
    };
    let r = run(cfg);
    let (td, from, _) = r.restores[0];
    assert_eq!(td, 0);
    let behind_by = r.decided_at.iter().filter(|t| **t <= 4_300 * MS).count() as u64 - from;
    assert!(behind_by >= 3, "the snapshot was only {behind_by} blocks stale");
    assert_eq!(r.max_served_stale, 0, "answered {} blocks behind", r.max_served_lag);
    assert!(r.queries_ok > 0);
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
    for _ in 0..g.below(3) {
        let (a, b) = window(&mut g, 1_500);
        faults.td_down.push((g.below(3) as u16, a, b));
    }
    if g.below(3) == 0 {
        faults.corrupt_snapshot_ppm = g.below(600_000) as u32;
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
