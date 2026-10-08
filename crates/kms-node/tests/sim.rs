//! KMS gates, in simulation. Step 1: every epoch gets a key that t honest
//! holders' shares reconstruct, all honest nodes agree on one announcement,
//! and faulty nodes are excluded or tolerated, under crashes, restarts and
//! adversarial behaviour. Step 2: a restarted node recovers its identity
//! key from its peers, only with its operator's ticket and an approved
//! attestation, despite bad or refusing holders up to the threshold.

use std::collections::{BTreeMap, BTreeSet};

use frost_p256 as frost;
use kms_node::msg::{Epoch, NodeId};
use kms_node::node::{Outcome, threshold};
use kms_node::sim::{self, Behaviour, Config, Crash, Report, Restart};

const E: u64 = 20_000; // epoch length in the simulation

fn config(n: u32, seed: u64, epochs: Epoch) -> Config {
    let mut c = Config::new(n, seed, epochs);
    // Keep shares after their epoch, so the checks can reconstruct them.
    c.params.retention_ms = 100 * E;
    c
}

/// Safety, for every epoch: honest nodes that consider it ready agree on
/// one announcement; and its holders' shares, taken t at a time in several
/// different subsets, reconstruct one secret whose public key is the
/// announced group key. Returns, per ready epoch, the holders.
fn check_safety(cfg: &Config, r: &Report) -> BTreeMap<Epoch, BTreeSet<NodeId>> {
    let mut holders_by_epoch = BTreeMap::new();
    let epochs: BTreeSet<Epoch> = r.outcomes.values().flat_map(|o| o.keys().copied()).collect();
    for e in epochs {
        let mut hashes = BTreeSet::new();
        let mut shares = Vec::new();
        let mut announcements = Vec::new();
        for (id, outs) in &r.outcomes {
            if !cfg.honest(*id) {
                continue;
            }
            if let Some(Outcome::Ready {
                hash,
                share,
                announcement,
            }) = outs.get(&e)
            {
                hashes.insert(*hash);
                if let Some(s) = share {
                    shares.push(s.as_ref().clone());
                }
                if let Some(a) = announcement {
                    announcements.push(a.as_ref().clone());
                }
            }
        }
        assert!(hashes.len() <= 1, "epoch {e}: honest nodes disagree: {hashes:02x?}");
        let Some(a) = announcements.first() else { continue };
        assert!(announcements.iter().all(|x| x == a), "epoch {e}: announcements differ");
        let t = a.threshold as usize;
        assert_eq!(t, threshold(a.members.len()) as usize);
        if shares.len() >= t {
            let key = |subset: &[frost::keys::KeyPackage]| {
                let sk = frost::keys::reconstruct(subset).expect("reconstruct");
                frost::VerifyingKey::from(&sk).serialize().expect("serialize")
            };
            let first = key(&shares[..t]);
            let last = key(&shares[shares.len() - t..]);
            assert_eq!(first, last, "epoch {e}: subsets reconstruct different keys");
            assert_eq!(
                first, a.group_key,
                "epoch {e}: reconstructed key isn't the announced one"
            );
            // Fewer than t shares give some other key.
            if t > 1 {
                let partial = frost::keys::KeyPackage::new(
                    *shares[0].identifier(),
                    *shares[0].signing_share(),
                    *shares[0].verifying_share(),
                    *shares[0].verifying_key(),
                    1,
                );
                let lone = frost::keys::reconstruct(&[partial]).expect("one share, threshold 1");
                assert_ne!(
                    frost::VerifyingKey::from(&lone).serialize().expect("serialize"),
                    a.group_key
                );
            }
        }
        holders_by_epoch.insert(e, a.holders.iter().copied().collect());
    }
    holders_by_epoch
}

/// Liveness: every honest node that ran through the DKG (alive at its
/// start and not restarted during it) is ready, as a holder.
fn check_ready(cfg: &Config, r: &Report, epochs: std::ops::RangeInclusive<Epoch>, skip: &[(NodeId, Epoch)]) {
    for (id, outs) in &r.outcomes {
        if !cfg.honest(*id) {
            continue;
        }
        for e in epochs.clone() {
            if skip.contains(&(*id, e)) {
                continue;
            }
            match outs.get(&e) {
                Some(Outcome::Ready { share: Some(_), .. }) => {}
                other => panic!(
                    "node {id}, epoch {e}: expected ready as a holder, got {other:?}\n{}",
                    r.log.join("\n")
                ),
            }
        }
    }
}

#[test]
fn every_epoch_gets_a_key_with_all_members_holding_shares() {
    for n in [4, 7, 10] {
        let cfg = config(n, 1, 3);
        let r = sim::run(&cfg);
        check_ready(&cfg, &r, 1..=3, &[]);
        let holders = check_safety(&cfg, &r);
        for e in 1..=3 {
            assert_eq!(holders[&e].len(), n as usize, "n={n} epoch {e}");
        }
        println!(
            "n={n}: {} messages, {:.1} MB over 3 epochs",
            r.messages,
            r.bytes as f64 / 1e6
        );
    }
}

#[test]
fn a_faulty_member_is_excluded_or_tolerated() {
    let n = 7;
    let cases: Vec<(Behaviour, bool)> = vec![
        // (behaviour of node 3, whether node 3 should still hold a share)
        (Behaviour::Silent, false),
        (Behaviour::BadShareTo(vec![0, 2]), false),
        (Behaviour::BadShareRevealed(vec![0, 2]), true),
        (Behaviour::WithholdFrom(vec![1]), false),
        (Behaviour::Equivocate, false),
        (Behaviour::FalseComplaint(2), true),
        (Behaviour::WrongPost, true),
    ];
    for (b, holds) in cases {
        let mut cfg = config(n, 7, 2);
        cfg.behaviours.insert(3, b.clone());
        let r = sim::run(&cfg);
        check_ready(&cfg, &r, 1..=2, &[]);
        let holders = check_safety(&cfg, &r);
        for e in 1..=2 {
            assert_eq!(
                holders[&e].contains(&3),
                holds,
                "{b:?}, epoch {e}: holders {:?}",
                holders[&e]
            );
            // Honest nodes are never excluded, even the one falsely accused.
            for id in (0..n).filter(|i| *i != 3) {
                assert!(holders[&e].contains(&id), "{b:?}: honest node {id} excluded");
            }
        }
    }
}

#[test]
fn two_faulty_members_of_seven() {
    let mut cfg = config(7, 11, 2);
    cfg.behaviours.insert(1, Behaviour::WithholdFrom(vec![4]));
    cfg.behaviours.insert(5, Behaviour::Equivocate);
    let r = sim::run(&cfg);
    check_ready(&cfg, &r, 1..=2, &[]);
    let holders = check_safety(&cfg, &r);
    assert_eq!(holders[&1], [0, 2, 3, 4, 6].into_iter().collect::<BTreeSet<_>>());
}

#[test]
fn crashes_before_and_during_the_dkg() {
    // Node 2 crashes before epoch 1's snapshot and comes back in epoch 1;
    // node 5 crashes during epoch 1's DKG round 2 (after round 1) for good.
    let mut cfg = config(7, 3, 3);
    let attempt0 = cfg.params.dkg_at;
    cfg.crashes = vec![
        Crash {
            node: 2,
            at: 1_000,
            restart: Some(E + 1_000),
            how: Restart::Recover,
        },
        Crash {
            node: 5,
            at: attempt0 + cfg.params.round_ms + 100,
            restart: None,
            how: Restart::Recover,
        },
    ];
    let r = sim::run(&cfg);
    let holders = check_safety(&cfg, &r);
    // Epoch 1: node 2 missed it entirely; node 5 dealt round 1 then died,
    // so a rerun excludes it.
    assert!(
        !holders[&1].contains(&2) && !holders[&1].contains(&5),
        "{:?}",
        holders[&1]
    );
    // Epoch 2 onward: node 2 is back as a holder; node 5 is gone.
    assert!(holders[&2].contains(&2) && !holders[&2].contains(&5));
    check_ready(&cfg, &r, 2..=3, &[]);
}

#[test]
fn a_restart_mid_dkg_observes_then_rejoins() {
    let mut cfg = config(4, 5, 3);
    // Node 1 restarts in the middle of epoch 1's DKG (which runs in epoch 0).
    let mid = cfg.params.dkg_at + cfg.params.round_ms;
    cfg.crashes = vec![Crash {
        node: 1,
        at: mid,
        restart: Some(mid + 200),
        how: Restart::Recover,
    }];
    let r = sim::run(&cfg);
    let holders = check_safety(&cfg, &r);
    assert!(!holders[&1].contains(&1));
    // The restarted node still learns epoch 1 is ready (from the posts),
    // without a share; it holds one from epoch 2.
    assert!(matches!(
        r.outcomes[&1].get(&1),
        Some(Outcome::Ready { share: None, .. })
    ));
    assert!(holders[&2].contains(&1));
    check_ready(&cfg, &r, 2..=3, &[]);
}

#[test]
fn too_few_members_extend_then_fail() {
    // n = 4, t = 3. Epoch 1 succeeds; then two nodes go down for good
    // before epoch 2's snapshot: epoch 2 extends epoch 1's key, and epoch 3
    // has none.
    let mut cfg = config(4, 9, 3);
    cfg.crashes = vec![
        Crash {
            node: 0,
            at: E + 1_000,
            restart: None,
            how: Restart::Recover,
        },
        Crash {
            node: 1,
            at: E + 1_000,
            restart: None,
            how: Restart::Recover,
        },
    ];
    let r = sim::run(&cfg);
    check_safety(&cfg, &r);
    for id in [2, 3] {
        assert!(matches!(r.outcomes[&id][&1], Outcome::Ready { .. }));
        assert!(
            matches!(r.outcomes[&id][&2], Outcome::Extended { from: 1 }),
            "{:?}",
            r.outcomes[&id][&2]
        );
        assert!(matches!(r.outcomes[&id][&3], Outcome::Failed));
    }
}

#[test]
fn shares_are_erased_when_their_epoch_ends() {
    let mut cfg = config(4, 13, 3);
    cfg.params.retention_ms = 0;
    let r = sim::run(&cfg);
    for outs in r.outcomes.values() {
        // Epochs 1 and 2 have ended; epoch 3 is current at the end.
        for e in [1, 2] {
            assert!(matches!(outs[&e], Outcome::Ready { share: None, .. }), "epoch {e}");
        }
        assert!(matches!(outs[&3], Outcome::Ready { share: Some(_), .. }));
    }
}

/// Random faults (at most f of n, each one of the behaviours the protocol
/// should handle), random network delays: always safe, always live.
#[test]
fn random_faults_within_the_bound() {
    let behaviours = |pick: u64, n: u32| match pick % 7 {
        0 => Behaviour::Silent,
        1 => Behaviour::BadShareTo(vec![(pick as u32 / 7) % n]),
        2 => Behaviour::BadShareRevealed(vec![(pick as u32 / 7) % n]),
        3 => Behaviour::WithholdFrom(vec![(pick as u32 / 7) % n]),
        4 => Behaviour::Equivocate,
        5 => Behaviour::FalseComplaint((pick as u32 / 7) % n),
        _ => Behaviour::WrongPost,
    };
    let mut runs = 0;
    for seed in 0..40u64 {
        let n = [4u32, 7, 10][(seed % 3) as usize];
        let f = (n - 1) / 3;
        let mut cfg = config(n, 1000 + seed, 2);
        cfg.delay_ms = (1, 30 + seed * 3);
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        for k in 0..f {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let node = ((x >> 33) as u32 + k) % n;
            cfg.behaviours.insert(node, behaviours(x >> 7, n));
        }
        let r = sim::run(&cfg);
        check_safety(&cfg, &r);
        check_ready(&cfg, &r, 1..=2, &[]);
        runs += 1;
    }
    assert_eq!(runs, 40);
}

/// Outside the timing assumption: a member sends its round-1 package to
/// one honest node only, just before the deadline. That node's view
/// diverges, so it is excluded along with the attacker. One such attacker
/// in seven leaves exactly t: still live. Two leave fewer than t: the epoch
/// may fail, but safety holds. (Agreeing on the round-1 set through an
/// ordered log, rather than a deadline, would remove this; see the step 1
/// results.)
#[test]
fn adversarial_timing_never_breaks_safety() {
    for seed in 0..8u64 {
        let attacker = (seed % 7) as u32;
        let victim = (attacker + 1) % 7;
        let mut cfg = config(7, 2000 + seed, 2);
        cfg.behaviours.insert(attacker, Behaviour::LateRound1);
        let r = sim::run(&cfg);
        let holders = check_safety(&cfg, &r);
        for e in 1..=2 {
            assert!(!holders[&e].contains(&attacker) && !holders[&e].contains(&victim));
            assert_eq!(holders[&e].len(), 5);
        }
        let skip: Vec<(NodeId, Epoch)> = (1..=2).map(|e| (victim, e)).collect();
        check_ready(&cfg, &r, 1..=2, &skip);

        let mut two = config(7, 3000 + seed, 2);
        two.behaviours.insert(attacker, Behaviour::LateRound1);
        two.behaviours.insert((attacker + 3) % 7, Behaviour::LateRound1);
        check_safety(&two, &sim::run(&two));
    }
}

// Step 2: the identity key, escrowed with peers. Every restart comes back
// without its identity and must recover it from them.

/// When node `id` recovered its identity, from the log.
fn recovered_at(r: &Report, id: NodeId) -> Option<u64> {
    let needle = format!(": node {id}: recovered identity");
    r.log
        .iter()
        .find(|l| l.contains(&needle))
        .and_then(|l| l.split(':').next())
        .and_then(|t| t.parse().ok())
}

fn restart(node: NodeId, at: u64, back: u64, how: Restart) -> Crash {
    Crash {
        node,
        at,
        restart: Some(back),
        how,
    }
}

#[test]
fn a_restart_recovers_its_identity_from_peers() {
    let mut cfg = config(7, 21, 3);
    cfg.crashes = vec![restart(2, E + 3_000, E + 4_000, Restart::Recover)];
    let r = sim::run(&cfg);
    let at = recovered_at(&r, 2).expect("recovered");
    assert!(at < E + 4_000 + 1_000, "recovered at {at}");
    println!("recovered {} ms after the restart", at - (E + 4_000));
    assert_eq!(r.identities[&2].as_ref(), Some(&r.addresses[&2]));
    // With its recovered key it holds a share and posts (the registry
    // checks the ECDSA signature against the registered address).
    let holders = check_safety(&cfg, &r);
    assert!(holders[&3].contains(&2));
    assert!(r.posts[&3].contains_key(&2));
    check_ready(&cfg, &r, 3..=3, &[]);
}

#[test]
fn an_unauthorized_restart_never_recovers() {
    for how in [Restart::BadTicket, Restart::ExpiredTicket, Restart::WrongImage] {
        let mut cfg = config(7, 22, 3);
        cfg.crashes = vec![restart(2, E + 3_000, E + 4_000, how)];
        let r = sim::run(&cfg);
        assert_eq!(recovered_at(&r, 2), None, "{how:?}");
        assert_eq!(r.identities[&2], None, "{how:?}");
        let why = if how == Restart::WrongImage {
            "attestation refused"
        } else {
            "bad ticket"
        };
        assert!(r.log.iter().any(|l| l.contains(why)), "{how:?}");
        // The others carry on without it.
        let holders = check_safety(&cfg, &r);
        assert!(!holders[&3].contains(&2));
        check_ready(&cfg, &r, 1..=3, &[(2, 1), (2, 2), (2, 3)]);
    }
}

#[test]
fn bad_or_refusing_holders_are_outvoted_up_to_the_threshold() {
    // n = 7: node 2's identity is split 5-of-6 among the others.
    let cases: Vec<(Vec<(NodeId, Behaviour)>, bool)> = vec![
        (vec![(4, Behaviour::BadEscrow)], true),
        (vec![(4, Behaviour::RefuseEscrow)], true),
        (vec![(4, Behaviour::BadEscrow), (5, Behaviour::RefuseEscrow)], false),
        (vec![(4, Behaviour::BadEscrow), (5, Behaviour::BadEscrow)], false),
    ];
    for (faulty, recovers) in cases {
        let mut cfg = config(7, 23, 2);
        cfg.behaviours.extend(faulty.iter().cloned());
        cfg.crashes = vec![restart(2, E + 3_000, E + 4_000, Restart::Recover)];
        let r = sim::run(&cfg);
        assert_eq!(recovered_at(&r, 2).is_some(), recovers, "{faulty:?}");
        if recovers {
            assert_eq!(r.identities[&2].as_ref(), Some(&r.addresses[&2]));
        } else {
            assert_eq!(r.identities[&2], None);
        }
        check_safety(&cfg, &r);
    }
}

#[test]
fn held_shares_survive_a_holders_restart_on_its_disk() {
    // n = 4: each identity is split 3-of-3, so node 2 needs node 1's share.
    // Node 1 restarts, then node 2, in the same epoch (before any resend).
    for (how, recovers) in [(Restart::Recover, true), (Restart::WipedDisk, false)] {
        let mut cfg = config(4, 24, 2);
        cfg.crashes = vec![
            restart(1, E + 3_000, E + 3_500, how),
            restart(2, E + 6_000, E + 7_000, Restart::Recover),
        ];
        let r = sim::run(&cfg);
        assert!(recovered_at(&r, 1).is_some(), "{how:?}");
        // With its disk gone, node 1 can't return node 2's share, and only
        // node 2 (now without its key) could re-split it.
        assert_eq!(recovered_at(&r, 2).is_some(), recovers, "{how:?}");
        check_safety(&cfg, &r);
    }
}
