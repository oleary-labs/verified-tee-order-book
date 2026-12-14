//! Gates for the perps generator (perps plan, P6): seeded, versioned, and
//! byte-identical on every machine.

use std::collections::BTreeMap;

use workload::log::hex;
use workload::perps::{PerpsConfig, PerpsOp, PerpsParams, PerpsProfile, PerpsWorkload, generate_perps};

fn small(profile: PerpsProfile) -> PerpsConfig {
    let mut c = PerpsConfig::new(profile, 42);
    (c.duration_ms, c.rate_per_sec, c.perps, c.accounts) = (3_000, 2_000, 4, 400);
    for n in [&mut c.params.cluster, &mut c.params.twaps] {
        *n = (*n).min(500);
    }
    c
}

#[test]
fn golden_perps_log_digests() {
    let mut got = Vec::new();
    for (profile, want) in GOLDEN {
        let digest = hex(&generate_perps(&small(profile)).unwrap().encode().1);
        if digest != want {
            got.push(format!("(PerpsProfile::{profile:?}, \"{digest}\"),"));
        }
    }
    assert!(
        got.is_empty(),
        "perps logs changed. If on purpose, bump PERPS_GENERATOR_VERSION and update GOLDEN:\n{}",
        got.join("\n")
    );
}

#[rustfmt::skip]
const GOLDEN: [(PerpsProfile, &str); 9] = [
    (PerpsProfile::Realistic, "9bf787484e14412e44b6ac9cbde468b96120e3541ffa7a4d3588e7b7e0fa765e"),
    (PerpsProfile::PriceShock, "4fbafa51a37dc7373a0961845a6c073d0f64679e68422fac6933b42b84be88a1"),
    (PerpsProfile::CorrelatedShock, "ad20a5b31a85b264d958b63071917bdee6172c13eade7d8fbc1b1f74dc0831eb"),
    (PerpsProfile::MarkStorm, "918ac99d9ffccc885825ec74b54776a94293736cbad7f4bfd9cca767efadab28"),
    (PerpsProfile::FundingTick, "135311cdf94fc33963a4a6535bd7587a870a117a9e1f3dc78a27db5908ed7dfa"),
    (PerpsProfile::ManyPositions, "5ddf463a5c69b447bc2b74ccfafb814bb39326c733f04fabf677e44c5010e841"),
    (PerpsProfile::TriggerCluster, "fb68f4802f39f71174bb31c9c53229e7a80648604df3ceb9d2776edd8c395eb0"),
    (PerpsProfile::TwapHeavy, "b5608fb24d3be55d3eb2f2535a84e9950dd7fcc4d6e4eb9f900a1f7419f91880"),
    (PerpsProfile::PerfectStorm, "26b4469e4c60e7d76feda3b3f7d1fe0f824de50cacbaaf11f81066480ec159e5"),
];

#[test]
fn logs_round_trip_and_any_flipped_bit_is_caught() {
    let w = generate_perps(&small(PerpsProfile::PerfectStorm)).unwrap();
    let (bytes, _) = w.encode();
    assert_eq!(PerpsWorkload::decode(&bytes).unwrap(), w);
    for at in [0, bytes.len() / 3, bytes.len() - 1] {
        let mut bad = bytes.clone();
        bad[at] ^= 4;
        assert!(PerpsWorkload::decode(&bad).is_err(), "byte {at}");
    }
    assert!(PerpsWorkload::decode(&bytes[..20]).is_err());
}

/// Each account's nonces count up from 1 without gaps; arrivals are in
/// order; and the event's orders share its instant.
#[test]
fn nonces_and_times_are_well_formed() {
    for profile in PerpsProfile::ALL {
        let w = generate_perps(&small(profile)).unwrap();
        let mut nonces: BTreeMap<u32, u64> = BTreeMap::new();
        for op in w.setup.iter().chain(w.entries.iter().map(|e| &e.op)) {
            let (account, nonce) = match *op {
                PerpsOp::Deposit { .. } | PerpsOp::Quote { .. } => continue,
                PerpsOp::Place { account, nonce, .. }
                | PerpsOp::Cancel { account, nonce, .. }
                | PerpsOp::CancelAll { account, nonce, .. }
                | PerpsOp::PlaceTrigger { account, nonce, .. }
                | PerpsOp::CancelTrigger { account, nonce, .. }
                | PerpsOp::PlaceTwap { account, nonce, .. } => (account, nonce),
            };
            let last = nonces.entry(account).or_default();
            *last += 1;
            assert_eq!(nonce, *last, "{profile}, account {account}");
        }
        assert!(w.entries.windows(2).all(|e| e[0].t_ns <= e[1].t_ns), "{profile}");
        let event = w.config.params.event_ms * 1_000_000;
        if w.config.params.burst_x > 0 {
            let at = w.entries.iter().filter(|e| e.t_ns == event).count();
            assert!(at >= 4_000, "{profile}: {at} entries at the event");
        }
    }
}

#[test]
fn a_profile_file_overrides_parameters_by_name() {
    let mut p = PerpsParams::default();
    p.apply_file("# a venue\n\nshock_bps = 2_500\nmakers=3 # fewer\n")
        .unwrap();
    assert_eq!((p.shock_bps, p.makers), (2_500, 3));
    let changed: Vec<_> = p
        .fields()
        .into_iter()
        .zip(PerpsParams::default().fields())
        .filter(|(a, b)| a != b)
        .map(|(a, _)| a.0)
        .collect();
    assert_eq!(changed, ["makers", "shock_bps"]);
    for (bad, why) in [
        ("makers", "line 1: expected name = value"),
        ("\nmaker = 3", "line 2: no parameter named \"maker\""),
        ("makers = -1", "isn't a whole number"),
    ] {
        assert!(p.apply_file(bad).unwrap_err().contains(why), "{bad:?}");
    }
    // Out of range is caught when generating.
    let mut c = small(PerpsProfile::Realistic);
    c.params.apply_file("quote_ms = 5000").unwrap();
    assert!(generate_perps(&c).is_err());
}
