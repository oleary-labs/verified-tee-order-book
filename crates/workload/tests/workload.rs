use workload::log::{LogReader, decode_log, encode_log, hex};
use workload::{Fault, Op, Profile, Role, WorkloadConfig, generate};

fn small(profile: Profile) -> WorkloadConfig {
    WorkloadConfig {
        profile,
        seed: 42,
        duration_ns: 2_000_000_000,
        rate_per_sec: 2_000,
        markets: 4,
        accounts: 40,
    }
}

/// Gate (chunk 0): the same seed and workload version produce byte-identical
/// logs on every machine. CI runs this on Linux x86_64 and macOS arm64 against
/// the same checked-in digests.
#[test]
fn golden_log_digests() {
    let mut mismatches = Vec::new();
    for (profile, want) in GOLDEN {
        let (_, d) = encode_log(&generate(&small(profile)).unwrap());
        let got = hex(&d.log);
        if got != want {
            mismatches.push(format!("(Profile::{profile:?}, \"{got}\"),"));
        }
    }
    assert!(
        mismatches.is_empty(),
        "golden digests changed. If the generator changed on purpose, bump GENERATOR_VERSION and update GOLDEN:\n{}",
        mismatches.join("\n")
    );
}

const GOLDEN: [(Profile, &str); 11] = [
    (
        Profile::MarketMaker,
        "603680f395a5b3712c2b4fe320574eb370182ed6d88dd095d1e1e5150e439133",
    ),
    (
        Profile::Taker,
        "95ea42c406ee977579c574544a5f2bbabf9ff4127a71fa23ce386ab67d88e095",
    ),
    (
        Profile::Mixed,
        "f34042dea457836491119abb1821dd70052b906361fe2485a61512bfd5be9fb6",
    ),
    (
        Profile::Burst,
        "af908cf35730f57f6f4ed2ebb07cd543390a11d8ed4043c79c386f0a0235a769",
    ),
    (
        Profile::SingleLevel,
        "42b6ca883e51ee44b42d4861f3fc35e281f5f5146eddba2ea8163dbb24847713",
    ),
    (
        Profile::DeepLevels,
        "b70c5e97d6cb32e445a96989391a33a7e8b9cb05327a86aa96866b60ab9789ce",
    ),
    (
        Profile::CancelAllStorm,
        "87bed41c9aac4087af152e4fc4ec1c288db6bda60e77bb0765b91598de1970b1",
    ),
    (
        Profile::Whale,
        "401fa40c30ccfb715ab0c0e751a2297b72230059612b55f277553bd21f7e4da8",
    ),
    (
        Profile::MaxBlocks,
        "f0cb81dacbda7722646305d094b5da456a79019f8a99ec544e30a82b598ace6c",
    ),
    (
        Profile::Adversarial,
        "a629d9b7a1f706a105511956d878247a1667460533c87db3614703749091909e",
    ),
    (
        Profile::PerpsMixed,
        "dac7e2638912659f3c57d29b367ca8ac60c847b4a4d62599c4195b27067e435f",
    ),
];

#[test]
fn generation_is_deterministic_and_seed_sensitive() {
    for profile in Profile::ALL {
        let a = generate(&small(profile)).unwrap();
        let b = generate(&small(profile)).unwrap();
        assert_eq!(a, b, "{profile}");
        let c = generate(&WorkloadConfig {
            seed: 43,
            ..small(profile)
        })
        .unwrap();
        assert_ne!(a.entries, c.entries, "{profile}");
    }
}

#[test]
fn log_round_trips() {
    for profile in Profile::ALL {
        let w = generate(&small(profile)).unwrap();
        let (bytes, digests) = encode_log(&w);
        assert_eq!(decode_log(&bytes).unwrap(), w, "{profile}");

        let mut r = LogReader::open(bytes.as_slice()).unwrap();
        let times = w.arrival_times();
        let mut i = 0;
        while let Some(e) = r.next_entry() {
            let e = e.unwrap();
            assert_eq!(e.index, i as u64);
            assert_eq!(e.t_ns, times[i]);
            assert_eq!(e.entry, w.entries[i]);
            i += 1;
        }
        assert_eq!(i, w.entries.len());
        assert_eq!(r.finish().unwrap(), digests);
    }
}

#[test]
fn corruption_is_detected() {
    let w = generate(&small(Profile::Mixed)).unwrap();
    let (bytes, _) = encode_log(&w);

    let mut trailer = bytes.clone();
    *trailer.last_mut().unwrap() ^= 1;
    assert!(decode_log(&trailer).unwrap_err().msg.contains("checksum"));

    let truncated = &bytes[..bytes.len() - 100];
    assert!(decode_log(truncated).is_err());

    let mut extra = bytes.clone();
    extra.push(0);
    assert!(decode_log(&extra).unwrap_err().msg.contains("trailing"));

    let mut magic = bytes.clone();
    magic[0] ^= 1;
    assert!(decode_log(&magic).unwrap_err().msg.contains("magic"));
}

#[test]
fn arrival_rate_matches_config() {
    let cfg = WorkloadConfig {
        rate_per_sec: 20_000,
        duration_ns: 5_000_000_000,
        ..small(Profile::Taker)
    };
    let w = generate(&cfg).unwrap();
    // Arrival times strictly increase between arrivals; a requote's second
    // entry shares its arrival's time.
    let arrivals = w.entries.iter().filter(|e| e.delta_ns > 0).count();
    let rate = arrivals as f64 / 5.0;
    assert!((rate / 20_000.0 - 1.0).abs() < 0.02, "rate {rate}");
    assert!(*w.arrival_times().last().unwrap() < cfg.duration_ns);
}

fn cfg(profile: Profile) -> WorkloadConfig {
    WorkloadConfig {
        rate_per_sec: 10_000,
        duration_ns: 3_000_000_000,
        accounts: 200,
        ..small(profile)
    }
}

#[test]
fn market_maker_profile_is_mostly_cancel_replace() {
    let s = generate(&cfg(Profile::MarketMaker)).unwrap().stats();
    // 95% of actions are cancel + place, so cancels are close to half of all entries.
    let cancel_share = s.cancels as f64 / s.entries as f64;
    assert!(cancel_share > 0.45, "cancel share {cancel_share}");
    assert_eq!(s.takes, 0);
}

#[test]
fn adversarial_profile_carries_every_fault_kind() {
    let w = generate(&cfg(Profile::Adversarial)).unwrap();
    let s = w.stats();
    let share = s.faults as f64 / s.entries as f64;
    assert!((0.09..0.11).contains(&share), "fault share {share}");
    let mut kinds = std::collections::HashSet::new();
    for (i, e) in w.entries.iter().enumerate() {
        kinds.insert(std::mem::discriminant(&e.fault));
        if let Fault::ReplayOf { entry } = e.fault {
            assert!((entry as usize) < i);
            let original = w.entries[entry as usize];
            assert_eq!((e.account, e.op), (original.account, original.op));
        }
    }
    assert_eq!(kinds.len(), 8, "None plus all seven fault kinds");
    assert_eq!(generate(&cfg(Profile::Mixed)).unwrap().stats().faults, 0);
}

#[test]
fn max_blocks_profile_arrives_in_clumps() {
    let s = generate(&cfg(Profile::MaxBlocks)).unwrap().stats();
    assert!(s.simultaneous as f64 / s.entries as f64 > 0.99);
}

#[test]
fn whale_profile_is_dominated_by_one_account() {
    let w = generate(&cfg(Profile::Whale)).unwrap();
    let whale = w
        .header
        .genesis
        .accounts
        .iter()
        .find(|a| a.role == Role::Whale)
        .unwrap()
        .id;
    let share = w.entries.iter().filter(|e| e.account == whale).count() as f64 / w.entries.len() as f64;
    assert!(share > 0.7, "whale share {share}");
}

#[test]
fn single_level_profile_uses_two_prices_per_market() {
    let w = generate(&cfg(Profile::SingleLevel)).unwrap();
    let mids: Vec<u64> = w.header.genesis.markets.iter().map(|m| m.initial_mid_ticks).collect();
    for e in &w.entries {
        if let Op::Place {
            market,
            price_ticks,
            kind: workload::PlaceKind::Limit | workload::PlaceKind::PostOnly,
            ..
        } = e.op
        {
            let mid = mids[market as usize];
            assert!(
                price_ticks == mid || price_ticks == mid + 1,
                "{price_ticks} vs mid {mid}"
            );
        }
    }
}

#[test]
fn burst_profile_is_denser_during_bursts() {
    let w = generate(&WorkloadConfig {
        duration_ns: 20_000_000_000,
        ..cfg(Profile::Burst)
    })
    .unwrap();
    let (mut inside, mut outside) = (0u64, 0u64);
    for t in w.arrival_times() {
        if t % 10_000_000_000 < 1_000_000_000 {
            inside += 1
        } else {
            outside += 1
        }
    }
    // Bursts are 1 s in 10 s at 10x: per-second density ratio is about 10.
    let ratio = (inside as f64 / 2.0) / (outside as f64 / 18.0);
    assert!((8.0..12.0).contains(&ratio), "density ratio {ratio}");
}

#[test]
fn cancel_all_storm_profile_has_cancel_all_bursts() {
    let s = generate(&cfg(Profile::CancelAllStorm)).unwrap().stats();
    let mixed = generate(&cfg(Profile::Mixed)).unwrap().stats();
    assert!(
        s.cancel_alls > 20 * mixed.cancel_alls.max(1),
        "{} vs {}",
        s.cancel_alls,
        mixed.cancel_alls
    );
}

#[test]
fn deep_levels_profile_has_large_resting_orders() {
    let w = generate(&cfg(Profile::DeepLevels)).unwrap();
    let large = w
        .entries
        .iter()
        .filter(|e| matches!(e.op, Op::Place { kind: workload::PlaceKind::Limit | workload::PlaceKind::PostOnly, qty_lots, .. } if qty_lots >= 1_000))
        .count();
    assert!(large as f64 / w.entries.len() as f64 > 0.5);
}

/// Stable-toolchain complement to the `workload_log` fuzz target: mutated
/// logs never panic the decoder, and any log it accepts is canonical.
#[test]
fn mutated_logs_never_panic_and_accepted_logs_are_canonical() {
    let (bytes, _) = encode_log(&generate(&small(Profile::Adversarial)).unwrap());
    let mut rng = detrand::Rng::new(5);
    let mut accepted = 0;
    for i in 0..3_000 {
        let mut m = bytes.clone();
        match i % 3 {
            0 => {
                for _ in 0..rng.range(1, 8) {
                    let bit = rng.below(m.len() as u64 * 8);
                    m[(bit / 8) as usize] ^= 1 << (bit % 8);
                }
            }
            1 => m.truncate(rng.below(m.len() as u64) as usize),
            _ => {
                let at = rng.below(m.len() as u64) as usize;
                let len = (rng.range(1, 64) as usize).min(m.len() - at);
                for b in &mut m[at..at + len] {
                    *b = rng.next_u64() as u8;
                }
            }
        }
        if let Ok(w) = decode_log(&m) {
            accepted += 1;
            assert_eq!(encode_log(&w).0, m, "accepted a non-canonical log");
        }
    }
    // The trailer checksum should reject essentially every mutation.
    assert!(accepted <= 3, "{accepted} mutated logs accepted");
}

/// Perps-mixed is Mixed's order flow on perp markets, so the two compare directly.
#[test]
fn perps_mixed_has_mixeds_entries() {
    let mixed = generate(&small(Profile::Mixed)).unwrap();
    let perps = generate(&small(Profile::PerpsMixed)).unwrap();
    assert_eq!(mixed.entries, perps.entries);
    assert_eq!(mixed.header.genesis, perps.header.genesis);
}
