//! Gates (chunk 3) over the shared corpus: invariants after every block,
//! the expected outcome for every injected fault, and replay determinism.

use std::time::Instant;

use adapter::inputs::{StateStage, genesis_supply};
use replay::blocks::{BlockRule, LogBlocks};
use replay::{first_divergence, run};
use state::{Code, Status};
use types::order::OrderBody;
use workload::log::{LogReader, encode_log};
use workload::{Fault, Profile, WorkloadConfig, generate};

const RULE: BlockRule = BlockRule {
    interval_ns: 500_000_000,
    max_entries: 60_000,
};

fn cfg(profile: Profile, secs: u64, rate: u64) -> WorkloadConfig {
    WorkloadConfig {
        profile,
        seed: 3,
        duration_ns: secs * 1_000_000_000,
        rate_per_sec: rate,
        markets: 4,
        accounts: 200,
    }
}

/// The fault that decides an entry's outcome: a replay of a corrupt
/// envelope fails the way the original did.
fn effective(entries: &[workload::Entry], i: usize) -> Fault {
    match entries[i].fault {
        Fault::ReplayOf { entry } => match effective(entries, entry as usize) {
            f @ (Fault::BadSignature | Fault::Undecryptable | Fault::WrongEpoch) => f,
            _ => entries[i].fault,
        },
        f => f,
    }
}

/// What the state machine must record for an entry, given its injected fault.
fn expected(fault: Fault, body: &OrderBody, got: Status) -> bool {
    match fault {
        // Valid orders can still be refused by the book: a cancel of an order
        // that already filled, or a post-only that would cross.
        Fault::None => matches!(got, Status::Accepted | Status::Rejected(Code::Book)),
        Fault::BadSignature => got == Status::Rejected(Code::Sig),
        Fault::Undecryptable => got == Status::Rejected(Code::Decrypt),
        Fault::WrongEpoch => got == Status::Rejected(Code::Context),
        Fault::ReplayOf { .. } | Fault::StaleNonce => got == Status::Rejected(Code::Nonce),
        Fault::Expired => got == Status::Rejected(Code::Expired),
        Fault::UnknownMarket => match body {
            OrderBody::Cancel { .. } => got == Status::Rejected(Code::Book),
            _ => got == Status::Rejected(Code::Context),
        },
    }
}

#[test]
fn every_profile_keeps_invariants_and_records_expected_outcomes() {
    for profile in Profile::ALL {
        let w = generate(&cfg(profile, 6, 3_000)).unwrap();
        let adapted = adapter::adapt(&w).unwrap();
        let supply = genesis_supply(&w).into_iter().map(|(a, n)| (a, n as i128)).collect();
        let mut stage = StateStage::new(&w).unwrap();
        stage.state.audit(&supply);
        let (bytes, _) = encode_log(&w);
        let mut highs = vec![0u64; w.header.genesis.accounts.len()];
        let (mut accepted, mut faults_checked) = (0usize, 0usize);
        for item in LogBlocks::new(LogReader::open(bytes.as_slice()).unwrap(), RULE) {
            let (h, block) = item.unwrap();
            let input = stage.input_block(h, &block);
            let out = stage.state.apply(&input).unwrap();
            stage.committer.commit(input.height, &out.changes);
            stage.state.audit(&supply);

            let records: Vec<_> = out.outcomes.iter().filter(|o| o.index != state::BLOCK_LEVEL).collect();
            assert_eq!(
                records.len(),
                block.entries.len(),
                "{profile} height {h}: one outcome per input"
            );
            for (r, e) in records.iter().zip(&block.entries) {
                let fault = effective(&w.entries, e.index as usize);
                let body = adapted[e.index as usize].order.body;
                assert!(
                    expected(fault, &body, r.status),
                    "{profile} entry {}: fault {fault:?} recorded as {:?}",
                    e.index,
                    r.status
                );
                faults_checked += usize::from(!fault.is_none());
                accepted += usize::from(r.status == Status::Accepted);
            }
            for (a, high) in highs.iter_mut().enumerate() {
                let now = stage.state.nonce_window(a as u32).unwrap().high;
                assert!(now >= *high, "{profile}: account {a}'s nonce went backwards");
                *high = now;
            }
        }
        assert!(
            accepted > w.entries.len() / 2,
            "{profile}: most entries should be accepted"
        );
        if profile == Profile::Adversarial {
            assert!(faults_checked > 1_000);
        }
    }
}

fn trace(bytes: &[u8]) -> (replay::Trace, f64) {
    let w = workload::log::decode_log(bytes).unwrap();
    let mut stage = StateStage::new(&w).unwrap();
    let reader = LogReader::open(bytes).unwrap();
    let source = reader.header_digest();
    let t = Instant::now();
    let tr = run(&mut stage, source, LogBlocks::new(reader, RULE));
    (tr, t.elapsed().as_secs_f64())
}

fn entries() -> u64 {
    std::env::var("STATE_REPLAY_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(70)
}

/// Gate: a ~1M-entry mixed workload replayed twice in one process gives
/// identical per-height digests, and its final digest is pinned. CI also
/// replays it across processes and across debug and release builds.
#[test]
fn million_entry_replay_is_deterministic() {
    let w = generate(&cfg(Profile::Mixed, entries(), 10_000)).unwrap();
    let (bytes, _) = encode_log(&w);
    let (a, ta) = trace(&bytes);
    let (b, _) = trace(&bytes);
    assert!(a.error.is_none());
    assert_eq!(first_divergence(&a, &b), None);
    let last = a.records.last().unwrap();
    let digest = workload::log::hex(&last.output);
    println!(
        "{} entries, {} heights, {ta:.2} s per replay ({:.0} entries/s with hashing); final digest {digest}",
        w.entries.len(),
        a.records.len(),
        w.entries.len() as f64 / ta
    );
    if entries() == 70 {
        assert_eq!(
            digest, GOLDEN,
            "state machine output changed; update GOLDEN if intended"
        );
    }
}

const GOLDEN: &str = "5dc57b66601131826e9d135d1166ecb7279d8f0e7f9408f0c3cd5a79e5ce40b5";
