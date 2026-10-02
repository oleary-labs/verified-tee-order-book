use std::collections::{BTreeMap, BTreeSet};

use adapter::{ALWAYS_EXPIRED, EnvelopeFault, NO_EXPIRY, UNKNOWN_MARKET, adapt, genesis};
use types::order::{OrderBody, OrderId};
use types::tx::Tx;
use types::{decode, encode};
use workload::{Fault, Profile, WorkloadConfig, generate};

fn cfg(profile: Profile) -> WorkloadConfig {
    WorkloadConfig {
        profile,
        seed: 42,
        duration_ns: 2_000_000_000,
        rate_per_sec: 5_000,
        markets: 8,
        accounts: 200,
    }
}

const GOLDEN: &str = "7856f14f22e99f050737a1886abe2a047cf04e8ad7c50da76281d5259af95221";

/// The adapted stream is part of the shared corpus: it must be stable.
#[test]
fn adapted_stream_is_deterministic_and_golden() {
    let w = generate(&cfg(Profile::Adversarial)).unwrap();
    let a = adapt(&w).unwrap();
    assert_eq!(a, adapt(&w).unwrap());
    assert_eq!(a.len(), w.entries.len());
    // Plain SHA-256, so the digest doesn't depend on the protocol hash.
    let digest = workload::log::hex(&workload::log::sha256(&borsh::to_vec(&a).unwrap()));
    assert_eq!(digest, GOLDEN, "adapter output changed; update GOLDEN if intended");
}

#[test]
fn every_profile_adapts() {
    for p in Profile::ALL {
        let w = generate(&cfg(p)).unwrap();
        let a = adapt(&w).unwrap_or_else(|e| panic!("{p}: {e}"));
        for x in &a {
            // Every adapted order fits the per-order plaintext.
            let so = types::order::SignedOrder {
                order: x.order,
                sig: [0; 64],
            };
            assert!(encode(&so).len() <= types::envelope::SIGNED_ORDER_SIZE);
        }
    }
}

#[test]
fn valid_orders_have_unique_nonces_and_cancels_hit_earlier_places() {
    let w = generate(&cfg(Profile::Mixed)).unwrap();
    let a = adapt(&w).unwrap();
    let mut seen: BTreeSet<(u32, u64)> = BTreeSet::new();
    let mut places: BTreeMap<(u32, u64), usize> = BTreeMap::new();
    for (i, x) in a.iter().enumerate() {
        let o = x.order;
        assert!(o.nonce >= 1);
        assert!(seen.insert((o.account, o.nonce)), "nonce reused at {i}");
        assert_eq!(o.expiry_height, NO_EXPIRY);
        match o.body {
            OrderBody::Place { .. } => {
                places.insert((o.account, o.nonce), i);
            }
            OrderBody::Cancel {
                target: OrderId::Nonce(n),
            } => {
                assert!(
                    places.get(&(o.account, n)).is_some_and(|&j| j < i),
                    "cancel at {i} targets no earlier place"
                );
            }
            _ => {}
        }
    }
}

#[test]
fn faults_are_realized_in_fields_or_carried_forward() {
    let w = generate(&cfg(Profile::Adversarial)).unwrap();
    let a = adapt(&w).unwrap();
    let mut kinds = BTreeSet::new();
    for (e, x) in w.entries.iter().zip(&a) {
        match e.fault {
            Fault::None => assert_eq!(x.envelope, EnvelopeFault::None),
            Fault::Expired => assert_eq!(x.order.expiry_height, ALWAYS_EXPIRED),
            Fault::UnknownMarket => match x.order.body {
                OrderBody::Place { market, .. } | OrderBody::CancelAll { market } => assert_eq!(market, UNKNOWN_MARKET),
                OrderBody::Cancel { target } => assert_eq!(target, OrderId::Nonce(0)),
            },
            Fault::StaleNonce => {
                let earlier = a[..x.index as usize]
                    .iter()
                    .any(|y| y.order.account == x.order.account && y.order.nonce == x.order.nonce);
                assert!(earlier || x.order.nonce == 0, "stale nonce must be used or zero");
            }
            Fault::ReplayOf { entry } => {
                assert_eq!(x.order, a[entry as usize].order);
                // A copy of a corrupt envelope is equally corrupt.
                let inherited = matches!(
                    a[entry as usize].envelope,
                    EnvelopeFault::BadSignature | EnvelopeFault::Undecryptable | EnvelopeFault::WrongEpoch
                );
                let want = if inherited {
                    a[entry as usize].envelope
                } else {
                    EnvelopeFault::Replay { of: entry }
                };
                assert_eq!(x.envelope, want);
            }
            Fault::BadSignature => assert_eq!(x.envelope, EnvelopeFault::BadSignature),
            Fault::Undecryptable => assert_eq!(x.envelope, EnvelopeFault::Undecryptable),
            Fault::WrongEpoch => assert_eq!(x.envelope, EnvelopeFault::WrongEpoch),
        }
        kinds.insert(format!("{:?}", std::mem::discriminant(&e.fault)));
    }
    assert_eq!(kinds.len(), 8);
}

#[test]
fn genesis_is_canonical_and_complete() {
    let w = generate(&cfg(Profile::Mixed)).unwrap();
    let txs = genesis(&w);
    for t in &txs {
        assert_eq!(&decode::<Tx>(&encode(t)).unwrap(), t);
    }
    let regs = txs.iter().filter(|t| matches!(t, Tx::RegisterAccount(_))).count();
    assert_eq!(regs, w.header.genesis.accounts.len());
    let deposits = txs.iter().filter(|t| matches!(t, Tx::Deposit(_))).count();
    let balances: usize = w.header.genesis.accounts.iter().map(|a| a.balances.len()).sum();
    assert_eq!(deposits, balances);
}
