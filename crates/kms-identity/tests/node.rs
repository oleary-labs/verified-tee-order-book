//! The chain-as-counter rule: one-time leaves are never reused across
//! retries, crashes and restores from backup.

use kms_identity::lms::{self, LmsType, OtsType, PrivateKey};
use kms_identity::node::{NodeKey, START_MARGIN, SignError};

fn dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("kms-identity-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn key() -> PrivateKey {
    PrivateKey::generate(LmsType::H5, OtsType::W4, [1; 16], [2; 32], 4)
}

#[test]
fn leaves_advance_retries_reuse_and_gaps_are_allowed() {
    let d = dir("advance");
    let mut n = NodeKey::open(key(), &d.join("state.json")).unwrap();
    let pk = n.public_key();
    // Nothing on chain yet: leaf 0, then 1.
    let (q0, s0) = n.sign(b"epoch 1", None).unwrap();
    assert_eq!(q0, 0);
    assert_eq!(lms::verify(&pk, b"epoch 1", &s0), Some(0));
    let (q1, _) = n.sign(b"epoch 2", Some(0)).unwrap();
    assert_eq!(q1, 1);
    // A retry of the same message before it lands: same leaf, same bytes.
    let (q1b, s1b) = n.sign(b"epoch 2", Some(0)).unwrap();
    assert_eq!((q1b, s1b), n.sign(b"epoch 2", Some(0)).unwrap());
    assert_eq!(q1b, 1);
    // The transaction for epoch 2 never landed and the node signs something
    // else: a new leaf, leaving a gap at 1.
    let (q2, _) = n.sign(b"epoch 2, second try", Some(0)).unwrap();
    assert_eq!(q2, 2);
    // The chain has moved past a leaf the node retries: never reuse it.
    let (q3, _) = n.sign(b"epoch 2, second try", Some(2)).unwrap();
    assert_eq!(q3, 3);
}

#[test]
fn a_restore_from_backup_never_reuses_a_leaf_the_chain_has_seen() {
    let d = dir("restore");
    let state = d.join("state.json");
    let mut n = NodeKey::open(key(), &state).unwrap();
    n.sign(b"epoch 1", None).unwrap();
    std::fs::copy(&state, d.join("backup.json")).unwrap();
    // Three more epochs land on chain (leaves 1-3).
    for (e, last) in [(2u8, 0u64), (3, 1), (4, 2)] {
        let (q, _) = n.sign(&[e], Some(last)).unwrap();
        assert_eq!(q, last + 1);
    }
    // Restored from the old backup: its own state says leaf 0, the registry
    // says 3. It starts above the chain, plus the start margin.
    std::fs::copy(d.join("backup.json"), &state).unwrap();
    let mut n = NodeKey::open(key(), &state).unwrap();
    let (q, _) = n.sign(b"epoch 5", Some(3)).unwrap();
    assert_eq!(q, 4 + START_MARGIN);
}

#[test]
fn a_rollback_never_reuses_a_leaf_that_may_be_pending() {
    let d = dir("pending");
    let state = d.join("state.json");
    let mut n = NodeKey::open(key(), &state).unwrap();
    n.sign(b"epoch 1", None).unwrap();
    std::fs::copy(&state, d.join("backup.json")).unwrap();
    // Leaf 1 signs epoch 2 and is broadcast, but hasn't landed.
    let (q, _) = n.sign(b"epoch 2", Some(0)).unwrap();
    assert_eq!(q, 1);
    // The state is rolled back to the backup. Seeing the chain at leaf 0,
    // the node would sign a different message with leaf 1: a one-time key
    // used twice, while both are pending. The start margin moves it past.
    std::fs::copy(d.join("backup.json"), &state).unwrap();
    let mut n = NodeKey::open(key(), &state).unwrap();
    let (q, _) = n.sign(b"epoch 2, after the rollback", Some(0)).unwrap();
    assert_eq!(q, 1 + START_MARGIN);
    // The margin is spent once per start.
    assert_eq!(n.sign(b"epoch 3", Some(q)).unwrap().0, q + 1);
    // A plain restart (no rollback) also skips: the node can't tell.
    let mut n = NodeKey::open(key(), &state).unwrap();
    assert_eq!(n.sign(b"epoch 4", Some(q + 1)).unwrap().0, q + 2 + START_MARGIN);
}

#[test]
fn exhaustion_is_an_error_not_a_reuse() {
    let d = dir("exhaust");
    let mut n = NodeKey::open(key(), &d.join("state.json")).unwrap();
    let mut last = None;
    for i in 0..32u32 {
        let (q, _) = n.sign(&i.to_be_bytes(), last).unwrap();
        last = Some(q);
    }
    assert_eq!(n.remaining(last), 0);
    assert_eq!(n.sign(b"one more", last), Err(SignError::Exhausted));
}
