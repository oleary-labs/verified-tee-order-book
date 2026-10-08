//! Cost of escrowing an identity key with n-1 peers, and of recovering it.
//!
//! `cargo run --release -p kms-node --example escrow_cost`

use std::collections::BTreeMap;
use std::time::Instant;

use kms_identity::ecdsa::EcdsaKey;
use kms_node::escrow;
use kms_node::rng::SeededRng;

fn main() {
    println!("| n | t | split (ms) | recover from n-1 (ms) | share (bytes) |");
    println!("| --- | --- | --- | --- | --- |");
    for n in [4u32, 10, 31, 64, 100] {
        let key = EcdsaKey::from_bytes(&[9; 32]).expect("valid");
        let holders: Vec<u32> = (1..n).collect();
        let t = escrow::threshold(n as usize);
        let mut rng = SeededRng::new(b"escrow cost");
        let start = Instant::now();
        let shares = escrow::split(&key, &holders, t, &mut rng);
        let split = start.elapsed();
        let all: BTreeMap<u32, Vec<u8>> = shares.clone();
        let start = Instant::now();
        let back = escrow::recover(&all, &key.address()).expect("recovers");
        let recover = start.elapsed();
        assert_eq!(back.to_bytes(), key.to_bytes());
        println!(
            "| {n} | {t} | {:.1} | {:.1} | {} |",
            split.as_secs_f64() * 1e3,
            recover.as_secs_f64() * 1e3,
            shares[&1].len()
        );
    }
}
