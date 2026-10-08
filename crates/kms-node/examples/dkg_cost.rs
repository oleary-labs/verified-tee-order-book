//! What one node's share of a DKG costs as the set grows: `cargo run
//! --release -p kms-node --example dkg_cost`. Times one node's part1, part2
//! (dealing n-1 shares) and part3 (checking n-1 shares, deriving the key),
//! and the bytes it sends (round-1 package to everyone, one share each).

use std::collections::BTreeMap;
use std::time::Instant;

use frost::keys::dkg;
use frost_p256 as frost;
use kms_node::node::{identifier, threshold};
use kms_node::rng::SeededRng;

fn main() {
    println!("   n    t   part1 ms  part2 ms  part3 ms   round-1 B  sent per node KB");
    for n in [4u32, 7, 10, 16, 31, 64, 100] {
        let t = threshold(n as usize);
        let mut rng = SeededRng::new(&n.to_le_bytes());
        let mut secrets = BTreeMap::new();
        let mut r1 = BTreeMap::new();
        let mut part1 = 0.0;
        for i in 0..n {
            let s = Instant::now();
            let (sec, pkg) = dkg::part1(identifier(i), n as u16, t, &mut rng).unwrap();
            part1 += s.elapsed().as_secs_f64();
            secrets.insert(i, sec);
            r1.insert(i, pkg);
        }
        // Everyone's part2 (needed for node 0's inputs); time node 0's.
        let mut r2_to_0 = BTreeMap::new();
        let mut node0_r2 = None;
        let mut part2_0 = 0.0;
        let r1_len = r1[&0].serialize().unwrap().len();
        let mut share_len = 0;
        for i in 0..n {
            let others: BTreeMap<_, _> = r1
                .iter()
                .filter(|(j, _)| **j != i)
                .map(|(j, p)| (identifier(*j), p.clone()))
                .collect();
            let s = Instant::now();
            let (sec2, out) = dkg::part2(secrets.remove(&i).unwrap(), &others).unwrap();
            if i == 0 {
                part2_0 = s.elapsed().as_secs_f64();
                node0_r2 = Some(sec2);
            }
            if let Some(p) = out.get(&identifier(0)) {
                share_len = p.serialize().unwrap().len();
                r2_to_0.insert(identifier(i), p.clone());
            }
        }
        let others0: BTreeMap<_, _> = r1
            .iter()
            .filter(|(j, _)| **j != 0)
            .map(|(j, p)| (identifier(*j), p.clone()))
            .collect();
        let s = Instant::now();
        dkg::part3(node0_r2.as_ref().unwrap(), &others0, &r2_to_0).unwrap();
        let part3 = s.elapsed().as_secs_f64();
        let sent = (r1_len * (n as usize - 1) + share_len * (n as usize - 1)) as f64 / 1e3;
        println!(
            "{n:>4} {t:>4} {:>9.2} {:>9.2} {:>9.2} {r1_len:>11} {sent:>17.1}",
            part1 / f64::from(n) * 1e3,
            part2_0 * 1e3,
            part3 * 1e3
        );
    }
}
