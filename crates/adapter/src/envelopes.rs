//! Adapted workloads as real, encrypted transactions (chunk 5).
//!
//! Every entry becomes a per-order HPKE envelope signed by its account's
//! test key. Crypto faults are applied for real: a flipped signature bit, a
//! corrupted ciphertext, encryption to an epoch the TD doesn't hold, and
//! byte-identical replays. Envelopes use a deterministic RNG seeded by entry
//! index, so a corpus is reproducible.

use crypto::envelope::seal_order;
use crypto::rng::TestRng;
use types::order::SignedOrder;
use types::tx::Tx;
use workload::{Fault, Workload};

use crate::{Adapted, EnvelopeFault, TEST_CHAIN, account_keypair, epoch_secret, wrong_epoch_public};

pub fn build(w: &Workload, adapted: &[Adapted]) -> Vec<Tx> {
    let epoch = epoch_secret().public();
    let wrong = wrong_epoch_public();
    let mut txs: Vec<Tx> = Vec::with_capacity(adapted.len());
    for (i, a) in adapted.iter().enumerate() {
        if let Fault::ReplayOf { entry } = w.entries[i].fault {
            txs.push(txs[entry as usize].clone());
            continue;
        }
        let o = a.order;
        let mut sig = account_keypair(o.account).sign(&o.signing_message(&TEST_CHAIN));
        if a.envelope == EnvelopeFault::BadSignature {
            sig[7] ^= 0x10;
        }
        let to = if a.envelope == EnvelopeFault::WrongEpoch {
            &wrong
        } else {
            &epoch
        };
        let mut rng = TestRng::new(&(i as u64).to_le_bytes());
        let mut env = seal_order(&TEST_CHAIN, to, &SignedOrder { order: o, sig }, &mut rng);
        if a.envelope == EnvelopeFault::Undecryptable {
            env.ciphertext[40] ^= 0x01;
        }
        txs.push(Tx::Order(env));
    }
    txs
}
