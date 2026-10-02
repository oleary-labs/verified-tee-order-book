//! Certified chains for tests and benchmarks: a sequencer key signs and
//! chains batches, and a fixed notary set certifies blocks of them.

use std::collections::BTreeMap;

use crypto::sig::Keypair;
use types::batch::{Batch, BatchBody, BatchHeader, data_root};
use types::block::{BatchRef, Block, CommitCertificate, FinalizedBlock, Vote};
use types::hash::Hash32;
use types::system::NotaryInfo;
use types::tx::Tx;
use types::{ChainId, ProducerId};

use crate::{Config, Keys};

pub const SEQUENCER: ProducerId = 0;

pub fn sequencer_key() -> Keypair {
    Keypair::from_seed([0xa0; 32])
}

pub fn notary_keys(n: u8) -> Vec<Keypair> {
    (0..n).map(|i| Keypair::from_seed([0xb0 + i; 32])).collect()
}

pub fn config(chain: ChainId, notaries: u8, threads: usize) -> Config {
    Config {
        chain,
        genesis_notaries: notary_keys(notaries)
            .iter()
            .map(|k| NotaryInfo {
                pubkey: k.public(),
                power: 1,
            })
            .collect(),
        producer_keys: BTreeMap::from([(SEQUENCER, sequencer_key().public())]),
        threads,
    }
}

/// Keys for replica `i`: its own output key, shared KMS keys.
pub fn keys(i: u16, blinding: [u8; 32]) -> Keys {
    let mut seed = [0xc0; 32];
    seed[..2].copy_from_slice(&i.to_le_bytes());
    Keys {
        output: Keypair::from_seed(seed),
        blinding,
        snapshot: [0x77; 32],
        measurement: [0x4d; 48],
    }
}

pub struct Chain {
    pub blocks: Vec<FinalizedBlock>,
    pub batches: BTreeMap<Hash32, Batch>,
}

impl Chain {
    /// `txs` in order: `per_batch` transactions per batch, `batches_per_block`
    /// batches per block, certified by all `notaries`.
    pub fn build(chain: ChainId, notaries: u8, txs: &[Tx], per_batch: usize, batches_per_block: usize) -> Chain {
        let seq_key = sequencer_key();
        let nk = notary_keys(notaries);
        let infos: Vec<NotaryInfo> = nk
            .iter()
            .map(|k| NotaryInfo {
                pubkey: k.public(),
                power: 1,
            })
            .collect();
        let set_hash = types::system::NotarySetChange { notaries: infos }.set_hash();
        let mut batches = BTreeMap::new();
        let mut refs = Vec::new();
        let (mut seq, mut prev) = (0u64, [0u8; 32]);
        for chunk in txs.chunks(per_batch.max(1)) {
            seq += 1;
            let body = BatchBody {
                producer: SEQUENCER,
                seq,
                prev,
                data_root: data_root(chunk),
                count: chunk.len() as u32,
            };
            let header = BatchHeader {
                body,
                sig: seq_key.sign(&body.signing_message(&chain)),
            };
            prev = body.id();
            refs.push(BatchRef::of(&header));
            batches.insert(
                body.id(),
                Batch {
                    header,
                    txs: chunk.to_vec(),
                },
            );
        }
        let mut blocks: Vec<FinalizedBlock> = Vec::new();
        for (i, group) in refs.chunks(batches_per_block.max(1)).enumerate() {
            let height = i as u64 + 1;
            let block = Block {
                height,
                prev_hash: blocks.last().map_or([0; 32], |b| b.block.hash()),
                time_ns: height * 200_000_000,
                notary_set_hash: set_hash,
                batches: group.to_vec(),
            };
            blocks.push(certify(&chain, block, &nk));
        }
        Chain { blocks, batches }
    }

    pub fn batches_for(&self, fb: &FinalizedBlock) -> Vec<Option<&Batch>> {
        fb.block.batches.iter().map(|r| self.batches.get(&r.id)).collect()
    }
}

/// Signs `block` with every notary.
pub fn certify(chain: &ChainId, block: Block, keys: &[Keypair]) -> FinalizedBlock {
    let vote = Vote {
        height: block.height,
        round: 0,
        block_hash: block.hash(),
    };
    let msg = vote.signing_message(chain);
    FinalizedBlock {
        cert: CommitCertificate {
            height: block.height,
            round: 0,
            block_hash: block.hash(),
            sigs: keys.iter().enumerate().map(|(i, k)| (i as u16, k.sign(&msg))).collect(),
        },
        block,
    }
}
