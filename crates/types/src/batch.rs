//! Batches: signed, hash-chained groups of transactions from one producer.

use borsh::{BorshDeserialize, BorshSerialize};

use crate::canonical::{Canonical, Error};
use crate::hash::{Domain, Hash32, hash_value, signing_message};
use crate::merkle::{self, DATA};
use crate::tx::Tx;
use crate::{ChainId, ProducerId, Signature};

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BatchBody {
    pub producer: ProducerId,
    /// Contiguous per producer, starting at 1.
    pub seq: u64,
    /// `id()` of this producer's previous batch; zero for the first.
    pub prev: Hash32,
    pub data_root: Hash32,
    pub count: u32,
}

/// 142 bytes encoded. Blocks carry these instead of transactions.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BatchHeader {
    pub body: BatchBody,
    pub sig: Signature,
}

impl BatchBody {
    /// The batch's identity, used for chaining and for references.
    pub fn id(&self) -> Hash32 {
        hash_value(Domain::BatchHeader, self)
    }

    pub fn signing_message(&self, chain: &ChainId) -> Vec<u8> {
        signing_message(Domain::BatchHeader, chain, self)
    }
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Batch {
    pub header: BatchHeader,
    pub txs: Vec<Tx>,
}

pub fn data_root(txs: &[Tx]) -> Hash32 {
    let leaves: Vec<Hash32> = txs.iter().map(Tx::leaf_hash).collect();
    merkle::root(DATA, &leaves)
}

impl Batch {
    /// Checks that the data matches the header: count and `data_root`.
    pub fn check_data(&self) -> Result<(), Error> {
        if self.txs.len() != self.header.body.count as usize {
            return Err(Error::NonCanonical("batch count does not match its transactions"));
        }
        if data_root(&self.txs) != self.header.body.data_root {
            return Err(Error::NonCanonical("batch data does not match data_root"));
        }
        Ok(())
    }

    /// A receipt for the transaction at `index`. For many receipts, use
    /// [`Batch::receipts`], which builds the tree once.
    pub fn receipt(&self, index: u32) -> Receipt {
        let leaves: Vec<Hash32> = self.txs.iter().map(Tx::leaf_hash).collect();
        Receipt {
            header: self.header,
            index,
            path: merkle::proof(DATA, &leaves, index as usize),
        }
    }

    /// Receipts for every transaction, in order: O(n log n) in total.
    pub fn receipts(&self) -> Vec<Receipt> {
        let leaves: Vec<Hash32> = self.txs.iter().map(Tx::leaf_hash).collect();
        let levels = merkle::levels(DATA, &leaves);
        (0..self.txs.len())
            .map(|i| Receipt {
                header: self.header,
                index: i as u32,
                path: merkle::proof_from_levels(&levels, i),
            })
            .collect()
    }
}

impl Canonical for BatchHeader {}

impl Canonical for Batch {
    fn validate(&self) -> Result<(), Error> {
        self.txs.iter().try_for_each(Canonical::validate)
    }
}

/// Proof that a producer accepted a transaction at a position in a batch:
/// its signed header plus a Merkle path to `data_root`.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Receipt {
    pub header: BatchHeader,
    pub index: u32,
    pub path: Vec<Hash32>,
}

impl Receipt {
    /// Checks the inclusion proof. The producer signature is checked by the
    /// caller (chunk 5 crypto) against `header.body.signing_message`.
    pub fn proves(&self, tx: &Tx) -> bool {
        let b = &self.header.body;
        merkle::verify(
            DATA,
            &tx.leaf_hash(),
            self.index as usize,
            b.count as usize,
            &self.path,
            &b.data_root,
        )
    }
}

impl Canonical for Receipt {}
