//! Domain-separated hashing with a swappable hash function.
//!
//! The protocol hash is [`ProtocolHash`]: SHA-256 by default, BLAKE3 with the
//! `blake3` feature. Everything that hashes goes through this module, so the
//! choice is one line. Both implementations are always compiled, so they can
//! be benchmarked against each other.

use std::io;
use std::sync::OnceLock;

use borsh::BorshSerialize;

use crate::ChainId;

pub type Hash32 = [u8; 32];

pub trait HashFunction: Default {
    const NAME: &'static str;

    /// A hasher already separated for `domain`. By default the domain is a
    /// length-prefixed tag written first; a hash with native domain
    /// separation (BLAKE3's keyed mode) overrides this.
    fn for_domain(domain: Domain) -> Self {
        let mut h = Self::default();
        let tag = domain.tag();
        h.update(&[tag.len() as u8]);
        h.update(tag);
        h
    }

    fn update(&mut self, data: &[u8]);
    fn finalize(self) -> Hash32;
}

#[derive(Default, Clone)]
pub struct Sha256(sha2::Sha256);

impl HashFunction for Sha256 {
    const NAME: &'static str = "sha256";

    fn update(&mut self, data: &[u8]) {
        sha2::Digest::update(&mut self.0, data);
    }

    fn finalize(self) -> Hash32 {
        sha2::Digest::finalize(self.0).into()
    }
}

#[derive(Default, Clone)]
pub struct Blake3(blake3::Hasher);

impl HashFunction for Blake3 {
    const NAME: &'static str = "blake3";

    /// BLAKE3's keyed mode, with a key derived once per domain from its tag.
    /// A prefixed tag would push a 64-byte Merkle node into a second
    /// compression block; a key keeps it at one.
    fn for_domain(domain: Domain) -> Self {
        static KEYS: OnceLock<Vec<[u8; 32]>> = OnceLock::new();
        let keys = KEYS.get_or_init(|| {
            Domain::ALL
                .iter()
                .map(|d| blake3::derive_key(std::str::from_utf8(d.tag()).expect("ASCII tag"), b""))
                .collect()
        });
        Blake3(blake3::Hasher::new_keyed(&keys[domain as usize]))
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn finalize(self) -> Hash32 {
        *self.0.finalize().as_bytes()
    }
}

#[cfg(not(feature = "blake3"))]
pub type ProtocolHash = Sha256;
#[cfg(feature = "blake3")]
pub type ProtocolHash = Blake3;

/// Every hash and every signed message starts with one of these tags, so a
/// value hashed or signed for one purpose can never be mistaken for another.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Domain {
    Order,
    ChannelOrder,
    AccountOp,
    RegisterAccount,
    RotateKey,
    Deposit,
    Admin,
    Oracle,
    BatchHeader,
    Block,
    Vote,
    Commitment,
    NotarySet,
    DataLeaf,
    DataNode,
    DataEmpty,
    OutcomeLeaf,
    OutcomeNode,
    OutcomeEmpty,
    PlaceholderKey,
    StateKey,
    StateBlind,
    StateValue,
    StateLeaf,
    StateNode,
    StateEmpty,
    StateRoot,
    /// What replicas compare to detect divergence.
    Agreement,
    MarketData,
    /// Session attestation and authentication (chunk 8).
    Attestation,
    /// The custody set's key schedule in state (chunk 13).
    KeySchedule,
}

impl Domain {
    pub const fn tag(self) -> &'static [u8] {
        match self {
            Domain::Order => b"vtob/v1/order",
            Domain::ChannelOrder => b"vtob/v1/channel-order",
            Domain::AccountOp => b"vtob/v1/account-op",
            Domain::RegisterAccount => b"vtob/v1/register-account",
            Domain::RotateKey => b"vtob/v1/rotate-key",
            Domain::Deposit => b"vtob/v1/deposit",
            Domain::Admin => b"vtob/v1/admin",
            Domain::Oracle => b"vtob/v1/oracle",
            Domain::BatchHeader => b"vtob/v1/batch-header",
            Domain::Block => b"vtob/v1/block",
            Domain::Vote => b"vtob/v1/vote",
            Domain::Commitment => b"vtob/v1/commitment",
            Domain::NotarySet => b"vtob/v1/notary-set",
            Domain::DataLeaf => b"vtob/v1/data-leaf",
            Domain::DataNode => b"vtob/v1/data-node",
            Domain::DataEmpty => b"vtob/v1/data-empty",
            Domain::OutcomeLeaf => b"vtob/v1/outcome-leaf",
            Domain::OutcomeNode => b"vtob/v1/outcome-node",
            Domain::OutcomeEmpty => b"vtob/v1/outcome-empty",
            Domain::PlaceholderKey => b"vtob/v1/placeholder-key",
            Domain::StateKey => b"vtob/v1/state-key",
            Domain::StateBlind => b"vtob/v1/state-blind",
            Domain::StateValue => b"vtob/v1/state-value",
            Domain::StateLeaf => b"vtob/v1/state-leaf",
            Domain::StateNode => b"vtob/v1/state-node",
            Domain::StateEmpty => b"vtob/v1/state-empty",
            Domain::StateRoot => b"vtob/v1/state-root",
            Domain::Agreement => b"vtob/v1/agreement",
            Domain::MarketData => b"vtob/v1/market-data",
            Domain::Attestation => b"vtob/v1/attestation",
            Domain::KeySchedule => b"vtob/v1/key-schedule",
        }
    }

    pub const ALL: [Domain; 31] = [
        Domain::Order,
        Domain::ChannelOrder,
        Domain::AccountOp,
        Domain::RegisterAccount,
        Domain::RotateKey,
        Domain::Deposit,
        Domain::Admin,
        Domain::Oracle,
        Domain::BatchHeader,
        Domain::Block,
        Domain::Vote,
        Domain::Commitment,
        Domain::NotarySet,
        Domain::DataLeaf,
        Domain::DataNode,
        Domain::DataEmpty,
        Domain::OutcomeLeaf,
        Domain::OutcomeNode,
        Domain::OutcomeEmpty,
        Domain::PlaceholderKey,
        Domain::StateKey,
        Domain::StateBlind,
        Domain::StateValue,
        Domain::StateLeaf,
        Domain::StateNode,
        Domain::StateEmpty,
        Domain::StateRoot,
        Domain::Agreement,
        Domain::MarketData,
        Domain::Attestation,
        Domain::KeySchedule,
    ];
}

/// Length-prefixed tag: `len: u8 || tag`, as used in signed messages. The
/// prefix keeps one tag from being read as the start of another.
fn write_tag(domain: Domain, mut sink: impl FnMut(&[u8])) {
    let tag = domain.tag();
    sink(&[tag.len() as u8]);
    sink(tag);
}

/// `H(tag || parts...)`. Parts are concatenated without separators, so every
/// caller passes fixed-width parts (hashes, fixed arrays) or a single
/// self-delimiting encoding.
pub fn hash_parts_with<H: HashFunction>(domain: Domain, parts: &[&[u8]]) -> Hash32 {
    let mut h = H::for_domain(domain);
    for p in parts {
        h.update(p);
    }
    h.finalize()
}

pub fn hash_parts(domain: Domain, parts: &[&[u8]]) -> Hash32 {
    hash_parts_with::<ProtocolHash>(domain, parts)
}

/// `H(tag || borsh(value))`, without allocating the encoding.
pub fn hash_value_with<H: HashFunction, T: BorshSerialize + ?Sized>(domain: Domain, value: &T) -> Hash32 {
    let mut h = H::for_domain(domain);
    value.serialize(&mut HashWriter(&mut h)).expect("hashing cannot fail");
    h.finalize()
}

pub fn hash_value<T: BorshSerialize + ?Sized>(domain: Domain, value: &T) -> Hash32 {
    hash_value_with::<ProtocolHash, T>(domain, value)
}

/// The exact bytes a signature covers: `tag || chain_id || borsh(payload)`.
/// Ed25519 hashes its message internally, so this is not pre-hashed.
pub fn signing_message<T: BorshSerialize + ?Sized>(domain: Domain, chain: &ChainId, payload: &T) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + 128);
    write_tag(domain, |b| out.extend_from_slice(b));
    out.extend_from_slice(chain);
    payload.serialize(&mut out).expect("writing to a Vec cannot fail");
    out
}

struct HashWriter<'a, H>(&'a mut H);

impl<H: HashFunction> io::Write for HashWriter<'_, H> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(h: &[u8]) -> String {
        h.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn known_answer_vectors() {
        let mut h = Sha256::default();
        h.update(b"abc");
        assert_eq!(
            hex(&h.finalize()),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let h = Blake3::default();
        assert_eq!(
            hex(&h.finalize()),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
    }

    #[test]
    fn tags_are_distinct_and_short() {
        let mut seen = std::collections::BTreeSet::new();
        for d in Domain::ALL {
            assert!(seen.insert(d.tag()), "{d:?}");
            assert!(d.tag().len() < 256);
        }
    }

    #[test]
    fn domain_order_matches_all() {
        for (i, d) in Domain::ALL.iter().enumerate() {
            assert_eq!(*d as usize, i, "Domain::ALL must list domains in declaration order");
        }
    }

    #[test]
    fn domains_separate() {
        let a = hash_parts(Domain::DataLeaf, &[b"x"]);
        let b = hash_parts(Domain::OutcomeLeaf, &[b"x"]);
        assert_ne!(a, b);
        assert_eq!(
            hash_value(Domain::Block, &7u64),
            hash_parts(Domain::Block, &[&7u64.to_le_bytes()])
        );
        for (a, b) in [(Domain::DataLeaf, Domain::DataNode), (Domain::Order, Domain::Vote)] {
            assert_ne!(
                hash_parts_with::<Blake3>(a, &[b"x"]),
                hash_parts_with::<Blake3>(b, &[b"x"])
            );
            assert_ne!(
                hash_parts_with::<Sha256>(a, &[b"x"]),
                hash_parts_with::<Sha256>(b, &[b"x"])
            );
        }
    }
}
