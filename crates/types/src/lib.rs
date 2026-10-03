//! Wire formats, canonical encoding and hashing (implementation plan, chunk 1).
//!
//! Every type here has exactly one valid encoding. Decoding goes through
//! [`canonical::decode`], which rejects trailing bytes, unknown enum tags,
//! invalid packed fields and non-canonical orderings, so `encode(decode(b))
//! == b` for every accepted `b`.
//!
//! This crate does no I/O and no cryptography beyond hashing. Signatures are
//! carried as bytes and the messages they cover are defined here, but signing
//! and verification (and HPKE and the channel AEAD) belong to the `crypto`
//! crate (chunk 5).

pub mod account;
pub mod batch;
pub mod block;
pub mod canonical;
pub mod commitment;
pub mod envelope;
pub mod hash;
pub mod market_data;
pub mod merkle;
pub mod order;
pub mod samples;
pub mod system;
pub mod tx;

pub use canonical::{Canonical, Error, decode, encode};
pub use hash::{Domain, Hash32, ProtocolHash};

pub type AccountId = u32;
pub type MarketId = u16;
pub type AssetId = u16;
pub type ChannelId = u32;
pub type NotaryIndex = u16;
/// 0 is the sequencer; notary `i` produces batches as `i + 1`.
pub type ProducerId = u16;
pub type KeyEpoch = u16;
pub type Height = u64;
pub type PublicKey = [u8; 32];
pub type Signature = [u8; 64];
/// Names the deployment in every signed message, so signatures can't be
/// replayed across deployments.
pub type ChainId = [u8; 32];
