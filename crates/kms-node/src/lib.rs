//! The KMS node (implementation plan: KMS, step 1). See
//! docs/research-kms-node-design.md.
//!
//! - [`node`]: one node's epoch state machine, sans IO.
//! - [`msg`]: what nodes send each other, signed with certified transport keys.
//! - [`announce`]: the epoch announcement every honest node builds identically.
//! - [`sim`]: many nodes, a network and a registry, with faults.

pub mod announce;
pub mod chain;
pub mod check;
pub mod identity;
pub mod msg;
pub mod node;
pub mod rekey;
pub mod release;
pub mod rng;
pub mod sim;
pub mod soak;
