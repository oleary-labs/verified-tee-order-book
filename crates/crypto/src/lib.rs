//! Cryptography for ingress (implementation plan, chunk 5).
//!
//! - [`envelope`]: HPKE (DHKEM X25519, HKDF-SHA256, ChaCha20-Poly1305,
//!   RFC 9180 base mode) for per-order and account-operation envelopes, with
//!   the envelope header and chain ID as AAD.
//! - [`channel`]: ChaCha20-Poly1305 under an order channel's key.
//! - [`sig`]: Ed25519 with ZIP-215 verification (`ed25519-consensus`), whose
//!   batch and single verification accept exactly the same signatures.
//! - [`client`]: building signed, encrypted transactions.
//! - [`rng`]: a deterministic RNG for reproducible test envelopes. Never for
//!   production keys or envelopes.

pub mod channel;
pub mod client;
pub mod envelope;
pub mod rng;
pub mod sig;
pub mod wrap;
