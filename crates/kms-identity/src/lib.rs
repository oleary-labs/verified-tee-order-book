//! KMS node identity (research spike; see docs/research-kms-design.md).
//!
//! - [`lms`]: LMS signatures (RFC 8554), signing at an explicit leaf.
//! - [`message`]: the registry's domain-separated message format.
//! - [`node`]: a node's identity key and the chain-as-counter rule that keeps
//!   a one-time leaf from ever signing two different messages.

pub mod ecdsa;
pub mod lms;
pub mod message;
pub mod node;

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if !s.len().is_multiple_of(2) {
        return Err("odd number of hex digits".into());
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}
