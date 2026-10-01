//! Canonical encoding: borsh, plus checks borsh can't express.

use std::fmt;

use borsh::{BorshDeserialize, BorshSerialize};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Malformed bytes: truncated, trailing data, unknown tag.
    Decode(String),
    /// Well-formed bytes that break a canonical-form rule.
    NonCanonical(&'static str),
    /// A value doesn't fit its fixed-size slot.
    TooLarge { size: usize, max: usize },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Decode(e) => write!(f, "decode: {e}"),
            Error::NonCanonical(e) => write!(f, "non-canonical: {e}"),
            Error::TooLarge { size, max } => write!(f, "{size} bytes does not fit in {max}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Decode(e.to_string())
    }
}

/// A type with exactly one valid encoding. `validate` checks the rules borsh
/// can't: sorted, unique lists and the like. Packed fields are checked
/// during deserialization.
pub trait Canonical: BorshSerialize + BorshDeserialize {
    fn validate(&self) -> Result<(), Error> {
        Ok(())
    }
}

/// Decodes `bytes` as exactly one canonical `T`.
pub fn decode<T: Canonical>(bytes: &[u8]) -> Result<T, Error> {
    let v: T = borsh::from_slice(bytes)?;
    v.validate()?;
    Ok(v)
}

pub fn encode<T: Canonical>(v: &T) -> Vec<u8> {
    borsh::to_vec(v).expect("writing to a Vec cannot fail")
}

/// Encodes `v` into exactly `N` bytes, zero-padded.
pub fn pad<T: BorshSerialize, const N: usize>(v: &T) -> Result<[u8; N], Error> {
    let bytes = borsh::to_vec(v).expect("writing to a Vec cannot fail");
    if bytes.len() > N {
        return Err(Error::TooLarge {
            size: bytes.len(),
            max: N,
        });
    }
    let mut out = [0u8; N];
    out[..bytes.len()].copy_from_slice(&bytes);
    Ok(out)
}

/// Decodes a zero-padded value. Non-zero padding is rejected, so every
/// padded value has exactly one encoding.
pub fn unpad<T: Canonical>(buf: &[u8]) -> Result<T, Error> {
    let mut rest = buf;
    let v = T::deserialize(&mut rest)?;
    if rest.iter().any(|&b| b != 0) {
        return Err(Error::NonCanonical("non-zero padding"));
    }
    v.validate()?;
    Ok(v)
}

/// Checks that keys are strictly increasing (sorted, no duplicates).
pub fn strictly_increasing<K: Ord>(keys: impl IntoIterator<Item = K>, what: &'static str) -> Result<(), Error> {
    let mut prev: Option<K> = None;
    for k in keys {
        if prev.as_ref().is_some_and(|p| *p >= k) {
            return Err(Error::NonCanonical(what));
        }
        prev = Some(k);
    }
    Ok(())
}
