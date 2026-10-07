//! Leighton-Micali signatures (RFC 8554), SHA-256 with 32-byte hashes, one
//! tree (no HSS levels).
//!
//! Written from the RFC rather than wrapping a library, because a KMS node
//! must choose which leaf signs: after a restore from backup it has to skip
//! past every leaf the chain has already seen ("the chain is the counter").
//! The tests check it byte for byte against RFC 8554 Appendix F (Test Case
//! 2 includes the private seed), and against `hbs-lms` as an independent
//! verifier; the Solidity verifier checks it again on-chain.
//!
//! Private keys come from a 32-byte SEED and a 16-byte identifier I, as in
//! Appendix A: `x_q[i] = H(I || u32(q) || u16(i) || 0xff || SEED)`.
//! Signing is deterministic: the randomizer C is derived from SEED as well,
//! so a leaf asked to sign the same message twice produces the same bytes.

use sha2::{Digest, Sha256};

const D_PBLC: [u8; 2] = [0x80, 0x80];
const D_MESG: [u8; 2] = [0x81, 0x81];
const D_LEAF: [u8; 2] = [0x82, 0x82];
const D_INTR: [u8; 2] = [0x83, 0x83];

/// An LMS tree parameter set (`LMS_SHA256_M32_H*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LmsType {
    pub code: u32,
    pub h: u32,
}

impl LmsType {
    pub const H5: LmsType = LmsType { code: 5, h: 5 };
    pub const H10: LmsType = LmsType { code: 6, h: 10 };
    pub const H15: LmsType = LmsType { code: 7, h: 15 };
    pub const H20: LmsType = LmsType { code: 8, h: 20 };
    pub const H25: LmsType = LmsType { code: 9, h: 25 };

    pub fn from_code(code: u32) -> Option<LmsType> {
        [Self::H5, Self::H10, Self::H15, Self::H20, Self::H25]
            .into_iter()
            .find(|t| t.code == code)
    }

    /// Number of leaves, so of one-time signatures.
    pub fn leaves(&self) -> u64 {
        1 << self.h
    }
}

/// A one-time signature parameter set (`LMOTS_SHA256_N32_W*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OtsType {
    pub code: u32,
    /// Winternitz width in bits.
    pub w: u32,
    /// Number of hash chains.
    pub p: usize,
    /// Left shift applied to the checksum.
    pub ls: u32,
}

impl OtsType {
    pub const W1: OtsType = OtsType {
        code: 1,
        w: 1,
        p: 265,
        ls: 7,
    };
    pub const W2: OtsType = OtsType {
        code: 2,
        w: 2,
        p: 133,
        ls: 6,
    };
    pub const W4: OtsType = OtsType {
        code: 3,
        w: 4,
        p: 67,
        ls: 4,
    };
    pub const W8: OtsType = OtsType {
        code: 4,
        w: 8,
        p: 34,
        ls: 0,
    };

    pub fn from_code(code: u32) -> Option<OtsType> {
        [Self::W1, Self::W2, Self::W4, Self::W8]
            .into_iter()
            .find(|t| t.code == code)
    }

    fn max_digit(&self) -> u32 {
        (1 << self.w) - 1
    }
}

/// Bytes in a signature: q, OTS type, C, p chain values, LMS type, h path nodes.
pub fn signature_len(lms: LmsType, ots: OtsType) -> usize {
    4 + 4 + 32 + 32 * ots.p + 4 + 32 * lms.h as usize
}

pub const PUBLIC_KEY_LEN: usize = 56;

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// The p digits (w bits each) of `q_hash` followed by its checksum, most
/// significant first (RFC 8554, Algorithm 2 and section 4.4).
fn digits(q_hash: &[u8; 32], ots: OtsType) -> Vec<u32> {
    let w = ots.w as usize;
    let mask = ots.max_digit();
    let coef = |s: &[u8], i: usize| -> u32 {
        let byte = s[i * w / 8] as u32;
        let shift = 8 - w * (i % (8 / w)) - w;
        (byte >> shift) & mask
    };
    let n = 256 / w;
    let mut out: Vec<u32> = (0..n).map(|i| coef(q_hash, i)).collect();
    let sum: u32 = out.iter().map(|d| mask - d).sum();
    let cksm = ((sum << ots.ls) & 0xffff) as u16;
    let ck = cksm.to_be_bytes();
    for i in 0..ots.p - n {
        out.push(coef(&ck, i));
    }
    out
}

/// Runs a hash chain from position `from` to `to` (exclusive).
fn chain(i_id: &[u8; 16], q: u32, chain: u16, start: [u8; 32], from: u32, to: u32) -> [u8; 32] {
    let mut tmp = start;
    for j in from..to {
        tmp = sha256(&[i_id, &q.to_be_bytes(), &chain.to_be_bytes(), &[j as u8], &tmp]);
    }
    tmp
}

/// An LMS private key: the seed, the identifier, and the whole Merkle tree
/// (computed once; 2^(h+1) nodes of 32 bytes, 2 MB at h = 15).
pub struct PrivateKey {
    pub lms: LmsType,
    pub ots: OtsType,
    pub id: [u8; 16],
    seed: [u8; 32],
    /// Tree nodes by RFC node number (1 = root, 2^h + q = leaf q).
    tree: Vec<[u8; 32]>,
}

impl PrivateKey {
    /// Generates the key's tree from SEED and I, spreading leaves over
    /// `threads` threads.
    pub fn generate(lms: LmsType, ots: OtsType, id: [u8; 16], seed: [u8; 32], threads: usize) -> PrivateKey {
        let leaves = lms.leaves() as usize;
        let mut tree = vec![[0u8; 32]; 2 * leaves];
        let mut k = PrivateKey {
            lms,
            ots,
            id,
            seed,
            tree: Vec::new(),
        };
        {
            let (_, leaf_slots) = tree.split_at_mut(leaves);
            let per = leaves.div_ceil(threads.max(1));
            std::thread::scope(|s| {
                for (c, slots) in leaf_slots.chunks_mut(per).enumerate() {
                    let k = &k;
                    s.spawn(move || {
                        for (o, slot) in slots.iter_mut().enumerate() {
                            let q = (c * per + o) as u32;
                            let r = leaves as u32 + q;
                            let ots_pk = k.ots_public(q);
                            *slot = sha256(&[&k.id, &r.to_be_bytes(), &D_LEAF, &ots_pk]);
                        }
                    });
                }
            });
        }
        for r in (1..leaves).rev() {
            tree[r] = sha256(&[&id, &(r as u32).to_be_bytes(), &D_INTR, &tree[2 * r], &tree[2 * r + 1]]);
        }
        k.tree = tree;
        k
    }

    fn secret(&self, q: u32, i: u16) -> [u8; 32] {
        sha256(&[&self.id, &q.to_be_bytes(), &i.to_be_bytes(), &[0xff], &self.seed])
    }

    /// The one-time public key of leaf q (RFC 8554, Algorithm 1).
    fn ots_public(&self, q: u32) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(self.id);
        h.update(q.to_be_bytes());
        h.update(D_PBLC);
        for i in 0..self.ots.p as u16 {
            h.update(chain(&self.id, q, i, self.secret(q, i), 0, self.ots.max_digit()));
        }
        h.finalize().into()
    }

    /// `u32 lms_type || u32 ots_type || I || root`.
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        let mut pk = [0u8; PUBLIC_KEY_LEN];
        pk[0..4].copy_from_slice(&self.lms.code.to_be_bytes());
        pk[4..8].copy_from_slice(&self.ots.code.to_be_bytes());
        pk[8..24].copy_from_slice(&self.id);
        pk[24..56].copy_from_slice(&self.tree[1]);
        pk
    }

    /// The randomizer for leaf q, derived from SEED so signing is
    /// deterministic.
    fn randomizer(&self, q: u32) -> [u8; 32] {
        sha256(&[
            &self.id,
            &q.to_be_bytes(),
            &0xfffdu16.to_be_bytes(),
            &[0xff],
            &self.seed,
        ])
    }

    /// Signs `message` with leaf q. `c` overrides the randomizer (for the
    /// RFC's test vectors). Callers own one-time use: see [`crate::node`].
    pub fn sign_at(&self, q: u64, message: &[u8], c: Option<[u8; 32]>) -> Result<Vec<u8>, String> {
        if q >= self.lms.leaves() {
            return Err(format!("leaf {q} doesn't exist: the tree has {}", self.lms.leaves()));
        }
        let q = q as u32;
        let c = c.unwrap_or_else(|| self.randomizer(q));
        let q_hash = sha256(&[&self.id, &q.to_be_bytes(), &D_MESG, &c, message]);
        let mut sig = Vec::with_capacity(signature_len(self.lms, self.ots));
        sig.extend(q.to_be_bytes());
        sig.extend(self.ots.code.to_be_bytes());
        sig.extend(c);
        for (i, a) in digits(&q_hash, self.ots).into_iter().enumerate() {
            sig.extend(chain(&self.id, q, i as u16, self.secret(q, i as u16), 0, a));
        }
        sig.extend(self.lms.code.to_be_bytes());
        let mut r = self.lms.leaves() as usize + q as usize;
        while r > 1 {
            sig.extend(self.tree[r ^ 1]);
            r /= 2;
        }
        Ok(sig)
    }
}

/// Verifies an LMS signature (RFC 8554, Algorithms 4b and 6a). Returns the
/// leaf index on success.
pub fn verify(public_key: &[u8], message: &[u8], sig: &[u8]) -> Option<u32> {
    let be32 = |b: &[u8], at: usize| -> Option<u32> { Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?)) };
    if public_key.len() != PUBLIC_KEY_LEN {
        return None;
    }
    let lms = LmsType::from_code(be32(public_key, 0)?)?;
    let ots = OtsType::from_code(be32(public_key, 4)?)?;
    if sig.len() != signature_len(lms, ots) || be32(sig, 4)? != ots.code {
        return None;
    }
    let path_at = 44 + 32 * ots.p;
    if be32(sig, path_at - 4)? != lms.code {
        return None;
    }
    let id: [u8; 16] = public_key[8..24].try_into().ok()?;
    let q = be32(sig, 0)?;
    if q as u64 >= lms.leaves() {
        return None;
    }
    let c = &sig[8..40];
    let q_hash = sha256(&[&id, &q.to_be_bytes(), &D_MESG, c, message]);
    let mut k = Sha256::new();
    k.update(id);
    k.update(q.to_be_bytes());
    k.update(D_PBLC);
    for (i, a) in digits(&q_hash, ots).into_iter().enumerate() {
        let y: [u8; 32] = sig[40 + 32 * i..72 + 32 * i].try_into().ok()?;
        k.update(chain(&id, q, i as u16, y, a, ots.max_digit()));
    }
    let kc: [u8; 32] = k.finalize().into();
    let mut node = lms.leaves() as u32 + q;
    let mut tmp = sha256(&[&id, &node.to_be_bytes(), &D_LEAF, &kc]);
    for i in 0..lms.h as usize {
        let sib = &sig[path_at + 32 * i..path_at + 32 * i + 32];
        let parent = node / 2;
        tmp = if node & 1 == 1 {
            sha256(&[&id, &parent.to_be_bytes(), &D_INTR, sib, &tmp])
        } else {
            sha256(&[&id, &parent.to_be_bytes(), &D_INTR, &tmp, sib])
        };
        node = parent;
    }
    (tmp == public_key[24..56]).then_some(q)
}
