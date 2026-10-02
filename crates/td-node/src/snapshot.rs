//! The encrypted snapshot format.
//!
//! ```text
//! magic "VTOBSNP1" | header length (u32 LE) | header (borsh) | segment 0 | segment 1 | ...
//! ```
//!
//! The header is in the clear: the format version, chain, the
//! `BlockCommitment` the snapshot matches, a random nonce prefix, and the
//! segment count and plaintext length. The body (light client checkpoint
//! plus state image) is borsh-encoded and sealed in segments of
//! [`SEGMENT`] bytes with XChaCha20-Poly1305 under the KMS-released snapshot
//! key. Each segment's nonce is the prefix plus the segment index, and its
//! AAD is the whole header, so segments can't be reordered, dropped, moved
//! between snapshots, or paired with another header. Segments seal and open
//! in parallel.
//!
//! Opening checks only authenticity and framing. Whether the state is the
//! one the commitment names is checked by `state::snapshot::restore`.

use borsh::{BorshDeserialize, BorshSerialize};
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use lightclient::Checkpoint;
use state::snapshot::StateImage;
use types::ChainId;
use types::commitment::BlockCommitment;

pub const MAGIC: &[u8; 8] = b"VTOBSNP1";
pub const FORMAT: u16 = 1;
/// Plaintext bytes per sealed segment.
pub const SEGMENT: usize = 1 << 20;
const TAG: usize = 16;

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub format: u16,
    pub chain: ChainId,
    /// The commitment of the last block applied; the snapshot's height is
    /// its height.
    pub commitment: BlockCommitment,
    pub nonce: [u8; 16],
    pub segments: u32,
    pub plaintext_len: u64,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct Body {
    pub checkpoint: Checkpoint,
    pub state: StateImage,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// Not a snapshot, an unknown format, or a size that doesn't match the header.
    Framing(&'static str),
    /// A segment failed authentication: wrong key, or corrupted.
    Decrypt(u32),
    /// Authentic but undecodable.
    Decode,
}

fn nonce(prefix: &[u8; 16], index: u32) -> XNonce {
    let mut n = [0u8; 24];
    n[..16].copy_from_slice(prefix);
    n[16..20].copy_from_slice(&index.to_le_bytes());
    XNonce::from(n)
}

/// Runs `f` over `(index, segment)` pairs on up to `threads` threads,
/// returning results in segment order.
fn par_map<R: Send>(segs: Vec<(u32, &mut [u8])>, threads: usize, f: impl Fn(u32, &mut [u8]) -> R + Sync) -> Vec<R> {
    let threads = threads.clamp(1, segs.len().max(1));
    if threads == 1 {
        return segs.into_iter().map(|(i, c)| f(i, c)).collect();
    }
    let per = segs.len().div_ceil(threads);
    let mut groups: Vec<Vec<(u32, &mut [u8])>> = Vec::new();
    let mut it = segs.into_iter().peekable();
    while it.peek().is_some() {
        groups.push(it.by_ref().take(per).collect());
    }
    let f = &f;
    std::thread::scope(|s| {
        let handles: Vec<_> = groups
            .into_iter()
            .map(|g| s.spawn(move || g.into_iter().map(|(i, c)| f(i, c)).collect::<Vec<R>>()))
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().expect("segment thread"))
            .collect()
    })
}

/// Seals a snapshot. `nonce_prefix` must be fresh for every snapshot sealed
/// under `key`: 16 random bytes.
pub fn seal(
    key: &[u8; 32],
    chain: ChainId,
    commitment: BlockCommitment,
    body: &Body,
    nonce_prefix: [u8; 16],
    threads: usize,
) -> Vec<u8> {
    seal_encoded(
        key,
        chain,
        commitment,
        borsh::to_vec(body).expect("encodable"),
        nonce_prefix,
        threads,
    )
}

/// Seals a body already borsh-encoded, for callers that encode it
/// without building a [`Body`] (see `Image::encode_into`).
pub fn seal_encoded(
    key: &[u8; 32],
    chain: ChainId,
    commitment: BlockCommitment,
    mut pt: Vec<u8>,
    nonce_prefix: [u8; 16],
    threads: usize,
) -> Vec<u8> {
    let pt_len = pt.len();
    let header = Header {
        format: FORMAT,
        chain,
        commitment,
        nonce: nonce_prefix,
        segments: pt_len.div_ceil(SEGMENT).max(1) as u32,
        plaintext_len: pt_len as u64,
    };
    let hdr = borsh::to_vec(&header).expect("encodable");
    let cipher = XChaCha20Poly1305::new_from_slice(key).expect("32-byte key");
    let segs: Vec<(u32, &mut [u8])> = if pt.is_empty() {
        vec![(0, &mut [][..])]
    } else {
        pt.chunks_mut(SEGMENT).enumerate().map(|(i, c)| (i as u32, c)).collect()
    };
    let tags: Vec<Tag> = par_map(segs, threads, |i, c| {
        cipher
            .encrypt_inout_detached(&nonce(&nonce_prefix, i), &hdr, c.into())
            .expect("sealing")
    });
    let mut out = Vec::with_capacity(12 + hdr.len() + pt.len() + tags.len() * TAG);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(hdr.len() as u32).to_le_bytes());
    out.extend_from_slice(&hdr);
    let mut chunks = pt.chunks(SEGMENT);
    for tag in &tags {
        out.extend_from_slice(chunks.next().unwrap_or(&[]));
        out.extend_from_slice(tag);
    }
    out
}

/// Reads a snapshot's header without decrypting it.
pub fn header(bytes: &[u8]) -> Result<(Header, usize), OpenError> {
    if bytes.len() < 12 || &bytes[..8] != MAGIC {
        return Err(OpenError::Framing("not a snapshot"));
    }
    let len = u32::from_le_bytes(bytes[8..12].try_into().expect("4 bytes")) as usize;
    let end = 12usize.checked_add(len).filter(|e| *e <= bytes.len());
    let end = end.ok_or(OpenError::Framing("truncated header"))?;
    let header: Header = borsh::from_slice(&bytes[12..end]).map_err(|_| OpenError::Framing("bad header"))?;
    if header.format != FORMAT {
        return Err(OpenError::Framing("unknown format"));
    }
    Ok((header, end))
}

/// Authenticates and decrypts a snapshot.
pub fn open(key: &[u8; 32], bytes: &[u8], threads: usize) -> Result<(Header, Body), OpenError> {
    let (header, start) = header(bytes)?;
    let hdr = &bytes[12..start];
    let pt_len = usize::try_from(header.plaintext_len).map_err(|_| OpenError::Framing("too large"))?;
    let expect_segments = pt_len.div_ceil(SEGMENT).max(1);
    if header.segments as usize != expect_segments {
        return Err(OpenError::Framing("segment count doesn't match length"));
    }
    if bytes.len() - start != pt_len + expect_segments * TAG {
        return Err(OpenError::Framing("size doesn't match header"));
    }
    // Split ciphertext from tags into one contiguous plaintext buffer.
    let mut pt = Vec::with_capacity(pt_len);
    let mut tags = Vec::with_capacity(expect_segments);
    let mut rest = &bytes[start..];
    for i in 0..expect_segments {
        let n = if i + 1 == expect_segments {
            pt_len - SEGMENT * i
        } else {
            SEGMENT
        };
        pt.extend_from_slice(&rest[..n]);
        tags.push(Tag::try_from(&rest[n..n + TAG]).expect("16 bytes"));
        rest = &rest[n + TAG..];
    }
    let cipher = XChaCha20Poly1305::new_from_slice(key).expect("32-byte key");
    let prefix = header.nonce;
    let segs: Vec<(u32, &mut [u8])> = if pt.is_empty() {
        vec![(0, &mut [][..])]
    } else {
        pt.chunks_mut(SEGMENT).enumerate().map(|(i, c)| (i as u32, c)).collect()
    };
    let ok = par_map(segs, threads, |i, c| {
        cipher
            .decrypt_inout_detached(&nonce(&prefix, i), hdr, c.into(), &tags[i as usize])
            .is_ok()
    });
    if let Some(i) = ok.iter().position(|b| !b) {
        return Err(OpenError::Decrypt(i as u32));
    }
    let body: Body = borsh::from_slice(&pt).map_err(|_| OpenError::Decode)?;
    Ok((header, body))
}
