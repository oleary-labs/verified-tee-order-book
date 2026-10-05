//! Google's launch endorsements for GCE's TDX firmware.
//!
//! MRTD measures the firmware Google loads into a TD, not our image, and it
//! changes when Google rolls out a firmware build (td-2 in another zone
//! reported a different one). Google signs each build's expected MRTDs in a
//! `VMLaunchEndorsement` protobuf, published at
//! `gs://gce_tcb_integrity/ovmf_x64_csm/tdx/<MRTD hex>.binarypb` and signed
//! by a key certified by the GCE-cc-tcb-root CA. Accepting any MRTD that
//! Google endorses replaces learning MRTDs on first boot, and keeps a TD
//! that maintenance restarts on newer firmware from being locked out.
//!
//! The format (google/gce-tcb-verifier, `proto/endorsement.proto`):
//!
//! ```text
//! VMLaunchEndorsement { 1: bytes serialized_uefi_golden, 2: bytes signature }
//! VMGoldenMeasurement { 1: Timestamp, 2: cl_spec, 3: commit, 4: bytes cert (DER),
//!                       5: bytes digest, 6: ca_bundle, 7: sev_snp, 8: VMTdx tdx }
//! VMTdx               { 1: uint32 svn, 2: repeated Measurement }
//! Measurement         { 1: uint32 ram_gib, 2: bool early_accept, 3: bytes mrtd }
//! ```
//!
//! The signature is RSA-PSS with SHA-256 (32-byte salt) over
//! `serialized_uefi_golden`, by `cert`, which the root signs directly with
//! the same scheme.

use der::{Decode, Encode};
use x509_cert::Certificate;

/// GCE-cc-tcb-root, serial 1, valid 2023-10-16 to 2048-10-15. SHA-256 of
/// the DER: e876bc69…f18c, from https://pki.goog/cloud_integrity/GCE-cc-tcb-root_1.crt.
pub const GOOGLE_TCB_ROOT: &[u8] = include_bytes!("gce-cc-tcb-root-1.der");

/// Where Google publishes the endorsement for an MRTD.
pub fn url(mrtd: &[u8; 48]) -> String {
    format!(
        "https://storage.googleapis.com/gce_tcb_integrity/ovmf_x64_csm/tdx/{}.binarypb",
        crate::hex(mrtd)
    )
}

/// What a verified endorsement says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endorsed {
    /// Google's security version number for this firmware on TDX.
    pub svn: u32,
    /// Expected MRTDs, one per legal launch configuration.
    pub mrtds: Vec<[u8; 48]>,
    /// SHA-384 of the firmware binary.
    pub digest: Vec<u8>,
    /// When Google built the endorsement (Unix seconds).
    pub timestamp: u64,
}

/// Verifies an endorsement's signature and certificate against `root_der`,
/// with the signing certificate valid at `now_secs`.
pub fn verify(bytes: &[u8], root_der: &[u8], now_secs: u64) -> Result<Endorsed, String> {
    let outer = fields(bytes)?;
    let golden = one_bytes(&outer, 1, "serialized_uefi_golden")?;
    let sig = one_bytes(&outer, 2, "signature")?;
    let g = fields(golden)?;
    let cert_der = one_bytes(&g, 4, "cert")?;

    let root = Certificate::from_der(root_der).map_err(|e| format!("root certificate: {e}"))?;
    let cert = Certificate::from_der(cert_der).map_err(|e| format!("signing certificate: {e}"))?;
    if cert.tbs_certificate().issuer() != root.tbs_certificate().subject() {
        return Err("signing certificate isn't issued by the root".into());
    }
    check_pss_alg(cert.signature_algorithm())?;
    let tbs = cert
        .tbs_certificate()
        .to_der()
        .map_err(|e| format!("signing certificate: {e}"))?;
    let cert_sig = cert
        .signature()
        .as_bytes()
        .ok_or("signing certificate: unaligned signature")?;
    pss_verify(&root, &tbs, cert_sig).map_err(|_| "signing certificate: bad signature from the root")?;
    let v = cert.tbs_certificate().validity();
    let (from, to) = (
        v.not_before.to_unix_duration().as_secs(),
        v.not_after.to_unix_duration().as_secs(),
    );
    if now_secs < from || now_secs > to {
        return Err(format!("signing certificate not valid at {now_secs} ({from}..{to})"));
    }
    pss_verify(&cert, golden, sig).map_err(|_| "bad endorsement signature")?;

    let timestamp = match g.iter().find(|(f, _)| *f == 1) {
        Some((_, Field::Bytes(ts))) => fields(ts)?
            .iter()
            .find_map(|(f, v)| match (f, v) {
                (1, Field::Varint(s)) => Some(*s),
                _ => None,
            })
            .unwrap_or(0),
        _ => 0,
    };
    let digest = one_bytes(&g, 5, "digest")?.to_vec();
    let tdx = fields(one_bytes(&g, 8, "tdx")?)?;
    let mut out = Endorsed {
        svn: 0,
        mrtds: Vec::new(),
        digest,
        timestamp,
    };
    for (f, v) in &tdx {
        match (f, v) {
            (1, Field::Varint(s)) => out.svn = u32::try_from(*s).map_err(|_| "svn out of range")?,
            (2, Field::Bytes(m)) => {
                let m = fields(m)?;
                let mrtd = one_bytes(&m, 3, "mrtd")?;
                out.mrtds.push(mrtd.try_into().map_err(|_| "mrtd isn't 48 bytes")?);
            }
            _ => {}
        }
    }
    if out.mrtds.is_empty() {
        return Err("endorsement lists no TDX measurements".into());
    }
    Ok(out)
}

/// RSASSA-PSS with SHA-256, MGF1-SHA-256 and a 32-byte salt: what Google
/// uses, and what ring's `RSA_PSS_2048_8192_SHA256` verifies.
fn check_pss_alg(alg: &x509_cert::spki::AlgorithmIdentifierOwned) -> Result<(), String> {
    const RSASSA_PSS: der::oid::ObjectIdentifier = der::oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
    if alg.oid != RSASSA_PSS {
        return Err(format!("signature algorithm {} isn't RSASSA-PSS", alg.oid));
    }
    Ok(())
}

fn pss_verify(signer: &Certificate, msg: &[u8], sig: &[u8]) -> Result<(), ()> {
    let spki = signer.tbs_certificate().subject_public_key_info();
    let key = spki.subject_public_key.as_bytes().ok_or(())?;
    ring::signature::UnparsedPublicKey::new(&ring::signature::RSA_PSS_2048_8192_SHA256, key)
        .verify(msg, sig)
        .map_err(|_| ())
}

#[derive(Debug)]
enum Field<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
}

fn varint(b: &[u8], i: &mut usize) -> Result<u64, String> {
    let mut v = 0u64;
    for shift in (0..64).step_by(7) {
        let c = *b.get(*i).ok_or("truncated varint")?;
        *i += 1;
        v |= u64::from(c & 0x7f) << shift;
        if c < 0x80 {
            return Ok(v);
        }
    }
    Err("varint too long".into())
}

/// A protobuf message's fields, in order. Fixed-width fields are skipped:
/// nothing we read uses them.
fn fields(b: &[u8]) -> Result<Vec<(u64, Field<'_>)>, String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let key = varint(b, &mut i)?;
        let (num, wire) = (key >> 3, key & 7);
        match wire {
            0 => out.push((num, Field::Varint(varint(b, &mut i)?))),
            2 => {
                let len = usize::try_from(varint(b, &mut i)?).map_err(|_| "length out of range")?;
                let end = i.checked_add(len).filter(|&e| e <= b.len()).ok_or("truncated field")?;
                out.push((num, Field::Bytes(&b[i..end])));
                i = end;
            }
            1 => i += 8,
            5 => i += 4,
            w => return Err(format!("unsupported wire type {w}")),
        }
    }
    if i != b.len() {
        return Err("truncated fixed-width field".into());
    }
    Ok(out)
}

fn one_bytes<'a>(fs: &[(u64, Field<'a>)], num: u64, name: &str) -> Result<&'a [u8], String> {
    let mut it = fs.iter().filter(|(f, _)| *f == num);
    match (it.next(), it.next()) {
        (Some((_, Field::Bytes(b))), None) => Ok(b),
        (None, _) => Err(format!("{name} missing")),
        _ => Err(format!("{name} malformed or repeated")),
    }
}
