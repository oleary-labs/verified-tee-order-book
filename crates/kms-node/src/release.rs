//! Release of an epoch's key shares to an attested TD, and the TD side:
//! checking and combining them.
//!
//! 1. The TD asks each custodian for a nonce.
//! 2. It quotes once, binding its output key, TLS certificate, a one-time
//!    wrapping key and a digest of every nonce it collected
//!    ([`report_data`]), and sends the same request to every custodian, with
//!    a ticket from a listed TD operator ([`TdTicket`]): running the approved
//!    image isn't enough.
//! 3. Each custodian checks its own nonce, the ticket, the TD's trust roots
//!    (they must be the custodian's: the host configures a TD, and could
//!    otherwise point a keyed TD at a committee it controls) and the quote
//!    (against the TD policy), then seals its share of each requested epoch (current
//!    or next) to the wrapping key, and signs the TD's output-key
//!    registration with its transport key for that epoch.
//! 4. The TD checks each share against its verifying share in the epoch's
//!    announcement, reconstructs the secret from `threshold` of them, checks
//!    it against the group key Y, and keeps the registration signatures: a
//!    registration with `threshold` of them is valid ([`TdRegistration`]).

use std::collections::{BTreeMap, BTreeSet};

use borsh::{BorshDeserialize, BorshSerialize};
use frost_p256 as frost;
use kms_identity::ecdsa::{self, EcdsaKey};
use kms_identity::message::Context;
use sha2::{Digest, Sha256};
use types::{PublicKey, Signature};

use crate::announce::Announcement;
use crate::msg::{Epoch, NodeId};
use crate::node::identifier;

pub const RELEASE_INFO: &[u8] = b"vtob/kms/v1/release";

/// A listed TD operator's authorization for one TD instance: its signature
/// over the TD's output key, so it can't be reused by another instance.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct TdTicket {
    /// Index into the registry's TD operators.
    pub operator: u32,
    /// ECDSA (65 bytes) over [`TdTicket::digest`].
    pub sig: Vec<u8>,
}

impl TdTicket {
    pub fn digest(ctx: &Context, output_key: &PublicKey) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"vtob/kms/v1/td-ticket");
        h.update(ctx.chain_id.to_be_bytes());
        h.update(ctx.registry);
        h.update(output_key);
        h.finalize().into()
    }

    pub fn issue(operator_key: &EcdsaKey, operator: u32, ctx: &Context, output_key: &PublicKey) -> TdTicket {
        TdTicket {
            operator,
            sig: operator_key.sign(&Self::digest(ctx, output_key)).to_vec(),
        }
    }

    /// Signed by the listed operator it names.
    pub fn valid(&self, ctx: &Context, operators: &[Vec<u8>], output_key: &PublicKey) -> bool {
        operators
            .get(self.operator as usize)
            .is_some_and(|op| ecdsa::verify(op, &Self::digest(ctx, output_key), &self.sig))
    }
}

/// What a TD sends every custodian it collected a nonce from.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct ReleaseRequest {
    /// The epochs it wants shares of (custodians release only the current
    /// and next).
    pub epochs: Vec<Epoch>,
    pub evidence: attest::Evidence,
    pub output_key: PublicKey,
    pub tls_cert: Vec<u8>,
    pub wrap_key: [u8; 32],
    /// Every nonce collected, sorted by node.
    pub nonces: Vec<(NodeId, [u8; 32])>,
    pub ticket: TdTicket,
    /// The trust roots the TD booted with ([`attest::td_report_data`]);
    /// custodians release only to a TD whose roots are theirs.
    pub roots: [u8; 32],
}

/// A digest of every nonce, in node order: what the quote binds in place of
/// a single KMS nonce.
pub fn nonce_digest(nonces: &[(NodeId, [u8; 32])]) -> [u8; 32] {
    let mut sorted = nonces.to_vec();
    sorted.sort();
    let mut h = Sha256::new();
    h.update(b"vtob/kms/v1/release-nonces");
    h.update(borsh::to_vec(&sorted).expect("encodable"));
    h.finalize().into()
}

/// The quote's report data: the TD's boot binding (as clients check it in
/// session hellos), with the nonce digest as its nonce.
pub fn report_data(r: &ReleaseRequest) -> [u8; 64] {
    attest::td_report_data(
        &r.output_key,
        &r.tls_cert,
        &r.wrap_key,
        &nonce_digest(&r.nonces),
        &r.roots,
    )
}

/// One custodian's release of one epoch.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct Release {
    pub epoch: Epoch,
    pub node: NodeId,
    /// The custodian's signing share (32 bytes), sealed to the wrapping key.
    pub enc: [u8; 32],
    pub sealed: Vec<u8>,
    /// What the custodian appraised.
    pub measurement: attest::Measurement,
    pub mock: bool,
    /// Its transport key's signature over the TD's registration.
    pub reg_sig: Signature,
}

pub fn seal_aad(epoch: Epoch, node: NodeId) -> Vec<u8> {
    [&epoch.to_be_bytes()[..], &node.to_be_bytes()].concat()
}

pub fn registration_message(
    ctx: &Context,
    epoch: Epoch,
    output_key: &PublicKey,
    measurement: &attest::Measurement,
    mock: bool,
) -> Vec<u8> {
    let mut m = b"vtob/kms/v1/td-registration".to_vec();
    m.extend(ctx.chain_id.to_be_bytes());
    m.extend(ctx.registry);
    m.extend(borsh::to_vec(&(epoch, output_key, measurement, mock)).expect("encodable"));
    m
}

/// A TD's output key, registered by custodians that attested it: valid with
/// `threshold` signatures by the epoch's holders' transport keys.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct TdRegistration {
    pub epoch: Epoch,
    pub output_key: PublicKey,
    pub measurement: attest::Measurement,
    pub mock: bool,
    pub sigs: Vec<(NodeId, Signature)>,
}

impl TdRegistration {
    /// Checked against the announcement for `self.epoch`.
    pub fn verify(&self, ctx: &Context, a: &Announcement) -> bool {
        if a.epoch != self.epoch {
            return false;
        }
        let msg = registration_message(ctx, self.epoch, &self.output_key, &self.measurement, self.mock);
        let keys: BTreeMap<NodeId, PublicKey> = a.transport.iter().copied().collect();
        let mut ok = BTreeSet::new();
        for (node, sig) in &self.sigs {
            if keys.get(node).is_some_and(|k| crypto::sig::verify(k, &msg, sig)) {
                ok.insert(*node);
            }
        }
        ok.len() >= a.threshold as usize
    }
}

/// Combines opened shares (node, signing share) of the epoch `a` announces:
/// each must match its verifying share, `threshold` of them reconstruct the
/// secret, and it must match the group key. Returns the secret scalar
/// (big-endian), ready for `EpochSecret::from_scalar`.
pub fn reconstruct(a: &Announcement, shares: &[(NodeId, [u8; 32])]) -> Result<[u8; 32], String> {
    let group = frost::VerifyingKey::deserialize(&a.group_key).map_err(|e| format!("group key: {e}"))?;
    let verifying: BTreeMap<NodeId, &Vec<u8>> = a.verifying_shares.iter().map(|(n, v)| (*n, v)).collect();
    let mut packages = Vec::new();
    for (node, bytes) in shares {
        let Ok(share) = frost::keys::SigningShare::deserialize(bytes) else {
            continue;
        };
        let vs = frost::keys::VerifyingShare::from(share);
        if verifying.get(node).map(|v| v.as_slice()) != vs.serialize().ok().as_deref() {
            continue;
        }
        packages.push(frost::keys::KeyPackage::new(
            identifier(*node),
            share,
            vs,
            group,
            a.threshold,
        ));
        if packages.len() == a.threshold as usize {
            break;
        }
    }
    if packages.len() < a.threshold as usize {
        return Err(format!("{} valid shares, need {}", packages.len(), a.threshold));
    }
    let secret = frost::keys::reconstruct(&packages).map_err(|e| format!("reconstruct: {e}"))?;
    if frost::VerifyingKey::from(&secret).serialize().ok().as_deref() != Some(a.group_key.as_slice()) {
        return Err("the shares don't reconstruct the announced key".into());
    }
    secret
        .serialize()
        .try_into()
        .map_err(|_| "unexpected scalar length".into())
}

/// The group key Y as an uncompressed SEC1 point: what HPKE (clients'
/// envelopes) encrypts to.
pub fn group_key_uncompressed(a: &Announcement) -> Option<[u8; 65]> {
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    let pk = p256::PublicKey::from_sec1_bytes(&a.group_key).ok()?;
    pk.to_encoded_point(false).as_bytes().try_into().ok()
}
