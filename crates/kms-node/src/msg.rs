//! What KMS nodes send each other, and how it is authenticated.
//!
//! Every message is signed with the sender's **transport key** for the
//! current epoch, and carries that key's **certificate**: the key, signed
//! by the node's long-lived identity key. A receiver checks the certificate
//! against the identity key in its membership snapshot, then the message
//! against the certified key. So a node that restarts (and loses its
//! transport key) certifies a new one and is heard again immediately, and
//! the identity key signs once per transport key, not per message.
//!
//! Round-2 packages carry secret shares. Between real nodes they travel
//! inside the authenticated TLS channel; the simulation sends them in the
//! clear point to point.

use borsh::{BorshDeserialize, BorshSerialize};
use sha2::{Digest, Sha256};
use types::{PublicKey, Signature};

pub type NodeId = u32;
pub type Epoch = u64;

/// A node's transport key for one epoch, certified by its identity key.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct TransportCert {
    pub node: NodeId,
    pub epoch: Epoch,
    pub key: PublicKey,
    /// Identity signature over [`TransportCert::message`].
    pub sig: Vec<u8>,
}

impl TransportCert {
    pub fn message(node: NodeId, epoch: Epoch, key: &PublicKey) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"vtob/kms/v1/transport-cert");
        h.update(node.to_be_bytes());
        h.update(epoch.to_be_bytes());
        h.update(key);
        h.finalize().into()
    }
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub enum Body {
    /// DKG round 1 for `target`'s key: the sender's VSS commitment and proof
    /// of possession (a serialized `round1::Package`), and the certificate
    /// of the transport key it will use in `target`.
    Round1 {
        target: Epoch,
        attempt: u8,
        package: Vec<u8>,
        next: TransportCert,
    },
    /// DKG round 2: the sender's share for `to` (a serialized
    /// `round2::Package`). Point to point.
    Round2 {
        target: Epoch,
        attempt: u8,
        to: NodeId,
        package: Vec<u8>,
    },
    /// "I have no valid share from `against`." The accused must reveal it.
    Complaint {
        target: Epoch,
        attempt: u8,
        against: NodeId,
    },
    /// The accused dealer's answer: the share for `to`, in public.
    Reveal {
        target: Epoch,
        attempt: u8,
        to: NodeId,
        package: Vec<u8>,
    },
    /// A relayed copy of another node's broadcast (round 1, complaint or
    /// reveal), so that what one honest node saw in time, all do.
    Echo(Box<Envelope>),
    /// The sender's signature linking `hash`, its announcement for
    /// `target`, to the chain.
    Link {
        target: Epoch,
        hash: [u8; 32],
        link: Box<crate::chain::LinkSig>,
    },
}

impl Body {
    pub fn target(&self) -> Epoch {
        match self {
            Body::Round1 { target, .. }
            | Body::Round2 { target, .. }
            | Body::Complaint { target, .. }
            | Body::Reveal { target, .. } => *target,
            Body::Echo(e) => e.body.target(),
            Body::Link { target, .. } => *target,
        }
    }
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub from: NodeId,
    pub cert: TransportCert,
    pub body: Body,
    /// Transport-key signature over (from, body).
    pub sig: Signature,
}

impl Envelope {
    pub fn signing_message(from: NodeId, body: &Body) -> Vec<u8> {
        let mut m = b"vtob/kms/v1/envelope".to_vec();
        m.extend(from.to_be_bytes());
        m.extend(borsh::to_vec(body).expect("encodable"));
        m
    }

    pub fn id(&self) -> [u8; 32] {
        Sha256::digest(borsh::to_vec(self).expect("encodable")).into()
    }
}
