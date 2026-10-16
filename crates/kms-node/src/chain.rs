//! The announcement chain, and the verifier custodians, TDs and clients
//! share.
//!
//! Each announcement names the one before it. It is valid once `threshold`
//! members *of that previous announcement* have signed its hash: a link.
//! Nobody needs the registry to check a link; the previous announcement
//! says who may sign, and what for.
//!
//! **Who may sign for a slot.** The identity key the previous announcement
//! lists for it, or a new key for that slot carrying a [`Credential`]: a
//! re-key ticket signed by the operator the previous announcement lists, for
//! the listed rotation or a later one, and an attestation that the new key
//! is in an image the previous announcement's custodian policy approves. A
//! restarted node signs that way; after a fleet-wide restart every member
//! does. The ticket matters: anyone can launch an approved image, so an
//! attestation alone would let anyone stand up a fake set.
//!
//! **One per epoch, unless replaced.** Two sets of `threshold` signers
//! overlap in an honest member, which signs once per (epoch, generation),
//! so a fork needs more than f faulty members. An emergency epoch raises
//! the generation; a later generation of the same epoch replaces the
//! earlier one.

use std::collections::BTreeMap;

use borsh::{BorshDeserialize, BorshSerialize};
use kms_identity::message::{Context, Kind, digest};

use crate::announce::Announcement;
use crate::identity::Identity;
use crate::msg::{Epoch, NodeId};
use crate::rekey::{self, Ticket};

/// How a node's new key (one the previous announcement doesn't list) is
/// authorized to sign for its slot.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct Credential {
    pub identity: Vec<u8>,
    pub ticket: Ticket,
    pub evidence: attest::Evidence,
}

/// One member's signature on a link.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct LinkSig {
    pub node: NodeId,
    /// Over `digest(node, Link, epoch, H(announcement))`, as the registry
    /// checks a checkpoint.
    pub sig: Vec<u8>,
    pub credential: Option<Box<Credential>>,
}

/// An announcement with the signatures that link it to its predecessor:
/// what custodians publish, the notaries sequence and clients walk.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct ChainLink {
    pub announcement: Announcement,
    pub sigs: Vec<LinkSig>,
}

/// What a member signs to link `hash` (epoch `epoch`) to the chain.
pub fn link_digest(ctx: &Context, node: NodeId, epoch: Epoch, hash: &[u8; 32]) -> [u8; 32] {
    digest(ctx, node, Kind::Link, epoch, hash)
}

/// The key `s` signs with for its slot, if `prev` allows it: the listed one,
/// or a new one with a valid credential.
pub fn signer_key(ctx: &Context, prev: &Announcement, next_start_ms: u64, s: &LinkSig) -> Result<Vec<u8>, String> {
    let m = prev.member(s.node).ok_or("not a member of the previous announcement")?;
    let Some(c) = &s.credential else {
        return Ok(m.identity.clone());
    };
    if c.ticket.node != s.node || c.ticket.rotation < m.rotations {
        return Err("ticket for another node or an earlier rotation".into());
    }
    if !c.ticket.signed_by(ctx, &m.operator) {
        return Err("ticket not signed by the listed operator".into());
    }
    let policy: attest::Policy =
        serde_json::from_slice(&prev.custodian_policy).map_err(|e| format!("custodian policy: {e}"))?;
    let rd = rekey::report_data(ctx, s.node, &c.identity);
    // Offline: this runs in pre-validation, which must not do I/O. A
    // credential still needs t custodians' signatures on the link, and
    // custodians check each other's keys with host provenance.
    attest::verify_offline(&c.evidence, &policy, &rd, next_start_ms / 1000)
        .map_err(|e| format!("attestation: {e:?}"))?;
    Ok(c.identity.clone())
}

/// How many distinct slots of `prev` validly signed `next`'s hash.
pub fn count_signers(ctx: &Context, prev: &Announcement, next: &Announcement, sigs: &[LinkSig]) -> usize {
    let hash = next.hash();
    let mut slots = std::collections::BTreeSet::new();
    for s in sigs {
        if slots.contains(&s.node) {
            continue;
        }
        let Ok(key) = signer_key(ctx, prev, next.start_ms, s) else {
            continue;
        };
        if Identity::verify(&key, &link_digest(ctx, s.node, next.epoch, &hash), &s.sig) {
            slots.insert(s.node);
        }
    }
    slots.len()
}

/// A verified chain from a pinned announcement.
#[derive(Clone, Debug)]
pub struct Chain {
    ctx: Context,
    /// Every verified announcement, by hash.
    known: BTreeMap<[u8; 32], ChainLink>,
}

impl Chain {
    /// Starts from a pinned announcement (genesis, or any one the caller
    /// trusts).
    pub fn new(ctx: Context, pin: Announcement) -> Chain {
        let mut known = BTreeMap::new();
        known.insert(
            pin.hash(),
            ChainLink {
                announcement: pin,
                sigs: Vec::new(),
            },
        );
        Chain { ctx, known }
    }

    /// Adds a link if it verifies against an announcement already in the
    /// chain. Returns whether it was new.
    pub fn add(&mut self, link: &ChainLink) -> Result<bool, String> {
        let a = &link.announcement;
        let hash = a.hash();
        if self.known.contains_key(&hash) {
            return Ok(false);
        }
        if a.chain_id != self.ctx.chain_id || a.registry != self.ctx.registry {
            return Err("another registry".into());
        }
        let (pe, ph) = a.prev.ok_or("no previous announcement")?;
        let prev = &self.known.get(&ph).ok_or("previous announcement unknown")?.announcement;
        if prev.epoch != pe || a.epoch <= pe {
            return Err("epochs out of order".into());
        }
        let n = count_signers(&self.ctx, prev, a, &link.sigs);
        if n < prev.threshold as usize {
            return Err(format!("{n} valid signers, need {}", prev.threshold));
        }
        if let Some(other) = self.best(a.epoch)
            && other.generation == a.generation
        {
            return Err(format!(
                "fork: two announcements for epoch {} generation {}",
                a.epoch, a.generation
            ));
        }
        self.known.insert(hash, link.clone());
        Ok(true)
    }

    /// The valid announcement for `epoch`: the latest generation.
    pub fn best(&self, epoch: Epoch) -> Option<&Announcement> {
        self.known
            .values()
            .map(|l| &l.announcement)
            .filter(|a| a.epoch == epoch)
            .max_by_key(|a| a.generation)
    }

    /// The latest valid announcement before `epoch`: what the next link must
    /// come from.
    pub fn latest_before(&self, epoch: Epoch) -> Option<&Announcement> {
        self.known
            .values()
            .map(|l| &l.announcement)
            .filter(|a| a.epoch < epoch)
            .max_by_key(|a| (a.epoch, a.generation))
    }

    /// The newest valid announcement.
    pub fn head(&self) -> &Announcement {
        self.known
            .values()
            .map(|l| &l.announcement)
            .max_by_key(|a| (a.epoch, a.generation))
            .expect("the pin")
    }

    pub fn link(&self, hash: &[u8; 32]) -> Option<&ChainLink> {
        self.known.get(hash)
    }

    /// The links along the best chain, oldest first, excluding the pin: what
    /// a client walking from the same pin needs.
    pub fn path(&self) -> Vec<ChainLink> {
        let mut out = Vec::new();
        let mut at = self.head().hash();
        while let Some(l) = self.known.get(&at) {
            let Some((_, prev)) = l.announcement.prev else { break };
            out.push(l.clone());
            at = prev;
        }
        out.reverse();
        out
    }
}
