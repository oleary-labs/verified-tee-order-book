//! One KMS node's epoch state machine, sans IO: [`Node::tick`] and
//! [`Node::handle`] take time and messages, and return [`Action`]s for the
//! shell (or the simulation) to carry out.
//!
//! During epoch e the node takes part in generating epoch e+1's key:
//!
//! 1. **Snapshot** the membership (and threshold t = floor(2n/3) + 1).
//! 2. **Attempt k** of the DKG (FROST's Pedersen DKG with proofs of
//!    possession), with the members still eligible:
//!    - round 1: broadcast a VSS commitment; every node echoes what it sees,
//!      so all honest nodes hold the same packages, and two different
//!      packages from one node prove it equivocated;
//!    - round 2: send each participant its share;
//!    - complaints: a participant without a valid share from a dealer
//!      complains in public; the dealer must reveal that share in public;
//!      a share that then verifies is used, otherwise the dealer is faulty.
//!
//!    Anyone missing in round 1, equivocating, or proven faulty is excluded
//!    and the attempt reruns (FROST's DKG needs every participant's share,
//!    so a rerun is how a participant is dropped), up to
//!    [`Params::max_attempts`].
//! 3. **Announce and link**: every honest node builds the same announcement
//!    from the public transcript (naming the previous announcement) and
//!    signs its hash with its identity key: a link ([`crate::chain`]). Nodes
//!    exchange link signatures peer to peer.
//! 4. **Ready** once t members of the previous announcement signed the same
//!    hash; the node then publishes the link (the notaries sequence it) and
//!    a checkpoint for the registry. **Failed** if no announcement got there
//!    by the deadline, in which case epoch e's key is extended once.
//!
//! **Schedule.** Epoch e+1's DKG runs in a window that ends when e+1
//! starts ([`Params`] gives each step as a lead time before that start).
//! Epochs follow the registry's schedule: fixed-length epochs from the last
//! anchor. An **emergency epoch** (a registry call, say after a security
//! upgrade) adds an anchor: epoch c+1 starts `lead` from now, and whatever
//! the nodes had agreed for c+1 or later is dropped and generated afresh.
//!
//! **Identity.** A node's identity key doesn't survive a restart (TDX keeps
//! nothing). A restarted node makes a fresh key and registers it with its
//! operator's pre-signed ticket and an attestation binding the key
//! ([`crate::rekey`]). Until the registry shows the new key it takes no
//! part; peers leave out of the membership snapshot any member whose
//! registered key isn't attested to their policy.
//!
//! Safety doesn't depend on timing: an epoch is ready only on t link
//! signatures, and an honest member signs one announcement per (epoch,
//! generation), so there is at most one valid announcement while at most f
//! members are faulty. Liveness assumes messages arrive within a
//! round ([`Params::round_ms`]) and fewer than a third of members are faulty.

use std::collections::{BTreeMap, BTreeSet};

use crypto::sig::Keypair;
use frost::Identifier;
use frost::keys::dkg::{self, round1, round2};
use frost::keys::{KeyPackage, SecretShare};
use frost_p256 as frost;
use kms_identity::message::Context;
use rand_core::RngCore;
use sha2::{Digest, Sha256};

use crate::announce::{Announcement, Listed};
use crate::chain::{Chain, ChainLink, Credential, LinkSig, link_digest};
use crate::identity::Identity;
use crate::msg::{Body, Envelope, Epoch, NodeId, TransportCert};
use crate::rekey::{self, Ticket};
use crate::rng::SeededRng;

/// Timing, in milliseconds. Each step of generating epoch e's key is a
/// lead time before e starts, so the same window serves a scheduled epoch
/// and an emergency one.
#[derive(Clone, Debug)]
pub struct Params {
    pub epoch_ms: u64,
    /// When the membership for the next epoch is fixed.
    pub snapshot_lead: u64,
    /// When attempt 0 of the DKG starts.
    pub dkg_lead: u64,
    /// Length of each DKG round. Liveness needs messages (and their echoes)
    /// to arrive within one.
    pub round_ms: u64,
    /// DKG attempts per epoch; at least f + 2 are allowed for n members
    /// (f = (n-1)/3). A faulty member that sends its round-1 package to one
    /// honest node, late, costs an attempt for itself and another for that
    /// node, whose view diverged.
    pub max_attempts: u8,
    /// Posts after this are too late.
    pub post_lead: u64,
    /// No valid announcement by this point fails the epoch.
    pub ready_lead: u64,
    /// How long a share is kept after its epoch ends (0: erased at once).
    pub retention_ms: u64,
}

impl Params {
    /// Proportional timing: snapshot at 40% of the previous epoch, DKG at
    /// 50%, posts by 75%, ready by 95%. For the simulations' short epochs;
    /// real deployments use [`Params::windowed`].
    pub fn for_epoch(epoch_ms: u64, round_ms: u64) -> Params {
        Params {
            epoch_ms,
            snapshot_lead: epoch_ms * 60 / 100,
            dkg_lead: epoch_ms * 50 / 100,
            round_ms,
            max_attempts: 3,
            post_lead: epoch_ms * 25 / 100,
            ready_lead: epoch_ms * 5 / 100,
            retention_ms: 0,
        }
    }

    /// How many DKG attempts fit between the DKG's start and the link
    /// deadline. Liveness with f faulty members needs f + 2: each fault can
    /// surface in a different attempt (found by the soak).
    pub fn attempts_that_fit(&self) -> u64 {
        self.dkg_lead.saturating_sub(self.post_lead) / (3 * self.round_ms).max(1)
    }

    /// The default: a fixed window of `window_ms` (30 minutes in the design)
    /// before each epoch, whatever its length. Snapshot at the window's
    /// start, DKG from 5/6 of it before, posts due by 5/12, ready by 1/12.
    /// An emergency epoch takes one window.
    pub fn windowed(epoch_ms: u64, round_ms: u64, window_ms: u64) -> Params {
        Params {
            epoch_ms,
            snapshot_lead: window_ms,
            dkg_lead: window_ms * 5 / 6,
            round_ms,
            max_attempts: 3,
            post_lead: window_ms * 5 / 12,
            ready_lead: window_ms / 12,
            retention_ms: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub id: NodeId,
    /// The identity key as the registry knows it (scheme 0: an address).
    pub identity: Vec<u8>,
    /// The operator's address, which signs re-key tickets.
    pub operator: Vec<u8>,
    /// Re-keys so far (the next ticket's rotation number).
    pub rotations: u64,
    /// The attestation registered with the key (`None`: registered by the
    /// admin at genesis).
    pub evidence: Option<attest::Evidence>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub epoch: Epoch,
    pub generation: u64,
    pub hash: [u8; 32],
}

/// The registry's schedule: from `start`, epoch `epoch` and its successors
/// follow every `epoch_ms`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Anchor {
    pub epoch: Epoch,
    pub start: u64,
}

/// What the node knows of the registry (fed by the shell; step 4 makes
/// this a peer-agreed view).
#[derive(Clone, Debug, Default)]
pub struct ChainView {
    pub members: Vec<Member>,
    pub policy: [u8; 32],
    /// Emergency epochs, in order (none: epoch e starts at e * epoch_ms).
    pub anchors: Vec<Anchor>,
    /// Links as the notaries sequenced them (append-only, unverified: each
    /// node verifies them itself).
    pub archive: Vec<ChainLink>,
    /// The registry's latest checkpoint.
    pub checkpoint: Option<Checkpoint>,
    /// Approved TD operators' addresses: a TD needs a ticket from one.
    pub td_operators: Vec<Vec<u8>>,
}

#[derive(Clone, Debug)]
pub enum Action {
    /// Send to every other member.
    Broadcast(Envelope),
    Send {
        to: NodeId,
        env: Envelope,
    },
    /// Publish a ready link, for the notaries to sequence.
    Publish(Box<ChainLink>),
    /// Submit a checkpoint to the registry (any account may carry it):
    /// signatures by members whose registered keys signed the link.
    Checkpoint {
        epoch: Epoch,
        generation: u64,
        hash: [u8; 32],
        sigs: Vec<(NodeId, Vec<u8>)>,
    },
    /// Register a fresh identity key (after a restart): any account may
    /// submit it; the ticket authorizes it, the evidence attests it.
    Rekey {
        node: NodeId,
        address: Vec<u8>,
        ticket: Ticket,
        evidence: Box<attest::Evidence>,
    },
    Log(String),
}

/// How an epoch's key ended up, from this node's point of view.
#[derive(Clone, Debug)]
pub enum Outcome {
    Ready {
        hash: [u8; 32],
        /// This node's share, if it is a holder in the valid announcement
        /// (and until it is retired).
        share: Option<Box<KeyPackage>>,
        /// The announcement, if this node built the valid one.
        announcement: Option<Box<Announcement>>,
    },
    /// No valid announcement; the previous epoch's key covers this one.
    Extended { from: Epoch },
    /// No key at all: new sessions stop.
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Waiting,
    Round1,
    Round2,
    Complaints,
    Done,
    Failed,
}

struct Seen1 {
    package: round1::Package,
    next: TransportCert,
}

struct Run {
    members: Vec<Member>,
    t: u16,
    eligible: BTreeSet<NodeId>,
    faulty: BTreeSet<NodeId>,
    attempt: u8,
    phase: Phase,
    /// Started after the DKG began (a restart): watches posts, holds no share.
    observer: bool,
    r1: BTreeMap<NodeId, Seen1>,
    equivocators: BTreeSet<NodeId>,
    r1_secret: Option<round1::SecretPackage>,
    r2_secret: Option<round2::SecretPackage>,
    r2_out: BTreeMap<NodeId, round2::Package>,
    r2_in: BTreeMap<NodeId, round2::Package>,
    complaints: BTreeSet<(NodeId, NodeId)>,
    reveals: BTreeMap<(NodeId, NodeId), round2::Package>,
    /// Messages for a later attempt, held until it starts.
    early: Vec<Envelope>,
    result: Option<(KeyPackage, Announcement, [u8; 32])>,
    signed: bool,
}

/// How long a release nonce stays valid.
const RELEASE_NONCE_MS: u64 = 60_000;

/// How long a node waits for its re-key to land before sending it again.
const REKEY_RETRY_MS: u64 = 5_000;

/// What a node starts with.
pub struct Setup {
    pub me: NodeId,
    pub params: Params,
    /// `Some`: the key the registry already has (genesis). `None`: a
    /// restart; the node makes a fresh key and re-keys with `ticket`.
    pub identity: Option<Identity>,
    /// The operator's standing ticket for the node's next rotation.
    pub ticket: Option<Ticket>,
    /// Quotes this instance, binding its new key.
    pub quoter: Option<Box<dyn attest::Quoter>>,
    /// What a member's attestation must satisfy.
    pub policy: attest::Policy,
    /// What a TD's attestation must satisfy to receive shares.
    pub td_policy: attest::Policy,
    /// The trust roots a TD must have booted with to receive shares: the
    /// order book's chain and genesis committee, and the custody genesis
    /// ([`attest::td_report_data`]). Production: from the registry.
    pub td_roots: [u8; 32],
    /// Host provenance lookups, for policies with providers.
    pub registry: Box<dyn attest::HostRegistry>,
    pub ctx: Context,
    /// The announcement the node's chain starts from (genesis).
    pub genesis: Announcement,
    pub seed: Vec<u8>,
    pub now: u64,
}

pub fn identifier(node: NodeId) -> Identifier {
    Identifier::try_from(u16::try_from(node + 1).expect("node IDs below 65535")).expect("non-zero")
}

pub fn threshold(n: usize) -> u16 {
    (2 * n / 3 + 1) as u16
}

pub struct Node {
    pub me: NodeId,
    params: Params,
    identity: Identity,
    ticket: Option<Ticket>,
    quoter: Option<Box<dyn attest::Quoter>>,
    policy: attest::Policy,
    td_policy: attest::Policy,
    td_roots: [u8; 32],
    registry: Box<dyn attest::HostRegistry>,
    /// Release nonces issued: nonce => when.
    nonces: BTreeMap<[u8; 32], u64>,
    rekey_sent: Option<u64>,
    /// The ticket and attestation for this boot's key, for signing links
    /// from an announcement that lists an older key.
    credential: Option<Credential>,
    /// The verified announcement chain.
    announcements: Chain,
    /// How much of the archive has been read.
    archive_seen: usize,
    /// Link signatures heard: epoch => hash => node => signature.
    links: BTreeMap<Epoch, BTreeMap<[u8; 32], BTreeMap<NodeId, LinkSig>>>,
    /// Members' attested keys, checked once: (node, key) => verdict.
    attested: BTreeMap<(NodeId, Vec<u8>), bool>,
    /// Transport certificates already checked against an identity.
    certs: BTreeSet<[u8; 32]>,
    ctx: Context,
    rng: SeededRng,
    now: u64,
    started_at: u64,
    chain: ChainView,
    /// Transport keys by epoch: (seed, certificate).
    keys: BTreeMap<Epoch, ([u8; 32], TransportCert)>,
    runs: BTreeMap<Epoch, Run>,
    outcomes: BTreeMap<Epoch, Outcome>,
    relayed: BTreeSet<[u8; 32]>,
    out: Vec<Action>,
}

impl Node {
    pub fn new(s: Setup) -> Node {
        let mut rng = SeededRng::new(&s.seed);
        let identity = s.identity.unwrap_or_else(|| Identity::from_seed(rng.bytes32()));
        Node {
            me: s.me,
            params: s.params,
            identity,
            ticket: s.ticket,
            quoter: s.quoter,
            policy: s.policy,
            td_policy: s.td_policy,
            td_roots: s.td_roots,
            registry: s.registry,
            nonces: BTreeMap::new(),
            rekey_sent: None,
            credential: None,
            announcements: Chain::new(s.ctx, s.genesis),
            archive_seen: 0,
            links: BTreeMap::new(),
            attested: BTreeMap::new(),
            certs: BTreeSet::new(),
            ctx: s.ctx,
            rng,
            now: s.now,
            started_at: s.now,
            chain: ChainView::default(),
            keys: BTreeMap::new(),
            runs: BTreeMap::new(),
            outcomes: BTreeMap::new(),
            relayed: BTreeSet::new(),
            out: Vec::new(),
        }
    }

    /// This node's address (its identity key).
    pub fn address(&self) -> Vec<u8> {
        self.identity.public()
    }

    /// Whether the registry shows this node's current key.
    pub fn registered(&self) -> bool {
        let me = self.address();
        self.chain.members.iter().any(|m| m.id == self.me && m.identity == me)
    }

    /// A fresh, single-use nonce for a TD's release request. Expires after
    /// a minute.
    pub fn release_nonce(&mut self, now: u64) -> [u8; 32] {
        self.nonces.retain(|_, t| now < *t + RELEASE_NONCE_MS);
        let n = self.rng.bytes32();
        self.nonces.insert(n, now);
        n
    }

    /// A TD's release request: checks this node's nonce, the TD operator's
    /// ticket and the quote (against the TD policy, at `unix_secs`), then
    /// seals this node's share of each requested epoch it holds (current or
    /// next) to the TD's wrapping key, with its registration signature.
    pub fn release(
        &mut self,
        req: &crate::release::ReleaseRequest,
        now: u64,
        unix_secs: u64,
        rng: &mut crypto::rng::TestRng,
    ) -> Result<Vec<crate::release::Release>, String> {
        use crate::release::{RELEASE_INFO, Release, registration_message, report_data, seal_aad};
        let mine = req
            .nonces
            .iter()
            .find(|(n, _)| *n == self.me)
            .map(|(_, v)| *v)
            .ok_or("no nonce of ours in the request")?;
        let issued = self
            .nonces
            .remove(&mine)
            .ok_or("unknown, expired or already used nonce")?;
        if now >= issued + RELEASE_NONCE_MS {
            return Err("expired nonce".into());
        }
        if !req.ticket.valid(&self.ctx, &self.chain.td_operators, &req.output_key) {
            return Err("no valid ticket from a listed TD operator".into());
        }
        if req.roots != self.td_roots {
            return Err("the TD booted with other trust roots".into());
        }
        let a = attest::verify(
            &req.evidence,
            &self.td_policy,
            &report_data(req),
            unix_secs,
            &*self.registry,
        )
        .map_err(|e| format!("attestation: {e:?}"))?;
        let current = self.epoch_of(now);
        let mut out = Vec::new();
        for &e in &req.epochs {
            // The current and next epochs, and the previous one while its
            // shares are retained (a TD replaying from a recent snapshot).
            if e + 1 < current || e > current + 1 {
                continue;
            }
            let Some(Outcome::Ready {
                hash, share: Some(kp), ..
            }) = self.outcomes.get(&e)
            else {
                continue;
            };
            let Some(ann) = self.announcements.best(e).filter(|x| x.hash() == *hash) else {
                continue;
            };
            // Sign with the transport key the announcement lists for us.
            let Some((seed, cert)) = self.keys.get(&e) else {
                continue;
            };
            if !ann.transport.iter().any(|(n, k)| *n == self.me && *k == cert.key) {
                continue;
            }
            let share = kp.signing_share().serialize();
            let (enc, sealed) = crypto::wrap::seal(&req.wrap_key, RELEASE_INFO, &seal_aad(e, self.me), &share, rng)
                .map_err(|_| "bad wrapping key")?;
            let reg = registration_message(&self.ctx, e, &req.output_key, &a.measurement, a.mock);
            out.push(Release {
                epoch: e,
                node: self.me,
                enc,
                sealed,
                measurement: a.measurement,
                mock: a.mock,
                reg_sig: Keypair::from_seed(*seed).sign(&reg),
            });
        }
        if out.is_empty() {
            return Err(format!("no share of epochs {:?} (current {current})", req.epochs));
        }
        Ok(out)
    }

    /// The verified announcement chain.
    pub fn announcements(&self) -> &Chain {
        &self.announcements
    }

    pub fn outcome(&self, epoch: Epoch) -> Option<&Outcome> {
        self.outcomes.get(&epoch)
    }

    pub fn outcomes(&self) -> &BTreeMap<Epoch, Outcome> {
        &self.outcomes
    }

    /// The registry view changed (new posts, membership).
    pub fn set_chain(&mut self, view: ChainView) -> Vec<Action> {
        if view.anchors != self.chain.anchors
            && let Some(a) = view.anchors.last().copied()
        {
            // An emergency epoch: what was agreed for it, or later, is void.
            self.runs.retain(|e, _| *e < a.epoch);
            self.outcomes.retain(|e, _| *e < a.epoch);
            self.log(format!("emergency: epoch {} starts at {}", a.epoch, a.start));
        }
        self.chain = view;
        // Links the notaries sequenced: a restarted or late node catches up
        // from here.
        let fresh: Vec<ChainLink> = self.chain.archive[self.archive_seen.min(self.chain.archive.len())..].to_vec();
        self.archive_seen = self.chain.archive.len();
        for l in fresh {
            if let Err(e) = self.announcements.add(&l) {
                self.log(format!("archive: link for epoch {} refused: {e}", l.announcement.epoch));
            }
        }
        self.check_ready();
        std::mem::take(&mut self.out)
    }

    fn epoch_of(&self, t: u64) -> Epoch {
        epoch_of(&self.chain.anchors, self.params.epoch_ms, t)
    }

    fn epoch_start(&self, e: Epoch) -> u64 {
        epoch_start(&self.chain.anchors, self.params.epoch_ms, e)
    }

    /// How many emergency anchors apply to epoch `e`.
    fn generation(&self, e: Epoch) -> u64 {
        self.chain.anchors.iter().filter(|a| a.epoch <= e).count() as u64
    }

    /// Start of attempt `k` of the DKG for `target` (which runs in target-1).
    fn attempt_start(&self, target: Epoch, k: u8) -> u64 {
        (self.epoch_start(target) + u64::from(k) * 3 * self.params.round_ms).saturating_sub(self.params.dkg_lead)
    }

    /// Whether a member's registered key is attested to this node's policy,
    /// appraised at `at_ms` (the start of the epoch being prepared, so every
    /// node appraises at the same time).
    fn is_attested(&mut self, m: &Member, at_ms: u64) -> bool {
        let Some(evidence) = &m.evidence else { return true };
        let key = (m.id, m.identity.clone());
        if let Some(v) = self.attested.get(&key) {
            return *v;
        }
        let rd = rekey::report_data(&self.ctx, m.id, &m.identity);
        let ok = match attest::verify(evidence, &self.policy, &rd, at_ms / 1000, &*self.registry) {
            Ok(_) => true,
            Err(e) => {
                self.log(format!("member {}: key not attested: {e:?}", m.id));
                false
            }
        };
        self.attested.insert(key, ok);
        ok
    }

    /// Checks a transport certificate against an identity, once per
    /// (identity, certificate): an ECDSA recovery per message would dominate.
    fn cert_ok(&mut self, identity: &[u8], cert: &TransportCert) -> bool {
        let mut h = Sha256::new();
        h.update(identity);
        h.update(borsh::to_vec(cert).expect("encodable"));
        let id: [u8; 32] = h.finalize().into();
        if self.certs.contains(&id) {
            return true;
        }
        let ok = Identity::verify(
            identity,
            &TransportCert::message(cert.node, cert.epoch, &cert.key),
            &cert.sig,
        );
        if ok {
            self.certs.insert(id);
        }
        ok
    }

    /// A restarted node registers its fresh key, and asks again until the
    /// registry shows it.
    fn rekey_tick(&mut self) {
        if self.chain.members.is_empty() || self.rekey_sent.is_some_and(|t| self.now < t + REKEY_RETRY_MS) {
            return;
        }
        let Some(ticket) = self.ticket.clone() else {
            if self.rekey_sent.is_none() {
                self.log("not registered and no ticket: waiting for the operator".into());
                self.rekey_sent = Some(self.now);
            }
            return;
        };
        let address = self.address();
        let rd = rekey::report_data(&self.ctx, self.me, &address);
        let evidence = match self.quoter.as_ref().map(|q| q.evidence(rd)) {
            Some(Ok(e)) => e,
            Some(Err(e)) => {
                self.log(format!("re-key: quoting failed: {e}"));
                return;
            }
            None => return,
        };
        self.rekey_sent = Some(self.now);
        self.credential = Some(Credential {
            identity: address.clone(),
            ticket: ticket.clone(),
            evidence: evidence.clone(),
        });
        self.log(format!("re-keying (rotation {})", ticket.rotation));
        self.out.push(Action::Rekey {
            node: self.me,
            address,
            ticket,
            evidence: Box::new(evidence),
        });
    }

    fn log(&mut self, s: String) {
        self.out.push(Action::Log(format!("node {}: {s}", self.me)));
    }

    /// This node's transport key for epoch `e`, certified by its identity.
    fn transport(&mut self, e: Epoch) -> (Keypair, TransportCert) {
        if !self.keys.contains_key(&e) {
            let seed = self.rng.bytes32();
            let key = Keypair::from_seed(seed).public();
            let sig = self.identity.sign(&TransportCert::message(self.me, e, &key));
            let cert = TransportCert {
                node: self.me,
                epoch: e,
                key,
                sig,
            };
            self.keys.insert(e, (seed, cert));
        }
        let (seed, cert) = &self.keys[&e];
        (Keypair::from_seed(*seed), cert.clone())
    }

    /// Signs a body with the current transport key. Public for the
    /// simulation's adversarial nodes.
    pub fn envelope(&mut self, body: Body) -> Envelope {
        let e = self.epoch_of(self.now);
        let (kp, cert) = self.transport(e);
        let sig = kp.sign(&Envelope::signing_message(self.me, &body));
        Envelope {
            from: self.me,
            cert,
            body,
            sig,
        }
    }

    /// Signs a link to `hash`, with a credential if the announcement it
    /// links from lists an older key for this node. Public for the
    /// simulation's adversarial nodes.
    pub fn sign_link(&self, epoch: Epoch, hash: [u8; 32]) -> Option<LinkSig> {
        let prev = self.announcements.latest_before(epoch)?;
        let listed = prev.member(self.me)?;
        let credential = if listed.identity == self.address() {
            None
        } else {
            Some(Box::new(self.credential.clone()?))
        };
        Some(LinkSig {
            node: self.me,
            sig: self.identity.sign(&link_digest(&self.ctx, self.me, epoch, &hash)),
            credential,
        })
    }

    pub fn tick(&mut self, now: u64) -> Vec<Action> {
        self.now = now;
        if !self.registered() {
            self.rekey_tick();
            return std::mem::take(&mut self.out);
        }
        let target = self.epoch_of(now) + 1;
        let snapshot = self.epoch_start(target).saturating_sub(self.params.snapshot_lead);
        if now >= snapshot && !self.runs.contains_key(&target) && !self.outcomes.contains_key(&target) {
            self.start_run(target);
        }
        let targets: Vec<Epoch> = self.runs.keys().copied().collect();
        for t in targets {
            self.drive(t);
        }
        self.check_ready();
        self.retire();
        std::mem::take(&mut self.out)
    }

    fn start_run(&mut self, target: Epoch) {
        let mut members = Vec::new();
        let at = self.epoch_start(target);
        for m in self.chain.members.clone() {
            if self.is_attested(&m, at) {
                members.push(m);
            }
        }
        members.sort_by_key(|m| m.id);
        if !members.iter().any(|m| m.id == self.me) {
            return;
        }
        let t = threshold(members.len());
        // A node that (re)started after the DKG began can't take part: it
        // watches the posts instead.
        let observer = self.started_at > self.attempt_start(target, 0);
        self.runs.insert(
            target,
            Run {
                eligible: members.iter().map(|m| m.id).collect(),
                members,
                t,
                faulty: BTreeSet::new(),
                attempt: 0,
                phase: Phase::Waiting,
                observer,
                r1: BTreeMap::new(),
                equivocators: BTreeSet::new(),
                r1_secret: None,
                r2_secret: None,
                r2_out: BTreeMap::new(),
                r2_in: BTreeMap::new(),
                complaints: BTreeSet::new(),
                reveals: BTreeMap::new(),
                early: Vec::new(),
                result: None,
                signed: false,
            },
        );
        if observer {
            self.log(format!("epoch {target}: started late, observing"));
        }
        let f = (self.runs[&target].members.len().saturating_sub(1) / 3) as u64;
        if self.params.attempts_that_fit() < f + 2 {
            self.log(format!(
                "epoch {target}: the DKG window fits {} attempts; {} faults need {}",
                self.params.attempts_that_fit(),
                f,
                f + 2
            ));
        }
    }

    fn participant(&self, target: Epoch) -> bool {
        self.runs
            .get(&target)
            .is_some_and(|r| !r.observer && r.eligible.contains(&self.me))
    }

    fn drive(&mut self, target: Epoch) {
        let Some(run) = self.runs.get(&target) else { return };
        let (phase, attempt) = (run.phase, run.attempt);
        let start = self.attempt_start(target, attempt);
        let r = self.params.round_ms;
        match phase {
            Phase::Waiting if self.now >= start => self.begin_attempt(target),
            Phase::Round1 if self.now >= start + r => self.end_round1(target),
            Phase::Round2 if self.now >= start + 2 * r => self.end_round2(target),
            Phase::Complaints if self.now >= start + 3 * r => self.end_complaints(target),
            Phase::Done => self.maybe_sign(target),
            _ => {}
        }
    }

    fn begin_attempt(&mut self, target: Epoch) {
        let participant = self.participant(target);
        let run = self.runs.get_mut(&target).expect("run");
        run.phase = Phase::Round1;
        let (n, t) = (run.eligible.len() as u16, run.t);
        if n < t {
            run.phase = Phase::Failed;
            let attempt = run.attempt;
            self.log(format!(
                "epoch {target}: only {n} eligible, need {t}; attempt {attempt} fails"
            ));
            return;
        }
        // A node that would send its round-1 package late (a stalled or
        // starved process) sits this attempt out. Sent near the deadline, it
        // would reach some peers in time and others not, splitting them into
        // two attempts that exclude each other (found by the soak). Silent,
        // it is missing for everyone alike. The ordered round-1 log removes
        // this for good, including a deliberately late sender.
        let start = self.attempt_start(target, self.runs[&target].attempt);
        let late = self.now > start + self.params.round_ms / 2;
        if participant && late {
            self.log(format!(
                "epoch {target}: too late for this attempt's round 1; sitting it out"
            ));
        }
        if participant && !late {
            match dkg::part1(identifier(self.me), n, t, &mut self.rng) {
                Ok((secret, package)) => {
                    let attempt = self.runs[&target].attempt;
                    let (_, next) = self.transport(target);
                    self.runs.get_mut(&target).expect("run").r1_secret = Some(secret);
                    let body = Body::Round1 {
                        target,
                        attempt,
                        package: package.serialize().expect("serializable"),
                        next,
                    };
                    let env = self.envelope(body);
                    self.accept(env.clone());
                    self.out.push(Action::Broadcast(env));
                }
                Err(e) => self.log(format!("epoch {target}: part1 failed: {e}")),
            }
        }
        // Messages for this attempt that arrived early.
        let early = std::mem::take(&mut self.runs.get_mut(&target).expect("run").early);
        for env in early {
            self.accept(env);
        }
    }

    fn rerun(&mut self, target: Epoch, exclude: BTreeSet<NodeId>, why: &str) {
        let f = (self.runs[&target].members.len().saturating_sub(1) / 3) as u8;
        let max = self.params.max_attempts.max(f + 2);
        let run = self.runs.get_mut(&target).expect("run");
        run.faulty.extend(exclude.iter().copied());
        for x in &exclude {
            run.eligible.remove(x);
        }
        run.attempt += 1;
        let attempt = run.attempt;
        run.r1.clear();
        run.equivocators.clear();
        run.r1_secret = None;
        run.r2_secret = None;
        run.r2_out.clear();
        run.r2_in.clear();
        run.complaints.clear();
        run.reveals.clear();
        run.phase = if attempt >= max { Phase::Failed } else { Phase::Waiting };
        self.log(format!(
            "epoch {target}: {why}; excluding {exclude:?}; attempt {attempt}"
        ));
    }

    fn end_round1(&mut self, target: Epoch) {
        let participant = self.participant(target);
        let run = &self.runs[&target];
        let missing: BTreeSet<NodeId> = run
            .eligible
            .iter()
            .filter(|m| !run.r1.contains_key(m))
            .copied()
            .collect();
        let bad: BTreeSet<NodeId> = run.equivocators.intersection(&run.eligible).copied().collect();
        if !missing.is_empty() || !bad.is_empty() {
            let why = format!("round 1: missing {missing:?}, equivocating {bad:?}");
            self.rerun(target, missing.union(&bad).copied().collect(), &why);
            return;
        }
        if !participant {
            self.runs.get_mut(&target).expect("run").phase = Phase::Round2;
            return;
        }
        let others: BTreeMap<Identifier, round1::Package> = run
            .r1
            .iter()
            .filter(|(id, _)| **id != self.me)
            .map(|(id, s)| (identifier(*id), s.package.clone()))
            .collect();
        let secret = self.runs.get_mut(&target).expect("run").r1_secret.take();
        let Some(secret) = secret else {
            self.runs.get_mut(&target).expect("run").phase = Phase::Round2;
            return;
        };
        match dkg::part2(secret, &others) {
            Ok((secret2, packages)) => {
                let attempt = self.runs[&target].attempt;
                let ids: BTreeMap<Identifier, NodeId> = self.runs[&target]
                    .eligible
                    .iter()
                    .map(|id| (identifier(*id), *id))
                    .collect();
                let mut out = BTreeMap::new();
                for (ident, pkg) in packages {
                    let to = ids[&ident];
                    let body = Body::Round2 {
                        target,
                        attempt,
                        to,
                        package: pkg.serialize().expect("serializable"),
                    };
                    let env = self.envelope(body);
                    self.out.push(Action::Send { to, env });
                    out.insert(to, pkg);
                }
                let run = self.runs.get_mut(&target).expect("run");
                run.r2_secret = Some(secret2);
                run.r2_out = out;
                run.phase = Phase::Round2;
                // Complaints that arrived before these shares existed.
                let pending: Vec<NodeId> = run
                    .complaints
                    .iter()
                    .filter(|(_, against)| *against == self.me)
                    .map(|(accuser, _)| *accuser)
                    .collect();
                for accuser in pending {
                    self.reveal_to(target, accuser);
                }
            }
            Err(e) => {
                // A bad proof of possession is public: every honest node
                // finds the same culprit.
                let culprits = self.culprits(target, &e);
                self.rerun(target, culprits, &format!("part2: {e}"));
            }
        }
    }

    fn culprits(&self, target: Epoch, e: &frost::Error) -> BTreeSet<NodeId> {
        let ids: BTreeMap<Identifier, NodeId> = self.runs[&target]
            .eligible
            .iter()
            .map(|id| (identifier(*id), *id))
            .collect();
        e.culprits().iter().filter_map(|c| ids.get(c).copied()).collect()
    }

    /// Whether `share` (dealt by `dealer` to `to`) matches the dealer's
    /// round-1 commitment.
    fn share_valid(&self, target: Epoch, dealer: NodeId, to: NodeId, share: &round2::Package) -> bool {
        let Some(seen) = self.runs[&target].r1.get(&dealer) else {
            return false;
        };
        SecretShare::new(
            identifier(to),
            *share.signing_share(),
            seen.package.commitment().clone(),
        )
        .verify()
        .is_ok()
    }

    fn end_round2(&mut self, target: Epoch) {
        if self.participant(target) && self.runs[&target].r2_secret.is_some() {
            let attempt = self.runs[&target].attempt;
            let dealers: Vec<NodeId> = self.runs[&target]
                .eligible
                .iter()
                .copied()
                .filter(|d| *d != self.me)
                .collect();
            for d in dealers {
                let ok = self.runs[&target]
                    .r2_in
                    .get(&d)
                    .is_some_and(|s| self.share_valid(target, d, self.me, s));
                if !ok {
                    let env = self.envelope(Body::Complaint {
                        target,
                        attempt,
                        against: d,
                    });
                    self.accept(env.clone());
                    self.out.push(Action::Broadcast(env));
                }
            }
        }
        self.runs.get_mut(&target).expect("run").phase = Phase::Complaints;
    }

    fn end_complaints(&mut self, target: Epoch) {
        let run = &self.runs[&target];
        let mut faulty = BTreeSet::new();
        for (accuser, accused) in &run.complaints {
            if !run.eligible.contains(accused) {
                continue;
            }
            let resolved = run
                .reveals
                .get(&(*accused, *accuser))
                .is_some_and(|s| self.share_valid(target, *accused, *accuser, s));
            if !resolved {
                faulty.insert(*accused);
            }
        }
        if !faulty.is_empty() {
            self.rerun(target, faulty, "complaints unresolved");
            return;
        }
        if !self.participant(target) || run.r2_secret.is_none() {
            self.runs.get_mut(&target).expect("run").phase = Phase::Done;
            return;
        }
        // Use revealed shares where this node complained.
        let mut shares: BTreeMap<Identifier, round2::Package> = BTreeMap::new();
        for d in run.eligible.iter().filter(|d| **d != self.me) {
            let s = run
                .reveals
                .get(&(*d, self.me))
                .or_else(|| run.r2_in.get(d))
                .expect("every share is held or revealed after complaints");
            shares.insert(identifier(*d), s.clone());
        }
        let others: BTreeMap<Identifier, round1::Package> = run
            .r1
            .iter()
            .filter(|(id, _)| **id != self.me)
            .map(|(id, s)| (identifier(*id), s.package.clone()))
            .collect();
        match dkg::part3(run.r2_secret.as_ref().expect("checked"), &others, &shares) {
            Ok((key, public)) => {
                let a = self.announcement(target, &public);
                let h = a.hash();
                let attempt = run.attempt;
                self.log(format!(
                    "epoch {target}: key ready after attempt {attempt}; announcement {:02x?}",
                    &h[..4]
                ));
                let run = self.runs.get_mut(&target).expect("run");
                run.result = Some((key, a, h));
                run.phase = Phase::Done;
                self.maybe_sign(target);
            }
            Err(e) => {
                let culprits = self.culprits(target, &e);
                self.rerun(target, culprits, &format!("part3: {e}"));
            }
        }
    }

    fn announcement(&self, target: Epoch, public: &frost::keys::PublicKeyPackage) -> Announcement {
        let run = &self.runs[&target];
        let mut transcript = Sha256::new();
        for (id, s) in &run.r1 {
            transcript.update(id.to_be_bytes());
            transcript.update(s.package.serialize().expect("serializable"));
        }
        let ids: BTreeMap<Identifier, NodeId> = run.eligible.iter().map(|id| (identifier(*id), *id)).collect();
        Announcement {
            chain_id: self.ctx.chain_id,
            registry: self.ctx.registry,
            epoch: target,
            generation: self.generation(target),
            prev: self.announcements.latest_before(target).map(|a| (a.epoch, a.hash())),
            start_ms: self.epoch_start(target),
            members: run
                .members
                .iter()
                .map(|m| Listed {
                    id: m.id,
                    identity: m.identity.clone(),
                    operator: m.operator.clone(),
                    rotations: m.rotations,
                })
                .collect(),
            holders: run.eligible.iter().copied().collect(),
            threshold: run.t,
            policy: self.chain.policy,
            custodian_policy: serde_json::to_vec(&self.policy).expect("serializable"),
            transport: run.r1.iter().map(|(id, s)| (*id, s.next.key)).collect(),
            group_key: public.verifying_key().serialize().expect("serializable"),
            verifying_shares: public
                .verifying_shares()
                .iter()
                .map(|(i, v)| (ids[i], v.serialize().expect("serializable")))
                .collect(),
            transcript: transcript.finalize().into(),
        }
    }

    /// Signs the link to this node's announcement and sends it to peers.
    fn maybe_sign(&mut self, target: Epoch) {
        let deadline = self.epoch_start(target).saturating_sub(self.params.post_lead);
        let run = &self.runs[&target];
        if run.signed || self.now > deadline {
            return;
        }
        let Some((_, _, h)) = &run.result else { return };
        let h = *h;
        self.runs.get_mut(&target).expect("run").signed = true;
        let Some(link) = self.sign_link(target, h) else {
            self.log(format!(
                "epoch {target}: can't sign the link (no previous announcement or credential)"
            ));
            return;
        };
        self.on_link(target, h, link.clone());
        let env = self.envelope(Body::Link {
            target,
            hash: h,
            link: Box::new(link),
        });
        self.out.push(Action::Broadcast(env));
    }

    /// A link signature from a peer (or this node). Checked when the link is
    /// assembled; one per node per announcement.
    fn on_link(&mut self, target: Epoch, hash: [u8; 32], link: LinkSig) {
        self.links
            .entry(target)
            .or_default()
            .entry(hash)
            .or_default()
            .entry(link.node)
            .or_insert(link);
    }

    fn check_ready(&mut self) {
        let targets: Vec<Epoch> = self.runs.keys().copied().collect();
        for target in targets {
            if self.outcomes.contains_key(&target) {
                continue;
            }
            let generation = self.generation(target);
            // Ready from the chain (assembled here, or from the archive).
            let mut ready = self
                .announcements
                .best(target)
                .filter(|a| a.generation == generation)
                .map(|a| a.hash());
            if ready.is_none() {
                ready = self.assemble(target, generation);
            }
            // Peers' link can arrive before this node has finished its own
            // share (a slow or starved process). If the announcement counts
            // it as a holder and its DKG is still running, wait for its
            // share rather than mark the epoch ready without it (found in
            // the devnet under load); but no later than the epoch's start.
            if ready.is_some_and(|h| self.still_computing(target, h)) {
                continue;
            }
            if let Some(hash) = ready {
                let run = self.runs.get_mut(&target).expect("run");
                let mine = run.result.take().filter(|(_, _, h)| *h == hash);
                let (share, announcement) = match mine {
                    Some((k, a, _)) => (Some(Box::new(k)), Some(Box::new(a))),
                    None => (None, None),
                };
                let holder = share.is_some();
                self.outcomes.insert(
                    target,
                    Outcome::Ready {
                        hash,
                        share,
                        announcement,
                    },
                );
                self.log(format!("epoch {target}: ready (holder: {holder})"));
            } else if self.now >= self.epoch_start(target).saturating_sub(self.params.ready_lead) {
                let outcome = match self.outcomes.get(&(target - 1)) {
                    Some(Outcome::Ready { .. }) => Outcome::Extended { from: target - 1 },
                    _ => Outcome::Failed,
                };
                self.log(format!("epoch {target}: no valid announcement; {outcome:?}"));
                self.outcomes.insert(target, outcome);
            }
        }
    }

    /// Whether this node is a holder of the announcement `hash` for
    /// `target` whose own DKG result isn't in yet.
    fn still_computing(&self, target: Epoch, hash: [u8; 32]) -> bool {
        let Some(run) = self.runs.get(&target) else {
            return false;
        };
        let busy = !run.observer && run.result.is_none() && !matches!(run.phase, Phase::Done | Phase::Failed);
        busy && self.now < self.epoch_start(target)
            && self
                .announcements
                .best(target)
                .is_some_and(|a| a.hash() == hash && a.holders.contains(&self.me))
    }

    /// Tries to complete the link to this node's own announcement for
    /// `target` from the signatures heard. On success the link joins the
    /// chain and is published, with a checkpoint for the registry.
    fn assemble(&mut self, target: Epoch, generation: u64) -> Option<[u8; 32]> {
        let (_, a, hash) = self.runs.get(&target)?.result.as_ref()?;
        let (a, hash) = (a.clone(), *hash);
        if a.generation != generation {
            return None;
        }
        let prev = self.announcements.latest_before(target)?.clone();
        let need = prev.threshold as usize;
        let sigs: Vec<LinkSig> = self.links.get(&target)?.get(&hash)?.values().cloned().collect();
        if sigs.len() < need {
            return None;
        }
        let link = ChainLink { announcement: a, sigs };
        if self.announcements.add(&link).is_err() {
            return None;
        }
        // For the registry: only signatures by keys it has (a member that
        // re-keyed since signing no longer counts there).
        let registered: BTreeMap<NodeId, Vec<u8>> =
            self.chain.members.iter().map(|m| (m.id, m.identity.clone())).collect();
        let sigs = link
            .sigs
            .iter()
            .filter(|s| {
                let key = match &s.credential {
                    Some(c) => Some(&c.identity),
                    None => prev.member(s.node).map(|m| &m.identity),
                };
                key.is_some_and(|k| registered.get(&s.node) == Some(k))
            })
            .map(|s| (s.node, s.sig.clone()))
            .collect();
        self.out.push(Action::Checkpoint {
            epoch: target,
            generation,
            hash,
            sigs,
        });
        self.out.push(Action::Publish(Box::new(link)));
        Some(hash)
    }

    fn retire(&mut self) {
        let now = self.now;
        let keep = self.params.retention_ms;
        let ends: BTreeMap<Epoch, u64> = self.outcomes.keys().map(|e| (*e, self.epoch_start(e + 1))).collect();
        for (e, o) in self.outcomes.iter_mut() {
            if let Outcome::Ready { share, .. } = o
                && share.is_some()
                && now >= ends[e] + keep
            {
                *share = None;
            }
        }
        // Finished runs are only needed until their outcome is known.
        let done: Vec<Epoch> = self.outcomes.keys().copied().collect();
        for e in done {
            self.runs.remove(&e);
        }
        let current = self.epoch_of(now);
        self.keys.retain(|e, _| *e + 1 >= current);
    }

    /// A message from the network.
    pub fn handle(&mut self, env: Envelope) -> Vec<Action> {
        match env.body.clone() {
            Body::Echo(inner) => self.accept(*inner),
            // Self-verifying: checked when the link is assembled.
            Body::Link { target, hash, link } => {
                if self.registered() {
                    self.on_link(target, hash, *link);
                    self.check_ready();
                }
            }
            _ => self.accept(env),
        }
        std::mem::take(&mut self.out)
    }

    /// Checks a message's certificate and signature against the run's
    /// membership snapshot.
    fn authentic(&mut self, env: &Envelope, target: Epoch) -> bool {
        let Some(identity) = self.runs[&target]
            .members
            .iter()
            .find(|m| m.id == env.from)
            .map(|m| m.identity.clone())
        else {
            return false;
        };
        env.cert.node == env.from
            && env.cert.epoch + 1 == target
            && self.cert_ok(&identity, &env.cert)
            && crypto::sig::verify(&env.cert.key, &Envelope::signing_message(env.from, &env.body), &env.sig)
    }

    fn accept(&mut self, env: Envelope) {
        if !self.registered() {
            return;
        }
        let target = env.body.target();
        if !self.runs.contains_key(&target) || !self.authentic(&env, target) {
            return;
        }
        let run = &self.runs[&target];
        let attempt = match &env.body {
            Body::Round1 { attempt, .. }
            | Body::Round2 { attempt, .. }
            | Body::Complaint { attempt, .. }
            | Body::Reveal { attempt, .. } => *attempt,
            Body::Echo(_) | Body::Link { .. } => return,
        };
        if attempt > run.attempt {
            self.runs.get_mut(&target).expect("run").early.push(env);
            return;
        }
        if attempt < run.attempt || !run.eligible.contains(&env.from) {
            return;
        }
        let sender_identity = run
            .members
            .iter()
            .find(|m| m.id == env.from)
            .map(|m| m.identity.clone())
            .unwrap_or_default();
        // Relay every broadcast once, so what one honest node saw, all do.
        let broadcast = !matches!(env.body, Body::Round2 { .. });
        if broadcast && env.from != self.me && self.relayed.insert(env.id()) {
            let echo = self.envelope(Body::Echo(Box::new(env.clone())));
            self.out.push(Action::Broadcast(echo));
        }
        let me = self.me;
        let participant = self.participant(target);
        match env.body {
            Body::Round1 { package, next, .. } => {
                let Ok(pkg) = round1::Package::deserialize(&package) else {
                    return;
                };
                let next_ok = next.node == env.from && next.epoch == target && self.cert_ok(&sender_identity, &next);
                if !next_ok {
                    return;
                }
                let run = self.runs.get_mut(&target).expect("run");
                match run.r1.get(&env.from) {
                    Some(seen) if seen.package != pkg => {
                        run.equivocators.insert(env.from);
                    }
                    Some(_) => {}
                    None => {
                        run.r1.insert(env.from, Seen1 { package: pkg, next });
                    }
                }
            }
            Body::Round2 { to, package, .. } if to == me => {
                if let Ok(pkg) = round2::Package::deserialize(&package) {
                    self.runs
                        .get_mut(&target)
                        .expect("run")
                        .r2_in
                        .entry(env.from)
                        .or_insert(pkg);
                }
            }
            Body::Complaint { against, .. } => {
                // Only against a member still dealing in this attempt (and
                // not oneself): a complaint against one already excluded
                // would otherwise "exclude" it again, rerunning every
                // attempt (found by the soak).
                let run = self.runs.get_mut(&target).expect("run");
                if against == env.from || !run.eligible.contains(&against) {
                    return;
                }
                let fresh = run.complaints.insert((env.from, against));
                if fresh && against == me && participant {
                    self.reveal_to(target, env.from);
                }
            }
            Body::Reveal { to, package, .. } => {
                if let Ok(pkg) = round2::Package::deserialize(&package) {
                    self.runs
                        .get_mut(&target)
                        .expect("run")
                        .reveals
                        .entry((env.from, to))
                        .or_insert(pkg);
                }
            }
            _ => {}
        }
    }

    /// Reveals, in public, the share this node dealt to `accuser`. Does
    /// nothing if round 2 hasn't produced it yet; it is revealed then.
    fn reveal_to(&mut self, target: Epoch, accuser: NodeId) {
        let run = &self.runs[&target];
        let Some(share) = run.r2_out.get(&accuser) else { return };
        let body = Body::Reveal {
            target,
            attempt: run.attempt,
            to: accuser,
            package: share.serialize().expect("serializable"),
        };
        let reveal = self.envelope(body);
        self.accept(reveal.clone());
        self.out.push(Action::Broadcast(reveal));
    }

    /// For the simulation's adversarial nodes: this node's round-1 secret
    /// state is replaced, so it can be made to equivocate.
    pub fn current_attempt(&self, target: Epoch) -> Option<(u8, usize, u16)> {
        self.runs.get(&target).map(|r| (r.attempt, r.eligible.len(), r.t))
    }

    pub fn rng(&mut self) -> &mut dyn RngCore {
        &mut self.rng
    }
}

/// The epoch at time `t` under the registry's schedule.
pub fn epoch_of(anchors: &[Anchor], epoch_ms: u64, t: u64) -> Epoch {
    let mut e = t / epoch_ms;
    for a in anchors {
        if t >= a.start {
            e = a.epoch + (t - a.start) / epoch_ms;
        } else {
            // Before an anchor, the epoch before it lasts until it.
            e = e.min(a.epoch - 1);
        }
    }
    e
}

/// When epoch `e` starts under the registry's schedule.
pub fn epoch_start(anchors: &[Anchor], epoch_ms: u64, e: Epoch) -> u64 {
    anchors
        .iter()
        .rev()
        .find(|a| a.epoch <= e)
        .map_or(e * epoch_ms, |a| a.start + (e - a.epoch) * epoch_ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedule_with_an_emergency_anchor() {
        let len = 100;
        assert_eq!(epoch_of(&[], len, 250), 2);
        assert_eq!(epoch_start(&[], len, 3), 300);
        // At t = 230 (epoch 2), epoch 3 is moved to start at 260.
        let a = [Anchor { epoch: 3, start: 260 }];
        assert_eq!(epoch_of(&a, len, 259), 2);
        assert_eq!(epoch_of(&a, len, 260), 3);
        assert_eq!(epoch_of(&a, len, 359), 3);
        assert_eq!(epoch_of(&a, len, 360), 4);
        assert_eq!(epoch_start(&a, len, 2), 200);
        assert_eq!(epoch_start(&a, len, 3), 260);
        assert_eq!(epoch_start(&a, len, 5), 460);
        // An anchor later than the old schedule: epoch 2 stretches to it.
        let b = [Anchor { epoch: 3, start: 340 }];
        assert_eq!(epoch_of(&b, len, 320), 2);
        assert_eq!(epoch_of(&b, len, 340), 3);
        // Two emergencies.
        let c = [Anchor { epoch: 3, start: 260 }, Anchor { epoch: 4, start: 300 }];
        assert_eq!(epoch_of(&c, len, 299), 3);
        assert_eq!(epoch_of(&c, len, 300), 4);
        assert_eq!(epoch_start(&c, len, 5), 400);
    }
}
