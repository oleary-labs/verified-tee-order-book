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
//! 3. **Announce and post**: every honest node builds the same announcement
//!    from the public transcript and posts its hash, signed by its identity
//!    key.
//! 4. **Ready** once t members posted the same hash; **failed** if none did
//!    by the deadline, in which case epoch e's key is extended once.
//!
//! Safety doesn't depend on timing: an epoch is ready only on t identical
//! posts, and the registry takes one post per node per epoch, so there is at
//! most one valid announcement. Liveness assumes messages arrive within a
//! round ([`Params::round_ms`]) and fewer than a third of members are faulty.

use std::collections::{BTreeMap, BTreeSet};

use crypto::sig::Keypair;
use frost::Identifier;
use frost::keys::dkg::{self, round1, round2};
use frost::keys::{KeyPackage, SecretShare};
use frost_p256 as frost;
use kms_identity::message::{Context, Kind};
use rand_core::RngCore;
use sha2::{Digest, Sha256};

use crate::announce::Announcement;
use crate::escrow::{self, Ticket};
use crate::identity::Identity;
use crate::msg::{Body, Envelope, Epoch, NodeId, RecoverRequest, TransportCert, Wire};
use crate::rng::SeededRng;

/// Timing within an epoch, in milliseconds from its start.
#[derive(Clone, Debug)]
pub struct Params {
    pub epoch_ms: u64,
    /// When the membership for the next epoch is fixed.
    pub snapshot_at: u64,
    /// When attempt 0 of the DKG starts.
    pub dkg_at: u64,
    /// Length of each DKG round. Liveness needs messages (and their echoes)
    /// to arrive within one.
    pub round_ms: u64,
    /// DKG attempts per epoch; at least f + 2 are allowed for n members
    /// (f = (n-1)/3). A faulty member that sends its round-1 package to one
    /// honest node, late, costs an attempt for itself and another for that
    /// node, whose view diverged.
    pub max_attempts: u8,
    /// Posts after this are too late.
    pub post_by: u64,
    /// No valid announcement by this point fails the epoch.
    pub ready_by: u64,
    /// How long a share is kept after its epoch ends (0: erased at once).
    pub retention_ms: u64,
}

impl Params {
    /// The research doc's proportions for a given epoch length.
    pub fn for_epoch(epoch_ms: u64, round_ms: u64) -> Params {
        Params {
            epoch_ms,
            snapshot_at: epoch_ms * 40 / 100,
            dkg_at: epoch_ms * 50 / 100,
            round_ms,
            max_attempts: 3,
            post_by: epoch_ms * 75 / 100,
            ready_by: epoch_ms * 95 / 100,
            retention_ms: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub id: NodeId,
    /// The identity key as the registry knows it (scheme 0: an address).
    pub identity: Vec<u8>,
    /// The operator's key, which authorizes recovering this node's identity.
    pub operator: types::PublicKey,
}

/// What the node knows of the registry (fed by the shell; step 4 makes
/// this a peer-agreed view).
#[derive(Clone, Debug, Default)]
pub struct ChainView {
    pub members: Vec<Member>,
    pub policy: [u8; 32],
    /// Accepted posts: epoch => node => announcement hash.
    pub posts: BTreeMap<Epoch, BTreeMap<NodeId, [u8; 32]>>,
}

#[derive(Clone, Debug)]
pub enum Action {
    /// Send to every other member.
    Broadcast(Envelope),
    Send {
        to: NodeId,
        env: Envelope,
    },
    /// Submit a post to the registry (any account may carry it).
    Post {
        node: NodeId,
        epoch: Epoch,
        announcement: [u8; 32],
        signature: Vec<u8>,
    },
    /// Ask every other member for this node's escrowed identity shares.
    Recover(Box<RecoverRequest>),
    /// Write this blob (encrypted) to the node's own disk, replacing the last.
    Persist(Vec<u8>),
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
    target: Epoch,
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
    posted: bool,
}

struct Recovery {
    wrap: crypto::wrap::WrapKey,
    wrap_pub: [u8; 32],
    last_sent: Option<u64>,
    /// holder => (version, share)
    shares: BTreeMap<NodeId, (u64, Vec<u8>)>,
}

struct Escrow {
    version: u64,
    holders: Vec<NodeId>,
    shares: BTreeMap<NodeId, Vec<u8>>,
    /// The epoch the shares were last (re)sent in.
    sent_in: Epoch,
}

/// How long a recovering node waits before asking again.
const RECOVER_RETRY_MS: u64 = 2_000;

/// What a node starts with.
pub struct Setup {
    pub me: NodeId,
    pub params: Params,
    /// `Some` on first boot; `None` after a restart (recovered from peers).
    pub identity: Option<Identity>,
    /// The operator's authorization to recover (needed when `identity` is
    /// `None`).
    pub ticket: Option<Ticket>,
    /// Quotes this instance, for recovery requests.
    pub quoter: Option<Box<dyn attest::Quoter>>,
    /// What a peer's recovery attestation must satisfy.
    pub policy: attest::Policy,
    pub ctx: Context,
    pub seed: Vec<u8>,
    pub now: u64,
    /// What the node last persisted (encrypted under its identity).
    pub disk: Option<Vec<u8>>,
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
    identity: Option<Identity>,
    ticket: Option<Ticket>,
    quoter: Option<Box<dyn attest::Quoter>>,
    policy: attest::Policy,
    wrap_rng: crypto::rng::TestRng,
    recovery: Option<Recovery>,
    /// Escrow shares this node holds for others: owner => (version, share).
    held: BTreeMap<NodeId, (u64, Vec<u8>)>,
    disk: Option<Vec<u8>>,
    escrow: Option<Escrow>,
    recovered_version: u64,
    /// Transport certificates already checked: (node, epoch, key).
    certs: BTreeSet<(NodeId, Epoch, types::PublicKey)>,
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
        let wrap_rng = crypto::rng::TestRng::new(&rng.bytes32());
        Node {
            me: s.me,
            params: s.params,
            identity: s.identity,
            ticket: s.ticket,
            quoter: s.quoter,
            policy: s.policy,
            wrap_rng,
            recovery: None,
            held: BTreeMap::new(),
            disk: s.disk,
            escrow: None,
            recovered_version: 0,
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

    /// This node's address, once it has its identity.
    pub fn address(&self) -> Option<Vec<u8>> {
        self.identity.as_ref().map(Identity::public)
    }

    /// Owners whose escrow shares this node holds.
    pub fn holding(&self) -> Vec<NodeId> {
        self.held.keys().copied().collect()
    }

    pub fn outcome(&self, epoch: Epoch) -> Option<&Outcome> {
        self.outcomes.get(&epoch)
    }

    pub fn outcomes(&self) -> &BTreeMap<Epoch, Outcome> {
        &self.outcomes
    }

    /// The registry view changed (new posts, membership).
    pub fn set_chain(&mut self, view: ChainView) -> Vec<Action> {
        self.chain = view;
        self.check_ready();
        std::mem::take(&mut self.out)
    }

    fn epoch_of(&self, t: u64) -> Epoch {
        t / self.params.epoch_ms
    }

    fn epoch_start(&self, e: Epoch) -> u64 {
        e * self.params.epoch_ms
    }

    /// Start of attempt `k` of the DKG for `target` (which runs in target-1).
    fn attempt_start(&self, target: Epoch, k: u8) -> u64 {
        self.epoch_start(target - 1) + self.params.dkg_at + u64::from(k) * 3 * self.params.round_ms
    }

    fn log(&mut self, s: String) {
        self.out.push(Action::Log(format!("node {}: {s}", self.me)));
    }

    /// This node's transport key for epoch `e`, certified by its identity.
    fn transport(&mut self, e: Epoch) -> (Keypair, TransportCert) {
        if !self.keys.contains_key(&e) {
            let seed = self.rng.bytes32();
            let key = Keypair::from_seed(seed).public();
            let sig = self
                .identity
                .as_ref()
                .expect("only a node with its identity signs")
                .sign(&TransportCert::message(self.me, e, &key));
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

    /// Signs a registry post. Public for the simulation's adversarial nodes.
    pub fn sign_post(&self, epoch: Epoch, announcement: [u8; 32]) -> Vec<u8> {
        let d = kms_identity::message::digest(&self.ctx, self.me, Kind::Post, epoch, &announcement);
        self.identity
            .as_ref()
            .expect("only a node with its identity posts")
            .sign(&d)
    }

    pub fn tick(&mut self, now: u64) -> Vec<Action> {
        self.now = now;
        if self.identity.is_none() {
            self.recover_tick();
            return std::mem::take(&mut self.out);
        }
        self.maybe_escrow();
        let e = self.epoch_of(now);
        let off = now - self.epoch_start(e);
        let target = e + 1;
        if off >= self.params.snapshot_at && !self.runs.contains_key(&target) && !self.outcomes.contains_key(&target) {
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
        let mut members = self.chain.members.clone();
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
                target,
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
                posted: false,
            },
        );
        if observer {
            self.log(format!("epoch {target}: started late, observing"));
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
            Phase::Done => self.maybe_post(target),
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
        if participant {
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
                self.maybe_post(target);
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
            members: run.members.iter().map(|m| (m.id, m.identity.clone())).collect(),
            holders: run.eligible.iter().copied().collect(),
            threshold: run.t,
            policy: self.chain.policy,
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

    fn maybe_post(&mut self, target: Epoch) {
        let deadline = self.epoch_start(target - 1) + self.params.post_by;
        let run = &self.runs[&target];
        if run.posted || self.now > deadline {
            return;
        }
        let Some((_, _, h)) = &run.result else { return };
        let h = *h;
        let signature = self.sign_post(target, h);
        self.out.push(Action::Post {
            node: self.me,
            epoch: target,
            announcement: h,
            signature,
        });
        self.runs.get_mut(&target).expect("run").posted = true;
    }

    fn check_ready(&mut self) {
        let targets: Vec<Epoch> = self.runs.keys().copied().collect();
        for target in targets {
            if self.outcomes.contains_key(&target) {
                continue;
            }
            let t = self.runs[&target].t as usize;
            let mut counts: BTreeMap<[u8; 32], usize> = BTreeMap::new();
            for h in self.chain.posts.get(&target).into_iter().flat_map(|p| p.values()) {
                *counts.entry(*h).or_default() += 1;
            }
            if let Some((hash, _)) = counts.into_iter().find(|(_, c)| *c >= t) {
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
            } else if self.now >= self.epoch_start(target - 1) + self.params.ready_by {
                let outcome = match self.outcomes.get(&(target - 1)) {
                    Some(Outcome::Ready { .. }) => Outcome::Extended { from: target - 1 },
                    _ => Outcome::Failed,
                };
                self.log(format!("epoch {target}: no valid announcement; {outcome:?}"));
                self.outcomes.insert(target, outcome);
            }
        }
    }

    fn retire(&mut self) {
        let now = self.now;
        let (len, keep) = (self.params.epoch_ms, self.params.retention_ms);
        for (e, o) in self.outcomes.iter_mut() {
            if let Outcome::Ready { share, .. } = o
                && share.is_some()
                && now >= (e + 1) * len + keep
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
    pub fn handle(&mut self, wire: Wire) -> Vec<Action> {
        match wire {
            Wire::Recover(req) => self.on_recover_request(*req),
            Wire::Msg(env) => match env.body.clone() {
                Body::Echo(inner) => self.accept(*inner),
                Body::EscrowPut { .. } | Body::EscrowShare { .. } => self.on_escrow(*env),
                _ => self.accept(*env),
            },
        }
        std::mem::take(&mut self.out)
    }

    /// Checks a transport certificate against a member's identity (cached:
    /// recovering an ECDSA key per message would dominate).
    fn cert_ok(&mut self, identity: &[u8], cert: &TransportCert) -> bool {
        let key = (cert.node, cert.epoch, cert.key);
        if self.certs.contains(&key) {
            return true;
        }
        let ok = Identity::verify(
            identity,
            &TransportCert::message(cert.node, cert.epoch, &cert.key),
            &cert.sig,
        );
        if ok {
            self.certs.insert(key);
        }
        ok
    }

    /// An escrow message: from a member, with a certificate for the current
    /// (or an adjacent) epoch.
    fn escrow_authentic(&mut self, env: &Envelope) -> bool {
        let Some(m) = self.chain.members.iter().find(|m| m.id == env.from).cloned() else {
            return false;
        };
        let e = self.epoch_of(self.now);
        env.cert.node == env.from
            && env.cert.epoch + 1 >= e
            && env.cert.epoch <= e + 1
            && self.cert_ok(&m.identity, &env.cert)
            && crypto::sig::verify(&env.cert.key, &Envelope::signing_message(env.from, &env.body), &env.sig)
    }

    fn on_escrow(&mut self, env: Envelope) {
        if !self.escrow_authentic(&env) {
            return;
        }
        match env.body {
            Body::EscrowPut { owner, version, share } if owner == env.from && self.identity.is_some() => {
                if self.held.get(&owner).is_none_or(|(v, _)| *v <= version) {
                    self.held.insert(owner, (version, share));
                    self.persist();
                }
            }
            Body::EscrowShare {
                owner,
                version,
                enc,
                sealed,
            } if owner == self.me => {
                let Some(r) = self.recovery.as_mut() else { return };
                let aad = escrow_aad(owner, version);
                if let Ok(share) = r.wrap.open(escrow::SEAL_INFO, &aad, &enc, &sealed) {
                    r.shares.insert(env.from, (version, share));
                    self.try_finish_recovery();
                }
            }
            _ => {}
        }
    }

    fn persist(&mut self) {
        let Some(id) = self.identity.as_ref() else { return };
        let plain = borsh::to_vec(&self.held).expect("encodable");
        let sealed = escrow::seal_store(id.key(), &plain, &mut self.rng);
        self.out.push(Action::Persist(sealed));
    }

    /// Splits this node's identity among the other members, when it hasn't
    /// for the current membership; re-sends the shares once per epoch, so a
    /// peer that was down gets its share.
    fn maybe_escrow(&mut self) {
        let mut others: Vec<NodeId> = self
            .chain
            .members
            .iter()
            .map(|m| m.id)
            .filter(|id| *id != self.me)
            .collect();
        others.sort();
        if others.is_empty() {
            return;
        }
        let e = self.epoch_of(self.now);
        let fresh = self.escrow.as_ref().is_none_or(|x| x.holders != others);
        if fresh {
            let version = self.escrow.as_ref().map_or(self.recovered_version, |x| x.version) + 1;
            let min = escrow::threshold(self.chain.members.len());
            let id = self.identity.as_ref().expect("checked");
            let shares = escrow::split(id.key(), &others, min, &mut self.rng);
            self.escrow = Some(Escrow {
                version,
                holders: others,
                shares,
                sent_in: e,
            });
            self.log(format!("escrowed identity (version {version}, {min} needed)"));
        } else if self.escrow.as_ref().is_some_and(|x| x.sent_in == e) {
            return;
        }
        let x = self.escrow.as_mut().expect("set");
        x.sent_in = e;
        let (version, shares) = (x.version, x.shares.clone());
        for (to, share) in shares {
            let env = self.envelope(Body::EscrowPut {
                owner: self.me,
                version,
                share,
            });
            self.out.push(Action::Send { to, env });
        }
    }

    /// A node without its identity asks its peers, with an attestation and
    /// its operator's ticket, until enough of them answer.
    fn recover_tick(&mut self) {
        if self.chain.members.is_empty() {
            return;
        }
        let (Some(ticket), Some(_)) = (self.ticket.clone(), self.quoter.as_ref()) else {
            return;
        };
        if self.recovery.is_none() {
            let wrap = crypto::wrap::WrapKey::from_seed(&self.rng.bytes32());
            let wrap_pub = wrap.public();
            self.recovery = Some(Recovery {
                wrap,
                wrap_pub,
                last_sent: None,
                shares: BTreeMap::new(),
            });
        }
        let r = self.recovery.as_ref().expect("set");
        if r.last_sent.is_some_and(|t| self.now < t + RECOVER_RETRY_MS) {
            return;
        }
        let wrap_key = r.wrap_pub;
        let rd = escrow::report_data(self.me, &wrap_key, &ticket);
        let evidence = match self.quoter.as_ref().expect("checked").evidence(rd) {
            Ok(e) => e,
            Err(e) => {
                self.log(format!("recovery: quoting failed: {e}"));
                return;
            }
        };
        self.recovery.as_mut().expect("set").last_sent = Some(self.now);
        self.out.push(Action::Recover(Box::new(RecoverRequest {
            node: self.me,
            ticket,
            wrap_key,
            evidence,
        })));
    }

    fn try_finish_recovery(&mut self) {
        let Some(r) = self.recovery.as_ref() else { return };
        let Some(m) = self.chain.members.iter().find(|m| m.id == self.me) else {
            return;
        };
        let Ok(address) = <[u8; 20]>::try_from(m.identity.as_slice()) else {
            return;
        };
        let Some(version) = r.shares.values().map(|(v, _)| *v).max() else {
            return;
        };
        let shares: BTreeMap<NodeId, Vec<u8>> = r
            .shares
            .iter()
            .filter(|(_, (v, _))| *v == version)
            .map(|(h, (_, s))| (*h, s.clone()))
            .collect();
        let Some(key) = escrow::recover(&shares, &address) else {
            return;
        };
        self.identity = Some(Identity::from_key(key));
        self.recovered_version = version;
        self.recovery = None;
        self.started_at = self.now;
        // What this node held for others, from its own disk.
        if let Some(disk) = self.disk.take()
            && let Some(plain) = escrow::open_store(self.identity.as_ref().expect("set").key(), &disk)
            && let Ok(held) = borsh::from_slice::<BTreeMap<NodeId, (u64, Vec<u8>)>>(&plain)
        {
            for (owner, (v, s)) in held {
                if self.held.get(&owner).is_none_or(|(have, _)| *have < v) {
                    self.held.insert(owner, (v, s));
                }
            }
        }
        let n = shares.len();
        self.log(format!("recovered identity from {n} peers (version {version})"));
    }

    /// A peer asks for its escrowed shares: check its operator's ticket and
    /// its attestation, then seal the share to its one-time key.
    fn on_recover_request(&mut self, req: RecoverRequest) {
        if self.identity.is_none() {
            return;
        }
        let Some(m) = self.chain.members.iter().find(|m| m.id == req.node).cloned() else {
            return;
        };
        let Some((version, share)) = self.held.get(&req.node).cloned() else {
            return;
        };
        if req.ticket.node != req.node || !req.ticket.valid(&m.operator, self.now) {
            self.log(format!("recovery request from {}: bad ticket", req.node));
            return;
        }
        let rd = escrow::report_data(req.node, &req.wrap_key, &req.ticket);
        if let Err(e) = attest::verify(&req.evidence, &self.policy, &rd, self.now / 1000) {
            self.log(format!(
                "recovery request from {}: attestation refused: {e:?}",
                req.node
            ));
            return;
        }
        let aad = escrow_aad(req.node, version);
        let Ok((enc, sealed)) = crypto::wrap::seal(&req.wrap_key, escrow::SEAL_INFO, &aad, &share, &mut self.wrap_rng)
        else {
            return;
        };
        let env = self.envelope(Body::EscrowShare {
            owner: req.node,
            version,
            enc,
            sealed,
        });
        self.out.push(Action::Send { to: req.node, env });
    }

    /// Checks a message's certificate and signature against the run's
    /// membership snapshot.
    fn authentic(&self, env: &Envelope, run: &Run) -> bool {
        let Some(m) = run.members.iter().find(|m| m.id == env.from) else {
            return false;
        };
        env.cert.node == env.from
            && env.cert.epoch + 1 == run.target
            && Identity::verify(
                &m.identity,
                &TransportCert::message(env.from, env.cert.epoch, &env.cert.key),
                &env.cert.sig,
            )
            && crypto::sig::verify(&env.cert.key, &Envelope::signing_message(env.from, &env.body), &env.sig)
    }

    fn accept(&mut self, env: Envelope) {
        if self.identity.is_none() {
            return;
        }
        let Some(target) = env.body.target() else { return };
        let Some(run) = self.runs.get(&target) else { return };
        if !self.authentic(&env, run) {
            return;
        }
        let attempt = match &env.body {
            Body::Round1 { attempt, .. }
            | Body::Round2 { attempt, .. }
            | Body::Complaint { attempt, .. }
            | Body::Reveal { attempt, .. } => *attempt,
            Body::Echo(_) | Body::EscrowPut { .. } | Body::EscrowShare { .. } => return,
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
                let next_ok = next.node == env.from
                    && next.epoch == target
                    && Identity::verify(
                        &sender_identity,
                        &TransportCert::message(next.node, next.epoch, &next.key),
                        &next.sig,
                    );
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
                let fresh = self
                    .runs
                    .get_mut(&target)
                    .expect("run")
                    .complaints
                    .insert((env.from, against));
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

fn escrow_aad(owner: NodeId, version: u64) -> Vec<u8> {
    [&owner.to_be_bytes()[..], &version.to_be_bytes()].concat()
}
