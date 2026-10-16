//! Many KMS nodes, a network and a registry, in one deterministic process.
//!
//! - **Network:** each message is delivered after a random delay within
//!   `delay_ms`; a crashed node neither sends nor receives.
//! - **Registry:** accepts a checkpoint only with t valid signatures by
//!   members' registered keys, for a later (epoch, generation) than the last;
//!   it becomes visible to every node after `block_ms`.
//! - **Notaries:** sequence published links into an append-only archive,
//!   visible to every node after `block_ms`; nodes verify each link
//!   themselves.
//! - **Registry:** also takes re-keys (an operator ticket for the node's
//!   next rotation, with the new key's attestation) and emergency epochs.
//! - **Faults:** crashes (with optional restart, which loses all in-memory
//!   state, the identity key included), and adversarial [`Behaviour`]s applied to a node's outgoing
//!   actions: the node runs the honest code, and the simulation rewrites,
//!   drops or adds what it sends.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};

use frost_p256 as frost;
use kms_identity::message::Context;
use rand_core::RngCore;
use sha2::{Digest, Sha256};

use kms_identity::ecdsa::EcdsaKey;

use crate::announce::{Announcement, Listed};
use crate::chain::{ChainLink, link_digest};
use crate::identity::Identity;
use crate::msg::{Body, Envelope, Epoch, NodeId};
use crate::node::{Action, Anchor, ChainView, Checkpoint, Member, Node, Outcome, Params, Setup, identifier, threshold};
use crate::rekey::Ticket;
use crate::rng::SeededRng;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Behaviour {
    Honest,
    /// Never runs.
    Silent,
    /// Deals wrong shares to these nodes and refuses to reveal: excluded.
    BadShareTo(Vec<NodeId>),
    /// Deals wrong shares to these nodes, then reveals the right ones when
    /// they complain: recovered, not excluded.
    BadShareRevealed(Vec<NodeId>),
    /// Sends no share to these nodes and refuses to reveal: excluded.
    WithholdFrom(Vec<NodeId>),
    /// Sends one round-1 package to half the nodes and another to the rest.
    Equivocate,
    /// Complains about an honest node, which then reveals.
    FalseComplaint(NodeId),
    /// Signs a link to a hash that isn't the agreed announcement.
    WrongLink,
    /// Delivers its round-1 package to one honest node, just before the
    /// deadline, and to no one else: that node includes it, the rest
    /// exclude it, so their views diverge. Outside the timing assumption;
    /// safety must still hold.
    LateRound1,
}

#[derive(Clone, Debug)]
pub struct Crash {
    pub node: NodeId,
    pub at: u64,
    pub restart: Option<u64>,
    pub how: Restart,
}

/// How a crashed node comes back. It always comes back without its
/// identity key (TDX keeps nothing across a restart) and re-keys.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Restart {
    /// The same approved image, with its operator's ticket.
    #[default]
    Rekey,
    /// An upgraded image (also approved), with its operator's ticket.
    Upgrade,
    /// A ticket signed by some other key: the registry refuses it.
    BadTicket,
    /// A ticket for a later rotation: the registry refuses it.
    WrongRotation,
    /// An image whose measurement isn't approved: the registry takes the
    /// key, but peers leave it out of the membership.
    WrongImage,
}

/// An emergency epoch, called at `at`: the next epoch starts `lead` later.
#[derive(Clone, Copy, Debug)]
pub struct Emergency {
    pub at: u64,
    pub lead: u64,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub n: u32,
    pub seed: u64,
    /// Simulate epochs 0..=epochs (the DKG for epoch e runs during e-1).
    pub epochs: Epoch,
    pub params: Params,
    pub delay_ms: (u64, u64),
    pub block_ms: u64,
    pub tick_ms: u64,
    pub behaviours: BTreeMap<NodeId, Behaviour>,
    pub crashes: Vec<Crash>,
    pub emergencies: Vec<Emergency>,
    /// A TD asking the live custodians for keys, at these times.
    pub td_releases: Vec<TdRelease>,
    /// Nodes whose timers don't run for a while (a starved process): they
    /// still receive messages and chain updates.
    pub stalls: Vec<Stall>,
}

#[derive(Clone, Copy, Debug)]
pub struct Stall {
    pub node: NodeId,
    pub from: u64,
    pub until: u64,
}

/// A simulated TD's release round: it collects a nonce from every live
/// custodian, quotes once, asks for the current and next epochs, and
/// combines what comes back.
#[derive(Clone, Copy, Debug)]
pub struct TdRelease {
    pub at: u64,
    pub ticket: TdTicketKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TdTicketKind {
    /// From the listed TD operator.
    Listed,
    /// From a key that isn't listed.
    Unlisted,
    /// A listed operator's ticket for another output key.
    OtherKey,
    /// A valid ticket, but the TD booted with other trust roots (a host
    /// pointed it at another committee).
    OtherRoots,
}

/// What a TD release round got.
#[derive(Clone, Debug)]
pub struct ReleaseOutcome {
    pub at: u64,
    pub ticket: TdTicketKind,
    /// Epochs whose secret the TD reconstructed and matched to Y, with
    /// whether its registration for that epoch verifies.
    pub epochs: Vec<(Epoch, bool)>,
    /// Refusals, by custodian.
    pub refused: Vec<(NodeId, String)>,
}

impl Config {
    pub fn new(n: u32, seed: u64, epochs: Epoch) -> Config {
        Config {
            n,
            seed,
            epochs,
            params: Params::for_epoch(20_000, 400),
            delay_ms: (5, 60),
            block_ms: 500,
            tick_ms: 20,
            behaviours: BTreeMap::new(),
            crashes: Vec::new(),
            emergencies: Vec::new(),
            td_releases: Vec::new(),
            stalls: Vec::new(),
        }
    }

    pub fn behaviour(&self, id: NodeId) -> &Behaviour {
        self.behaviours.get(&id).unwrap_or(&Behaviour::Honest)
    }

    pub fn honest(&self, id: NodeId) -> bool {
        *self.behaviour(id) == Behaviour::Honest
    }
}

/// What the run produced, for the checks.
pub struct Report {
    /// Each node's outcomes at the end (restarted nodes: the last instance).
    pub outcomes: BTreeMap<NodeId, BTreeMap<Epoch, Outcome>>,
    /// Each running node's own address at the end.
    pub identities: BTreeMap<NodeId, Vec<u8>>,
    /// The registry's members at the end.
    pub members: Vec<Member>,
    pub anchors: Vec<Anchor>,
    /// For each epoch, how many running nodes still held a share of its key
    /// just before it ended.
    pub live_holders: BTreeMap<Epoch, usize>,
    /// The pinned announcement every node (and client) starts from.
    pub genesis: Announcement,
    /// Links the notaries sequenced, in order.
    pub archive: Vec<ChainLink>,
    /// Checkpoints the registry accepted, in order.
    pub checkpoints: Vec<Checkpoint>,
    /// TD release rounds, in order.
    pub releases: Vec<ReleaseOutcome>,
    /// Each running node's chain head at the end: (epoch, generation, hash).
    pub heads: BTreeMap<NodeId, (Epoch, u64, [u8; 32])>,
    pub messages: u64,
    pub bytes: u64,
    pub log: Vec<String>,
}

/// The trust roots the simulated TDs boot with.
fn td_roots(seed: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"sim td roots");
    h.update(seed.to_le_bytes());
    h.finalize().into()
}

fn td_operator(seed: u64) -> EcdsaKey {
    let mut h = Sha256::new();
    h.update(b"sim td operator");
    h.update(seed.to_le_bytes());
    let id = Identity::from_seed(h.finalize().into());
    EcdsaKey::from_bytes(&id.key().to_bytes()).expect("valid")
}

/// One TD release round against the running custodians.
#[allow(clippy::too_many_arguments)]
fn td_release_round(
    cfg: &Config,
    x: &TdRelease,
    nodes: &mut BTreeMap<NodeId, Node>,
    now: u64,
    ctx: &Context,
    anchors: &[Anchor],
    rng: &mut SeededRng,
) -> ReleaseOutcome {
    use crate::release::{RELEASE_INFO, ReleaseRequest, TdRegistration, TdTicket, reconstruct, report_data, seal_aad};
    let output = crypto::sig::Keypair::from_seed(rng.bytes32()).public();
    let wrap = crypto::wrap::WrapKey::from_seed(&rng.bytes32());
    let nonces: Vec<(NodeId, [u8; 32])> = nodes.iter_mut().map(|(id, n)| (*id, n.release_nonce(now))).collect();
    let ticket = match x.ticket {
        TdTicketKind::Listed | TdTicketKind::OtherRoots => TdTicket::issue(&td_operator(cfg.seed), 0, ctx, &output),
        TdTicketKind::Unlisted => TdTicket::issue(&EcdsaKey::from_bytes(&[0x42; 32]).expect("valid"), 0, ctx, &output),
        TdTicketKind::OtherKey => TdTicket::issue(&td_operator(cfg.seed), 0, ctx, &[0x99; 32]),
    };
    let epoch = crate::node::epoch_of(anchors, cfg.params.epoch_ms, now);
    let mut req = ReleaseRequest {
        epochs: vec![epoch, epoch + 1],
        evidence: attest::Quoter::evidence(&quoter(cfg.seed, APPROVED), [0; 64]).expect("mock quote"),
        output_key: output,
        tls_cert: b"cert".to_vec(),
        wrap_key: wrap.public(),
        nonces,
        ticket,
        roots: match x.ticket {
            TdTicketKind::OtherRoots => [0x77; 32],
            _ => td_roots(cfg.seed),
        },
    };
    req.evidence = attest::Quoter::evidence(&quoter(cfg.seed, APPROVED), report_data(&req)).expect("mock quote");
    let mut tdrng = crypto::rng::TestRng::new(&rng.bytes32());
    let mut shares: BTreeMap<Epoch, Vec<(NodeId, [u8; 32])>> = BTreeMap::new();
    let mut sigs: BTreeMap<Epoch, Vec<(NodeId, types::Signature)>> = BTreeMap::new();
    let mut measured = None;
    let mut refused = Vec::new();
    for (id, n) in nodes.iter_mut() {
        match n.release(&req, now, 0, &mut tdrng) {
            Ok(rels) => {
                for r in rels {
                    let Ok(pt) = wrap.open(RELEASE_INFO, &seal_aad(r.epoch, r.node), &r.enc, &r.sealed) else {
                        continue;
                    };
                    let Ok(s) = <[u8; 32]>::try_from(pt.as_slice()) else {
                        continue;
                    };
                    shares.entry(r.epoch).or_default().push((r.node, s));
                    sigs.entry(r.epoch).or_default().push((r.node, r.reg_sig));
                    measured = Some((r.measurement, r.mock));
                }
            }
            Err(e) => refused.push((*id, e)),
        }
    }
    // The TD checks against the announcement it learned from the chain.
    let chain = nodes.values().next().map(|n| n.announcements().clone());
    let mut epochs = Vec::new();
    for (e, s) in &shares {
        let Some(a) = chain.as_ref().and_then(|c| c.best(*e)) else {
            continue;
        };
        let Ok(scalar) = reconstruct(a, s) else { continue };
        let Some(es) = crypto::envelope::EpochSecret::from_scalar(*e as u16, &scalar) else {
            continue;
        };
        let y = crate::release::group_key_uncompressed(a).expect("valid group key");
        if es.public().pk != y {
            continue;
        }
        let (measurement, mock) = measured.expect("a release");
        let reg = TdRegistration {
            epoch: *e,
            output_key: output,
            measurement,
            mock,
            sigs: sigs[e].clone(),
        };
        epochs.push((*e, reg.verify(ctx, a)));
    }
    ReleaseOutcome {
        at: now,
        ticket: x.ticket,
        epochs,
        refused,
    }
}

fn operator(seed: u64, id: NodeId) -> EcdsaKey {
    let mut h = Sha256::new();
    h.update(b"sim operator");
    h.update(seed.to_le_bytes());
    h.update(id.to_le_bytes());
    let id = Identity::from_seed(h.finalize().into());
    EcdsaKey::from_bytes(&id.key().to_bytes()).expect("valid")
}

const APPROVED: [u8; 48] = [0xa1; 48];
const UPGRADED: [u8; 48] = [0xa2; 48];

fn quoter(seed: u64, measurement: [u8; 48]) -> attest::MockQuoter {
    let mut h = Sha256::new();
    h.update(b"sim attestor");
    h.update(seed.to_le_bytes());
    attest::MockQuoter {
        key: crypto::sig::Keypair::from_seed(h.finalize().into()),
        measurement: attest::Measurement {
            mrtd: measurement,
            rtmr: [[0; 48]; 4],
        },
    }
}

/// The policy KMS nodes hold each other's keys to: the current image and
/// its upgrade.
fn policy(seed: u64) -> attest::Policy {
    let q = quoter(seed, APPROVED);
    attest::Policy {
        measurements: vec![q.measurement, quoter(seed, UPGRADED).measurement],
        tcb_statuses: vec![],
        mock_attestor: Some(q.key.public()),
        ..attest::Policy::default()
    }
}

fn identity_seed(seed: u64, id: NodeId) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"sim identity");
    h.update(seed.to_le_bytes());
    h.update(id.to_le_bytes());
    h.finalize().into()
}

pub fn context() -> Context {
    Context {
        chain_id: 31337,
        registry: [0x52; 20],
    }
}

/// (deliver at, sequence, to, encoded envelope).
type Queued = Reverse<(u64, u64, NodeId, Vec<u8>)>;

struct Queue {
    heap: BinaryHeap<Queued>,
    seq: u64,
}

pub fn run(cfg: &Config) -> Report {
    let ctx = context();
    let mut rng = SeededRng::new(&cfg.seed.to_le_bytes());
    let members: Vec<Member> = (0..cfg.n)
        .map(|id| Member {
            id,
            identity: Identity::from_seed(identity_seed(cfg.seed, id)).public(),
            operator: operator(cfg.seed, id).address().to_vec(),
            rotations: 0,
            evidence: None,
        })
        .collect();
    let mut chain = ChainView {
        members: members.clone(),
        policy: Sha256::digest(b"policy").into(),
        anchors: Vec::new(),
        archive: Vec::new(),
        checkpoint: None,
        td_operators: vec![td_operator(cfg.seed).address().to_vec()],
    };
    let genesis = genesis(cfg, &members);
    // First boot: the node has the key the registry was set up with. A
    // restart: it makes a fresh one and re-keys with its operator's ticket
    // for its next rotation.
    let new_node = |id: NodeId, now: u64, instance: u64, restart: Option<(Restart, u64)>| {
        let seed = [
            cfg.seed.to_le_bytes(),
            u64::from(id).to_le_bytes(),
            instance.to_le_bytes(),
        ]
        .concat();
        let (identity, ticket, measurement) = match restart {
            None => (Some(Identity::from_seed(identity_seed(cfg.seed, id))), None, APPROVED),
            Some((how, rotation)) => {
                let op = match how {
                    Restart::BadTicket => EcdsaKey::from_bytes(&[0xbd; 32]).expect("valid"),
                    _ => operator(cfg.seed, id),
                };
                let rotation = if how == Restart::WrongRotation {
                    rotation + 1
                } else {
                    rotation
                };
                let measurement = match how {
                    Restart::WrongImage => [0xee; 48],
                    Restart::Upgrade => UPGRADED,
                    _ => APPROVED,
                };
                (None, Some(Ticket::issue(&op, &ctx, id, rotation)), measurement)
            }
        };
        Node::new(Setup {
            me: id,
            params: cfg.params.clone(),
            identity,
            ticket,
            quoter: Some(Box::new(quoter(cfg.seed, measurement))),
            policy: policy(cfg.seed),
            td_policy: policy(cfg.seed),
            td_roots: td_roots(cfg.seed),
            registry: Box::new(attest::NoRegistry),
            ctx,
            genesis: genesis.clone(),
            seed,
            now,
        })
    };
    let mut nodes: BTreeMap<NodeId, Node> = (0..cfg.n)
        .filter(|id| *cfg.behaviour(*id) != Behaviour::Silent)
        .map(|id| (id, new_node(id, 0, 0, None)))
        .collect();
    for n in nodes.values_mut() {
        n.set_chain(chain.clone());
    }
    let mut instances: BTreeMap<NodeId, u64> = BTreeMap::new();
    let mut q = Queue {
        heap: BinaryHeap::new(),
        seq: 0,
    };
    let mut pending = Pending::default();
    let mut report = Report {
        outcomes: BTreeMap::new(),
        identities: BTreeMap::new(),
        members: Vec::new(),
        anchors: Vec::new(),
        live_holders: BTreeMap::new(),
        genesis: genesis.clone(),
        archive: Vec::new(),
        checkpoints: Vec::new(),
        heads: BTreeMap::new(),
        releases: Vec::new(),
        messages: 0,
        bytes: 0,
        log: Vec::new(),
    };
    let end = (cfg.epochs + 1) * cfg.params.epoch_ms;
    let mut now = 0;
    while now < end {
        // Crashes and restarts.
        for c in &cfg.crashes {
            if c.at == now {
                nodes.remove(&c.node);
                report.log.push(format!("{now}: node {} crashed", c.node));
            }
            if c.restart == Some(now) {
                let inst = instances.entry(c.node).or_default();
                *inst += 1;
                let rotation = chain.members.iter().find(|m| m.id == c.node).map_or(0, |m| m.rotations);
                let mut n = new_node(c.node, now, *inst, Some((c.how, rotation)));
                n.set_chain(chain.clone());
                nodes.insert(c.node, n);
                report
                    .log
                    .push(format!("{now}: node {} restarted ({:?})", c.node, c.how));
            }
        }
        // The registry: emergency epochs, then what lands in this block.
        let mut changed = false;
        for x in &cfg.emergencies {
            if x.at == now {
                let c = crate::node::epoch_of(&chain.anchors, cfg.params.epoch_ms, now);
                let a = Anchor {
                    epoch: c + 1,
                    start: now + x.lead,
                };
                chain.anchors.push(a);
                report
                    .log
                    .push(format!("{now}: emergency: epoch {} starts at {}", a.epoch, a.start));
                changed = true;
            }
        }
        let (landed, waiting): (Vec<_>, Vec<_>) = pending.archive.drain(..).partition(|p| p.0 <= now);
        pending.archive = waiting;
        for (_, link) in landed {
            let h = link.announcement.hash();
            if !chain.archive.iter().any(|l| l.announcement.hash() == h) {
                chain.archive.push(*link);
                changed = true;
            }
        }
        let (landed, waiting): (Vec<_>, Vec<_>) = pending.checkpoints.drain(..).partition(|p| p.0 <= now);
        pending.checkpoints = waiting;
        for (_, c) in landed {
            // Checked again as it lands: only a later one moves forward.
            if chain
                .checkpoint
                .is_none_or(|l| (c.epoch, c.generation) > (l.epoch, l.generation))
            {
                chain.checkpoint = Some(c);
                report.checkpoints.push(c);
                changed = true;
            }
        }
        let (landed, waiting): (Vec<_>, Vec<_>) = pending.rekeys.drain(..).partition(|r| r.0 <= now);
        pending.rekeys = waiting;
        for (_, node, address, ticket, evidence) in landed {
            // Checked again as it lands: two copies of one ticket, one wins.
            let Some(m) = chain.members.iter_mut().find(|m| m.id == node) else {
                continue;
            };
            if ticket.node == node && ticket.valid(&ctx, &m.operator, m.rotations) {
                m.identity = address;
                m.rotations += 1;
                m.evidence = Some(*evidence);
                report.log.push(format!("{now}: registry: node {node} re-keyed"));
                changed = true;
            }
        }
        if changed {
            let ids: Vec<NodeId> = nodes.keys().copied().collect();
            for id in ids {
                let acts = nodes.get_mut(&id).expect("node").set_chain(chain.clone());
                route(
                    cfg,
                    id,
                    acts,
                    &mut nodes,
                    &mut q,
                    &mut pending,
                    &chain,
                    now,
                    &mut rng,
                    &mut report,
                );
            }
        }
        // TD release rounds (direct calls: the TD's network isn't simulated).
        for x in &cfg.td_releases {
            if x.at == now {
                let out = td_release_round(cfg, x, &mut nodes, now, &ctx, &chain.anchors, &mut rng);
                report.log.push(format!("{now}: td release: {out:?}"));
                report.releases.push(out);
            }
        }
        // Messages due.
        while let Some(Reverse((at, _, to, bytes))) = q.heap.peek().cloned() {
            if at > now {
                break;
            }
            q.heap.pop();
            if let Some(n) = nodes.get_mut(&to) {
                let env: Envelope = borsh::from_slice(&bytes).expect("decodable");
                let acts = n.handle(env);
                route(
                    cfg,
                    to,
                    acts,
                    &mut nodes,
                    &mut q,
                    &mut pending,
                    &chain,
                    now,
                    &mut rng,
                    &mut report,
                );
            }
        }
        // Timers (not for a stalled node).
        let ids: Vec<NodeId> = nodes
            .keys()
            .copied()
            .filter(|id| {
                !cfg.stalls
                    .iter()
                    .any(|x| x.node == *id && x.from <= now && now < x.until)
            })
            .collect();
        for id in ids {
            let acts = nodes.get_mut(&id).expect("node").tick(now);
            route(
                cfg,
                id,
                acts,
                &mut nodes,
                &mut q,
                &mut pending,
                &chain,
                now,
                &mut rng,
                &mut report,
            );
        }
        let e = crate::node::epoch_of(&chain.anchors, cfg.params.epoch_ms, now);
        if crate::node::epoch_of(&chain.anchors, cfg.params.epoch_ms, now + cfg.tick_ms) > e {
            let live = nodes
                .values()
                .filter(|n| matches!(n.outcome(e), Some(Outcome::Ready { share: Some(_), .. })))
                .count();
            report.live_holders.insert(e, live);
        }
        now += cfg.tick_ms;
    }
    for (id, n) in &nodes {
        report.outcomes.insert(*id, n.outcomes().clone());
        report.identities.insert(*id, n.address());
        let h = n.announcements().head();
        report.heads.insert(*id, (h.epoch, h.generation, h.hash()));
    }
    report.members = chain.members;
    report.anchors = chain.anchors;
    // Links still on their way into a block count: nodes may already be
    // ready on them.
    for (_, l) in pending.archive {
        let h = l.announcement.hash();
        if !chain.archive.iter().any(|x| x.announcement.hash() == h) {
            chain.archive.push(*l);
        }
    }
    report.archive = chain.archive;
    report
}

/// The pinned genesis announcement: the registry's initial members, no key.
fn genesis(cfg: &Config, members: &[Member]) -> Announcement {
    Announcement::genesis(
        &context(),
        members
            .iter()
            .map(|m| Listed {
                id: m.id,
                identity: m.identity.clone(),
                operator: m.operator.clone(),
                rotations: m.rotations,
            })
            .collect(),
        Sha256::digest(b"policy").into(),
        &policy(cfg.seed),
    )
}

fn delay(cfg: &Config, rng: &mut SeededRng) -> u64 {
    let (lo, hi) = cfg.delay_ms;
    lo + rng.next_u64() % (hi - lo + 1)
}

/// What the registry has accepted but not yet included in a block.
#[derive(Default)]
struct Pending {
    /// (lands at, link)
    archive: Vec<(u64, Box<ChainLink>)>,
    /// (lands at, checkpoint)
    checkpoints: Vec<(u64, Checkpoint)>,
    rekeys: Vec<PendingRekey>,
}

/// (lands at, node, new address, ticket, evidence)
type PendingRekey = (u64, NodeId, Vec<u8>, Ticket, Box<attest::Evidence>);

fn deliver(cfg: &Config, q: &mut Queue, to: NodeId, env: &Envelope, at: u64, report: &mut Report) {
    let bytes = borsh::to_vec(env).expect("encodable");
    report.messages += 1;
    report.bytes += bytes.len() as u64;
    let _ = cfg;
    q.seq += 1;
    q.heap.push(Reverse((at, q.seq, to, bytes)));
}

#[allow(clippy::too_many_arguments)]
fn route(
    cfg: &Config,
    from: NodeId,
    acts: Vec<Action>,
    nodes: &mut BTreeMap<NodeId, Node>,
    q: &mut Queue,
    pending: &mut Pending,
    chain: &ChainView,
    now: u64,
    rng: &mut SeededRng,
    report: &mut Report,
) {
    let behaviour = cfg.behaviour(from).clone();
    let all: Vec<NodeId> = (0..cfg.n).filter(|i| *i != from).collect();
    for act in acts {
        match act {
            Action::Log(s) => report.log.push(format!("{now}: {s}")),
            Action::Rekey {
                node,
                address,
                ticket,
                evidence,
            } => {
                // The registry checks the ticket (it can't check the quote;
                // peers do). Duplicates are settled when they land.
                let Some(m) = chain.members.iter().find(|m| m.id == node) else {
                    continue;
                };
                if ticket.node == node && ticket.valid(&context(), &m.operator, m.rotations) {
                    pending
                        .rekeys
                        .push((now + cfg.block_ms, node, address, ticket, evidence));
                } else {
                    report
                        .log
                        .push(format!("{now}: registry: node {node}'s ticket refused"));
                }
            }
            Action::Publish(link) => {
                // The notaries sequence it.
                pending.archive.push((now + cfg.block_ms, link));
            }
            Action::Checkpoint {
                epoch,
                generation,
                hash,
                sigs,
            } => {
                // The registry: the schedule's generation for the epoch,
                // later than the last, and t distinct members whose
                // registered keys signed it.
                let current = chain.anchors.iter().filter(|a| a.epoch <= epoch).count() as u64;
                let later = chain
                    .checkpoint
                    .is_none_or(|l| (epoch, generation) > (l.epoch, l.generation));
                let mut signers = std::collections::BTreeSet::new();
                for (node, sig) in &sigs {
                    let Some(m) = chain.members.iter().find(|m| m.id == *node) else {
                        continue;
                    };
                    if Identity::verify(&m.identity, &link_digest(&context(), *node, epoch, &hash), sig) {
                        signers.insert(*node);
                    }
                }
                let t = threshold(chain.members.len()) as usize;
                let queued = pending
                    .checkpoints
                    .iter()
                    .any(|(_, c)| (c.epoch, c.generation) >= (epoch, generation));
                if generation == current && later && !queued && signers.len() >= t {
                    pending.checkpoints.push((
                        now + cfg.block_ms,
                        Checkpoint {
                            epoch,
                            generation,
                            hash,
                        },
                    ));
                }
            }
            Action::Broadcast(env) => {
                let mut env = env;
                if let Body::Link { target, .. } = env.body
                    && env.from == from
                    && behaviour == Behaviour::WrongLink
                {
                    let wrong: [u8; 32] = rng.bytes32();
                    let n = nodes.get_mut(&from).expect("node");
                    if let Some(link) = n.sign_link(target, wrong) {
                        env = n.envelope(Body::Link {
                            target,
                            hash: wrong,
                            link: Box::new(link),
                        });
                    }
                }
                let reveal_of_mine = matches!(env.body, Body::Reveal { .. }) && env.from == from;
                let refuses_reveal = matches!(behaviour, Behaviour::BadShareTo(_) | Behaviour::WithholdFrom(_));
                if reveal_of_mine && refuses_reveal {
                    continue;
                }
                if let Body::Round1 {
                    target, attempt, next, ..
                } = &env.body
                    && env.from == from
                {
                    match behaviour {
                        Behaviour::Equivocate => {
                            let n = nodes.get_mut(&from).expect("node");
                            let (_, eligible, t) = n.current_attempt(*target).expect("run");
                            let (_, alt) = frost::keys::dkg::part1(
                                identifier(from),
                                eligible as u16,
                                t,
                                SeededRng::new(&rng.bytes32()),
                            )
                            .expect("part1");
                            let alt_env = n.envelope(Body::Round1 {
                                target: *target,
                                attempt: *attempt,
                                package: alt.serialize().expect("serializable"),
                                next: next.clone(),
                            });
                            for to in &all {
                                let e = if to % 2 == 0 { &env } else { &alt_env };
                                deliver(cfg, q, *to, e, now + delay(cfg, rng), report);
                            }
                            continue;
                        }
                        Behaviour::LateRound1 => {
                            let victim = (from + 1) % cfg.n;
                            let late = now + cfg.params.round_ms - 1;
                            deliver(cfg, q, victim, &env, late, report);
                            continue;
                        }
                        _ => {}
                    }
                }
                for to in &all {
                    deliver(cfg, q, *to, &env, now + delay(cfg, rng), report);
                }
            }
            Action::Send { to, env } => {
                let mut env = env;
                if let Body::Round2 {
                    target,
                    attempt,
                    package,
                    ..
                } = env.body.clone()
                {
                    let (target, attempt) = (&target, &attempt);
                    match &behaviour {
                        Behaviour::WithholdFrom(v) if v.contains(&to) => continue,
                        Behaviour::BadShareTo(v) | Behaviour::BadShareRevealed(v) if v.contains(&to) => {
                            // The same share with one byte of its scalar
                            // flipped: well-formed, but not what the
                            // dealer's commitment says.
                            let mut wrong = package;
                            let last = wrong.len() - 1;
                            wrong[last] ^= 1;
                            let (target, attempt) = (*target, *attempt);
                            let n = nodes.get_mut(&from).expect("node");
                            env = n.envelope(Body::Round2 {
                                target,
                                attempt,
                                to,
                                package: wrong,
                            });
                        }
                        _ => {}
                    }
                    if let Behaviour::FalseComplaint(victim) = behaviour {
                        // Alongside its first share, the node accuses an
                        // honest one.
                        let first = to == *all.first().expect("peers");
                        if first {
                            let (target, attempt) = (*target, *attempt);
                            let n = nodes.get_mut(&from).expect("node");
                            let c = n.envelope(Body::Complaint {
                                target,
                                attempt,
                                against: victim,
                            });
                            for p in &all {
                                deliver(cfg, q, *p, &c, now + delay(cfg, rng), report);
                            }
                        }
                    }
                }
                deliver(cfg, q, to, &env, now + delay(cfg, rng), report);
            }
        }
    }
}
