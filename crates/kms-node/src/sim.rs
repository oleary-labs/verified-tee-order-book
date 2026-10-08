//! Many KMS nodes, a network and a registry, in one deterministic process.
//!
//! - **Network:** each message is delivered after a random delay within
//!   `delay_ms`; a crashed node neither sends nor receives.
//! - **Registry:** accepts a post only with a valid identity signature over
//!   the registry digest, and at most one post per node per epoch; posts
//!   become visible to every node after `block_ms`.
//! - **Faults:** crashes (with optional restart, which loses all in-memory
//!   state), and adversarial [`Behaviour`]s applied to a node's outgoing
//!   actions: the node runs the honest code, and the simulation rewrites,
//!   drops or adds what it sends.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};

use frost_p256 as frost;
use kms_identity::message::{Context, Kind};
use rand_core::RngCore;
use sha2::{Digest, Sha256};

use crate::identity::Identity;
use crate::msg::{Body, Envelope, Epoch, NodeId};
use crate::node::{Action, ChainView, Member, Node, Outcome, Params, identifier};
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
    /// Posts a hash that isn't the agreed announcement.
    WrongPost,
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
    /// Accepted posts.
    pub posts: BTreeMap<Epoch, BTreeMap<NodeId, [u8; 32]>>,
    pub messages: u64,
    pub bytes: u64,
    pub log: Vec<String>,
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
        })
        .collect();
    let mut chain = ChainView {
        members: members.clone(),
        policy: Sha256::digest(b"policy").into(),
        posts: BTreeMap::new(),
    };
    let new_node = |id: NodeId, now: u64, instance: u64| {
        let seed = [
            cfg.seed.to_le_bytes(),
            u64::from(id).to_le_bytes(),
            instance.to_le_bytes(),
        ]
        .concat();
        Node::new(
            id,
            cfg.params.clone(),
            Identity::from_seed(identity_seed(cfg.seed, id)),
            ctx.clone_ctx(),
            &seed,
            now,
        )
    };
    let mut nodes: BTreeMap<NodeId, Node> = (0..cfg.n)
        .filter(|id| *cfg.behaviour(*id) != Behaviour::Silent)
        .map(|id| (id, new_node(id, 0, 0)))
        .collect();
    for n in nodes.values_mut() {
        n.set_chain(chain.clone());
    }
    let mut instances: BTreeMap<NodeId, u64> = BTreeMap::new();
    let mut q = Queue {
        heap: BinaryHeap::new(),
        seq: 0,
    };
    let mut pending_posts: Vec<(u64, NodeId, Epoch, [u8; 32])> = Vec::new();
    let mut report = Report {
        outcomes: BTreeMap::new(),
        posts: BTreeMap::new(),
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
                let mut n = new_node(c.node, now, *inst);
                n.set_chain(chain.clone());
                nodes.insert(c.node, n);
                report.log.push(format!("{now}: node {} restarted", c.node));
            }
        }
        // Posts land in a block.
        let (landed, waiting): (Vec<_>, Vec<_>) = pending_posts.drain(..).partition(|p| p.0 <= now);
        pending_posts = waiting;
        if !landed.is_empty() {
            for (_, node, epoch, h) in landed {
                chain.posts.entry(epoch).or_default().entry(node).or_insert(h);
            }
            let ids: Vec<NodeId> = nodes.keys().copied().collect();
            for id in ids {
                let acts = nodes.get_mut(&id).expect("node").set_chain(chain.clone());
                route(
                    cfg,
                    id,
                    acts,
                    &mut nodes,
                    &mut q,
                    &mut pending_posts,
                    &chain,
                    now,
                    &mut rng,
                    &mut report,
                );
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
                    &mut pending_posts,
                    &chain,
                    now,
                    &mut rng,
                    &mut report,
                );
            }
        }
        // Timers.
        let ids: Vec<NodeId> = nodes.keys().copied().collect();
        for id in ids {
            let acts = nodes.get_mut(&id).expect("node").tick(now);
            route(
                cfg,
                id,
                acts,
                &mut nodes,
                &mut q,
                &mut pending_posts,
                &chain,
                now,
                &mut rng,
                &mut report,
            );
        }
        now += cfg.tick_ms;
    }
    for (id, n) in &nodes {
        report.outcomes.insert(*id, n.outcomes().clone());
    }
    report.posts = chain.posts;
    report
}

trait CloneCtx {
    fn clone_ctx(&self) -> Context;
}

impl CloneCtx for Context {
    fn clone_ctx(&self) -> Context {
        Context {
            chain_id: self.chain_id,
            registry: self.registry,
        }
    }
}

fn delay(cfg: &Config, rng: &mut SeededRng) -> u64 {
    let (lo, hi) = cfg.delay_ms;
    lo + rng.next_u64() % (hi - lo + 1)
}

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
    pending_posts: &mut Vec<(u64, NodeId, Epoch, [u8; 32])>,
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
            Action::Post {
                node,
                epoch,
                announcement,
                signature,
            } => {
                let (announcement, signature) = if behaviour == Behaviour::WrongPost {
                    let wrong: [u8; 32] = rng.bytes32();
                    let n = nodes.get(&from).expect("node");
                    (wrong, n.sign_post(epoch, wrong))
                } else {
                    (announcement, signature)
                };
                // The registry: identity signature over its digest, one post
                // per node per epoch.
                let Some(m) = chain.members.iter().find(|m| m.id == node) else {
                    continue;
                };
                let d = kms_identity::message::digest(&context(), node, Kind::Post, epoch, &announcement);
                let already = chain.posts.get(&epoch).is_some_and(|p| p.contains_key(&node))
                    || pending_posts.iter().any(|p| p.1 == node && p.2 == epoch);
                if Identity::verify(&m.identity, &d, &signature) && !already {
                    pending_posts.push((now + cfg.block_ms, node, epoch, announcement));
                }
            }
            Action::Broadcast(env) => {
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
