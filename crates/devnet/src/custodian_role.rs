//! A custodian process: one member of the custody set, running the
//! `kms-node` state machine on a real clock (step 3a of the KMS node design).
//!
//! - With its peers it runs each epoch's DKG and signs the announcement
//!   chain's links (`Custody` messages carry `kms-node` envelopes).
//! - Ready links go to every peer, to anyone who asks (`GetLinks`), and to
//!   the sequencer as `Tx::Custody` transactions, so they land in blocks:
//!   every TD verifies them against the chain head in its state, which is
//!   how all replicas agree on the key schedule. The last few links are
//!   resubmitted every few seconds, in case a submission was lost (a link
//!   checks against the previous one, so a lost one would block the rest);
//!   duplicates are rejected harmlessly.
//! - TDs get a nonce, then send one request to every custodian; each
//!   custodian checks it and releases its shares (`kms_node::release`).
//!
//! Devnet simplifications: the registry view is static (from the devnet
//! seed), so a restarted custodian keeps its identity instead of re-keying,
//! and there are no checkpoints.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::time::{Duration, Instant};

use kms_node::chain::ChainLink;
use kms_node::msg::Envelope;
use kms_node::node::{Action, Node as Custodian, Setup};
use kms_node::release::ReleaseRequest;

use crate::config::{Devnet, Node, random32};
use crate::kms_role::now_secs;
use crate::net::{Event, Msg, Net, NodeStatus, next_event};

const TICK: Duration = Duration::from_millis(20);

struct Role {
    d: Devnet,
    i: u16,
    net: Net,
    node: Custodian,
    view: kms_node::node::ChainView,
    origin: u64,
    rng: crypto::rng::TestRng,
    released: u64,
    refused: u64,
    /// The last few links we published, by epoch, and when they were last
    /// submitted.
    recent: BTreeMap<u64, Vec<u8>>,
    submitted: Instant,
    tag: u64,
}

const RESUBMIT: Duration = Duration::from_secs(5);

impl Role {
    fn now(&self) -> u64 {
        self.d.custody_now(self.origin)
    }

    fn peers(&self) -> impl Iterator<Item = Node> + '_ {
        (0..self.d.custodians).filter(|k| *k != self.i).map(Node::Custodian)
    }

    /// Carries out the state machine's actions, feeding back what they
    /// produce (publishing a link updates our own view).
    fn route(&mut self, acts: Vec<Action>) {
        let mut q: VecDeque<Action> = acts.into();
        while let Some(act) = q.pop_front() {
            match act {
                Action::Broadcast(env) => {
                    let bytes = borsh::to_vec(&env).expect("encodable");
                    let peers: Vec<Node> = self.peers().collect();
                    for p in peers {
                        self.net.send(p, &Msg::Custody(bytes.clone()));
                    }
                }
                Action::Send { to, env } => {
                    let bytes = borsh::to_vec(&env).expect("encodable");
                    self.net.send(Node::Custodian(to as u16), &Msg::Custody(bytes));
                }
                Action::Publish(link) => {
                    let bytes = borsh::to_vec(&*link).expect("encodable");
                    let epoch = link.announcement.epoch;
                    if self.recent.insert(epoch, bytes.clone()).is_none() {
                        while self.recent.len() > 3 {
                            self.recent.pop_first();
                        }
                        self.submit_recent();
                    }
                    let peers: Vec<Node> = self.peers().collect();
                    for p in peers {
                        self.net.send(p, &Msg::Links(vec![bytes.clone()]));
                    }
                    if self.add_link(*link) {
                        q.extend(self.node.set_chain(self.view.clone()));
                    }
                }
                Action::Log(s) => eprintln!("{s}"),
                // No registry in the devnet yet.
                Action::Checkpoint { .. } | Action::Rekey { .. } => {}
            }
        }
    }

    /// Submits the recent links to the sequencer, oldest first, for blocks.
    fn submit_recent(&mut self) {
        let links: Vec<Vec<u8>> = self.recent.values().cloned().collect();
        for b in links {
            self.tag += 1;
            let tx = types::tx::Tx::Custody(types::system::CustodyTx::Link(b));
            self.net.send(Node::Sequencer, &Msg::Submit { tag: self.tag, tx });
        }
        self.submitted = Instant::now();
    }

    fn add_link(&mut self, link: ChainLink) -> bool {
        let h = link.announcement.hash();
        if self.view.archive.iter().any(|l| l.announcement.hash() == h) {
            return false;
        }
        self.view.archive.push(link);
        true
    }

    fn handle(&mut self, from: Node, msg: Msg) {
        match msg {
            Msg::Custody(bytes) => {
                if let Ok(env) = borsh::from_slice::<Envelope>(&bytes) {
                    let acts = self.node.handle(env);
                    self.route(acts);
                }
            }
            Msg::Links(links) => {
                let mut changed = false;
                for b in links {
                    if let Ok(l) = borsh::from_slice::<ChainLink>(&b) {
                        changed |= self.add_link(l);
                    }
                }
                if changed {
                    let acts = self.node.set_chain(self.view.clone());
                    self.route(acts);
                }
            }
            Msg::GetLinks => {
                let links = self
                    .view
                    .archive
                    .iter()
                    .map(|l| borsh::to_vec(l).expect("encodable"))
                    .collect();
                self.net.send(from, &Msg::Links(links));
            }
            Msg::ReleaseNonce => {
                let now = self.now();
                let nonce = self.node.release_nonce(now);
                self.net.send(from, &Msg::ReleaseNonceIs { node: self.i, nonce });
            }
            Msg::ReleaseRequest(bytes) => {
                let now = self.now();
                let answer = match borsh::from_slice::<ReleaseRequest>(&bytes) {
                    Ok(req) => self.node.release(&req, now, now_secs(), &mut self.rng),
                    Err(e) => Err(format!("undecodable request: {e}")),
                };
                match answer {
                    Ok(rels) => {
                        self.released += 1;
                        let epochs: Vec<u64> = rels.iter().map(|r| r.epoch).collect();
                        eprintln!("custodian-{}: released epochs {epochs:?} to {from}", self.i);
                        self.net
                            .send(from, &Msg::Released(borsh::to_vec(&rels).expect("encodable")));
                    }
                    Err(reason) => {
                        self.refused += 1;
                        eprintln!("custodian-{}: refused {from}: {reason}", self.i);
                        self.net.send(from, &Msg::ReleaseRefused { node: self.i, reason });
                    }
                }
            }
            _ => {}
        }
    }
}

pub fn run(d: &Devnet, i: u16) -> io::Result<()> {
    let started = Instant::now();
    let origin = d.custody_origin()?;
    let me = Node::Custodian(i);
    let mut addrs = BTreeMap::new();
    for k in 0..d.custodians {
        if k != i {
            addrs.insert(Node::Custodian(k), d.addr(Node::Custodian(k)).expect("addr"));
        }
    }
    addrs.insert(Node::Sequencer, d.addr(Node::Sequencer).expect("addr"));
    let (net, rx) = Net::start(me, d.listen_addr(me), addrs)?;
    let view = d.custody_view();
    let td_policy = d.load_policy()?;
    let node = Custodian::new(Setup {
        me: u32::from(i),
        params: d.custody_params(),
        identity: Some(d.custodian_identity(i)),
        ticket: None,
        quoter: None,
        policy: d.local_policy(),
        td_policy: td_policy.clone(),
        td_roots: d.trust_roots(None),
        registry: crate::config::registry_for(&td_policy),
        ctx: d.custody_ctx(),
        genesis: d.custody_genesis(),
        seed: random32().to_vec(),
        now: d.custody_now(origin),
    });
    let mut role = Role {
        d: d.clone(),
        i,
        net,
        node,
        view,
        origin,
        rng: crypto::rng::TestRng::new(&random32()),
        released: 0,
        refused: 0,
        recent: BTreeMap::new(),
        submitted: Instant::now(),
        tag: 0,
    };
    let acts = role.node.set_chain(role.view.clone());
    role.route(acts);
    // A restarted custodian catches up on the chain from its peers.
    let peers: Vec<Node> = role.peers().collect();
    for p in peers {
        role.net.send(p, &Msg::GetLinks);
    }
    eprintln!(
        "custodian-{i}: up; epoch {} ms, window {} ms, now {} ms into the schedule",
        d.epoch_ms,
        d.custody_window_ms,
        role.now()
    );
    let mut next_tick = Instant::now();
    loop {
        if let Some(Event::Msg(from, msg)) = next_event(&rx, Some(next_tick)) {
            if let Msg::Status = *msg {
                let st = NodeStatus {
                    height: role.node.announcements().head().epoch,
                    items: role.released,
                    uptime_ms: started.elapsed().as_millis() as u64,
                    pid: std::process::id(),
                    ..NodeStatus::default()
                };
                role.net.send(from, &Msg::NodeStatus(st));
            } else {
                role.handle(from, *msg);
            }
        }
        if Instant::now() >= next_tick {
            let now = role.now();
            let acts = role.node.tick(now);
            role.route(acts);
            if role.submitted.elapsed() >= RESUBMIT {
                role.submit_recent();
            }
            next_tick = Instant::now() + TICK;
        }
    }
}
