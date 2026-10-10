//! The sequencer process: admits submissions, cuts and logs batches,
//! pushes them to every notary, and answers with receipts.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::time::{Duration, Instant};

use sequencer::{Config as ProducerConfig, FileLog, Producer, RateLimit, Reject};
use types::batch::Batch;

use crate::config::{Devnet, Node, now_ns};
use crate::net::{Event, Msg, Net, NodeStatus, next_event};

/// Batches kept in memory to answer fetches; older ones are in the log.
const RECENT: usize = 2_000;

pub fn producer_config(d: &Devnet, producer: u16) -> ProducerConfig {
    ProducerConfig {
        producer,
        chain: d.chain(),
        interval_ns: 20_000_000,
        max_txs: 5_000,
        epochs: if d.custodians > 0 {
            BTreeSet::new()
        } else {
            BTreeSet::from([1])
        },
        // Per submission source; the devnet gives each submission its own
        // source, so this only bounds a single burst.
        per_source: RateLimit {
            capacity: 1_000_000,
            per_sec: 10_000_000,
        },
    }
}

/// Turns a wall-clock deadline (ns) into an `Instant`.
pub fn instant_at(deadline_ns: u64) -> Instant {
    Instant::now() + Duration::from_nanos(deadline_ns.saturating_sub(now_ns()))
}

pub fn run(d: &Devnet) -> io::Result<()> {
    let started = Instant::now();
    let dir = d.dir(Node::Sequencer);
    std::fs::create_dir_all(&dir)?;
    let log = FileLog::open(&dir.join("batches.log"))?;
    let mut prod = Producer::recover(producer_config(d, 0), d.sequencer_key(), log)?;
    let mut recent: VecDeque<Batch> = sequencer::BatchLog::load(prod.log())?.into_iter().collect();
    while recent.len() > RECENT {
        recent.pop_front();
    }
    let addrs: BTreeMap<Node, std::net::SocketAddr> = (0..d.notaries)
        .map(|i| (Node::Notary(i), d.addr(Node::Notary(i)).expect("notary addr")))
        .collect();
    let (net, rx) = Net::start(Node::Sequencer, d.listen_addr(Node::Sequencer), addrs)?;
    // A crash may have come between logging a batch and pushing it.
    for b in recent.iter().rev().take(5).rev() {
        for i in 0..d.notaries {
            net.send(Node::Notary(i), &Msg::Batch(b.clone()));
        }
    }
    let mut next_source = 0u64;
    let mut waiting: BTreeMap<u64, (Node, u64)> = BTreeMap::new();
    loop {
        let deadline = prod.deadline().map(instant_at);
        if let Some(Event::Msg(from, msg)) = next_event(&rx, deadline) {
            match *msg {
                Msg::Submit { tag, tx } => {
                    next_source += 1;
                    match prod.submit(tx, next_source, now_ns()) {
                        Ok(()) => {
                            waiting.insert(next_source, (from, tag));
                        }
                        Err(r) => {
                            let reason = match r {
                                Reject::UnknownEpoch => "unknown key epoch",
                                Reject::NotAuthenticated => "channel not authenticated",
                                Reject::RateLimited => "rate limited",
                            };
                            net.send(
                                from,
                                &Msg::Refused {
                                    tag,
                                    reason: reason.into(),
                                },
                            );
                        }
                    }
                }
                Msg::FetchBatch(id) => {
                    if let Some(b) = recent.iter().rev().find(|b| b.header.body.id() == id) {
                        net.send(from, &Msg::Batch(b.clone()));
                    }
                }
                Msg::FetchSlot(_, seq) => {
                    if let Some(b) = recent.iter().rev().find(|b| b.header.body.seq == seq) {
                        net.send(from, &Msg::Batch(b.clone()));
                    }
                }
                Msg::Status => {
                    net.send(
                        from,
                        &Msg::NodeStatus(NodeStatus {
                            height: prod.last_seq(),
                            items: waiting.len() as u64,
                            uptime_ms: started.elapsed().as_millis() as u64,
                            pid: std::process::id(),
                            ..NodeStatus::default()
                        }),
                    );
                }
                _ => {}
            }
        }
        while let Some(cut) = prod.poll(now_ns())? {
            let batch = cut.batch;
            let bytes = std::sync::Arc::new(borsh::to_vec(&Msg::Batch(batch.clone())).expect("encodable"));
            for i in 0..d.notaries {
                net.send_bytes(Node::Notary(i), bytes.clone());
            }
            for (source, receipt) in cut.receipts {
                if let Some((node, tag)) = waiting.remove(&source) {
                    net.send(node, &Msg::Receipt { tag, receipt });
                }
            }
            recent.push_back(batch);
            if recent.len() > RECENT {
                recent.pop_front();
            }
        }
    }
}
