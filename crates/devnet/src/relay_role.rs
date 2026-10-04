//! The feed relay process: untrusted fan-out. It keeps recent frames for
//! gap fill and the latest image for late joiners, and never checks
//! anything; subscribers verify every frame against signed commitments.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::Arc;
use std::time::Instant;

use feed::{L2Client, Relay};
use types::market_data::MarketData;

use crate::config::{Devnet, Node};
use crate::net::{Event, Msg, Net, NodeStatus, next_event};

pub fn run(d: &Devnet) -> io::Result<()> {
    let started = Instant::now();
    let (net, rx) = Net::start(Node::Relay, d.listen_addr(Node::Relay), BTreeMap::new())?;
    let mut relay = Relay::new(1_000);
    let mut subscribers: BTreeSet<Node> = BTreeSet::new();
    loop {
        let Some(ev) = next_event(&rx, None) else { continue };
        let (from, msg) = match ev {
            Event::Msg(from, msg) => (from, *msg),
            Event::Disconnected(n) => {
                subscribers.remove(&n);
                continue;
            }
        };
        match msg {
            Msg::Frame(f) => {
                // Every replica pushes every height; keep the first of each.
                if relay.latest().is_some_and(|l| f.height() <= l) {
                    continue;
                }
                let is_image = types::decode::<MarketData>(&f.data).is_ok_and(|md| L2Client::is_image(&md));
                let f = match relay.ingest(f, is_image) {
                    Ok(f) => f,
                    // Out of order: every replica pushes every height, so a
                    // later push fills in.
                    Err(_) => continue,
                };
                let bytes = Arc::new(borsh::to_vec(&Msg::Frame((*f).clone())).expect("encodable"));
                subscribers.retain(|s| net.send_bytes(*s, bytes.clone()) || net.connected(*s));
            }
            Msg::SubscribeFeed => {
                subscribers.insert(from);
                for f in relay.start() {
                    net.send(from, &Msg::Frame((*f).clone()));
                }
            }
            Msg::FetchFrames { from: lo, to } => {
                for f in relay.range(lo, to) {
                    net.send(from, &Msg::Frame((*f).clone()));
                }
            }
            Msg::Status => {
                net.send(
                    from,
                    &Msg::NodeStatus(NodeStatus {
                        height: relay.latest().unwrap_or(0),
                        items: subscribers.len() as u64,
                        uptime_ms: started.elapsed().as_millis() as u64,
                        pid: std::process::id(),
                        ..NodeStatus::default()
                    }),
                );
            }
            _ => {}
        }
    }
}
