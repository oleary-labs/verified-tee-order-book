//! Shared by the devnet chaos tests: waiting on conditions, and reading
//! node heights and agreement from the gateway.

#![allow(dead_code)]

use std::time::{Duration, Instant};

use devnet::config::{Devnet, Node};
use devnet::gateway::Gateway;

pub fn wait(what: &str, timeout: Duration, mut ok: impl FnMut() -> bool) -> Duration {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if ok() {
            return start.elapsed();
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("timed out after {timeout:?}: {what}");
}

pub fn heights(gw: &Gateway, d: &Devnet) -> Vec<(Node, u64, Option<[u8; 32]>)> {
    let s = gw.lock();
    d.nodes()
        .into_iter()
        .filter_map(|n| {
            s.nodes
                .get(&n)
                .filter(|(_, t)| t.elapsed() < Duration::from_secs(1))
                .map(|(st, _)| (n, st.height, st.agreement))
        })
        .collect()
}

pub fn notary_height(gw: &Gateway, d: &Devnet) -> u64 {
    heights(gw, d)
        .into_iter()
        .filter(|(n, _, _)| matches!(n, Node::Notary(_)))
        .map(|(_, h, _)| h)
        .max()
        .unwrap_or(0)
}

/// All TDs at one height with one agreement digest.
pub fn tds_agree(gw: &Gateway, d: &Devnet) -> bool {
    let tds: Vec<_> = heights(gw, d)
        .into_iter()
        .filter(|(n, _, _)| matches!(n, Node::Td(_)))
        .collect();
    tds.len() == d.tds as usize && tds.windows(2).all(|w| w[0].1 == w[1].1 && w[0].2 == w[1].2)
}

pub fn td_caught_up(gw: &Gateway, d: &Devnet, j: u16) -> bool {
    let target = notary_height(gw, d);
    let s = gw.lock();
    s.nodes
        .get(&Node::Td(j))
        .is_some_and(|(st, t)| t.elapsed() < Duration::from_secs(1) && st.serving && st.height + 2 >= target)
}

pub fn wait_for_ask(gw: &Gateway) -> u64 {
    let mut ask = 0;
    wait("an ask in market 0", Duration::from_secs(20), || {
        let s = gw.lock();
        if let Some(b) = s.client.book(0)
            && let (_, Some(a)) = b.best()
        {
            ask = a;
            return true;
        }
        false
    });
    ask
}
