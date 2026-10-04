//! Gates (chunk 8.5), on real processes: the network comes up and trades;
//! replicas agree under load; and SIGKILLing the sequencer, a notary, the
//! serving TD or the relay loses nothing, with every role recovering.

use std::sync::Arc;
use std::time::{Duration, Instant};

use devnet::config::{Devnet, Node};
use devnet::gateway::Gateway;
use devnet::supervisor::Supervisor;
use types::order::{OrderBody, OrderKind, Side, SideKind, Stp};

fn wait(what: &str, timeout: Duration, mut ok: impl FnMut() -> bool) -> Duration {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if ok() {
            return start.elapsed();
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("timed out after {timeout:?}: {what}");
}

fn heights(gw: &Gateway, d: &Devnet) -> Vec<(Node, u64, Option<[u8; 32]>)> {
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

fn notary_height(gw: &Gateway, d: &Devnet) -> u64 {
    heights(gw, d)
        .into_iter()
        .filter(|(n, _, _)| matches!(n, Node::Notary(_)))
        .map(|(_, h, _)| h)
        .max()
        .unwrap_or(0)
}

/// All TDs at one height with one agreement digest.
fn tds_agree(gw: &Gateway, d: &Devnet) -> bool {
    let tds: Vec<_> = heights(gw, d)
        .into_iter()
        .filter(|(n, _, _)| matches!(n, Node::Td(_)))
        .collect();
    tds.len() == d.tds as usize && tds.windows(2).all(|w| w[0].1 == w[1].1 && w[0].2 == w[1].2)
}

fn td_caught_up(gw: &Gateway, d: &Devnet, j: u16) -> bool {
    let target = notary_height(gw, d);
    let s = gw.lock();
    s.nodes
        .get(&Node::Td(j))
        .is_some_and(|(st, t)| t.elapsed() < Duration::from_secs(1) && st.serving && st.height + 2 >= target)
}

#[test]
fn devnet_trades_agrees_and_survives_kills() {
    let d = Devnet {
        base_port: 28_100,
        data_dir: std::env::temp_dir().join(format!("vtob-devnet-test-{}", std::process::id())),
        snapshot_every: 25,
        ..Devnet::default()
    };
    let _ = std::fs::remove_dir_all(&d.data_dir);
    devnet::write_local_policy(&d).unwrap();
    let sup = Arc::new(Supervisor::new(d.clone(), env!("CARGO_BIN_EXE_vtob-devnet").into()));
    sup.start_all().unwrap();
    let gw = Gateway::start(d.clone(), 300).unwrap();

    // Up: blocks finalize, the feed verifies, an order through the gateway fills.
    wait("finality", Duration::from_secs(20), || gw.lock().stats.finalized > 500);
    wait("feed verified", Duration::from_secs(20), || {
        gw.lock().stats.frames_verified > 0
    });
    let ask = wait_for_ask(&gw);
    gw.order(
        0,
        OrderBody::Place {
            market: 0,
            side_kind: SideKind::new(Side::Bid, OrderKind::Ioc, Stp::CancelTaker),
            price_ticks: ask + 50,
            qty_lots: 1,
        },
    )
    .unwrap();
    gw.select_account(0);
    wait(
        "the account's fill shows in its session",
        Duration::from_secs(15),
        || !gw.lock().account.fills.is_empty(),
    );
    wait("replicas agree", Duration::from_secs(10), || tds_agree(&gw, &d));

    // Kill each role in turn under load, then restart it.
    let mut report = Vec::new();
    for victim in [Node::Sequencer, Node::Notary(2), Node::Td(0), Node::Relay, Node::Td(1)] {
        let before = notary_height(&gw, &d);
        sup.kill(victim).unwrap();
        std::thread::sleep(Duration::from_secs(3));
        // Three of four notaries are enough; blocks keep finalizing throughout.
        let after = notary_height(&gw, &d);
        assert!(
            after > before + 3,
            "{victim}: finality stalled while it was down ({before} -> {after}): {:?}",
            heights(&gw, &d)
        );
        let t = Instant::now();
        sup.start(victim).unwrap();
        let recovered = match victim {
            Node::Td(j) => wait(
                &format!("{victim} catches up and serves"),
                Duration::from_secs(60),
                || td_caught_up(&gw, &d, j),
            ),
            Node::Notary(_) => wait(&format!("{victim} catches up"), Duration::from_secs(60), || {
                heights(&gw, &d)
                    .iter()
                    .any(|(n, h, _)| *n == victim && *h + 2 >= notary_height(&gw, &d))
            }),
            _ => wait(&format!("{victim} responds"), Duration::from_secs(30), || {
                heights(&gw, &d).iter().any(|(n, _, _)| *n == victim)
            }),
        };
        let _ = t;
        report.push(format!("{victim}: recovered in {} ms", recovered.as_millis()));
        wait("replicas agree", Duration::from_secs(30), || tds_agree(&gw, &d));
    }
    // Every receipted order is finalized, including ones receipted around kills.
    wait("every receipted order finalized", Duration::from_secs(30), || {
        gw.receipted_unfinalized(Duration::from_secs(5)) == 0
    });
    let s = gw.lock();
    println!("{}", report.join("\n"));
    println!(
        "submitted {}, receipted {}, finalized {}, resent to notaries {}, refused {}; frames verified {}, rejected {}",
        s.stats.submitted,
        s.stats.receipted,
        s.stats.finalized,
        s.stats.resent,
        s.stats.refused,
        s.stats.frames_verified,
        s.stats.frames_rejected
    );
    assert_eq!(s.stats.refused, 0);
    drop(s);
    sup.stop_all();
    let _ = std::fs::remove_dir_all(&d.data_dir);
}

fn wait_for_ask(gw: &Gateway) -> u64 {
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
