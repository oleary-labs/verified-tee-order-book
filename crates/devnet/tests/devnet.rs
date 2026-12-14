//! Gates (chunk 8.5), on real processes: the network comes up and trades;
//! replicas agree under load; and SIGKILLing the sequencer, a notary, the
//! serving TD, the relay or a custodian loses nothing, with every role
//! recovering. TDs get their keys from four custodians (step 3a): the last
//! TD restarts after a custodian has lost its share, from the other three.

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{heights, notary_height, td_caught_up, tds_agree, wait, wait_for_ask};
use devnet::config::{Devnet, Node};
use devnet::gateway::Gateway;
use devnet::supervisor::Supervisor;
use types::order::{OrderBody, OrderKind, Side, SideKind, Stp};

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
    // Perps trade: their orders add exposure only on a fresh mark, so the
    // gateway's signed oracle quotes are getting through.
    for m in d.markets..d.markets + d.perps {
        wait(
            &format!("trades in {}", d.market_name(m)),
            Duration::from_secs(20),
            || gw.lock().trades.get(&m).is_some_and(|t| !t.is_empty()),
        );
    }

    // Kill each role in turn under load, then restart it.
    let mut report = Vec::new();
    for victim in [
        Node::Sequencer,
        Node::Notary(2),
        Node::Td(0),
        Node::Relay,
        Node::Custodian(1),
        Node::Td(1),
    ] {
        let before = notary_height(&gw, &d);
        sup.kill(victim).unwrap();
        std::thread::sleep(Duration::from_secs(3));
        // Three of four notaries are enough; blocks keep finalizing throughout.
        let after = notary_height(&gw, &d);
        // (A custodian down doesn't touch ordering at all.)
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
