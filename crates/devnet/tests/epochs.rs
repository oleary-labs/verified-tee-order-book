//! Gates (chunk 13, step 3a): keys roll over with the custody set. Thirty-
//! second epochs: custodians generate each one's key, links land in blocks,
//! every replica derives the same key schedule from them, TDs fetch each new
//! key before it's needed, and the gateway switches the key it seals orders
//! to. Through three boundaries, a custodian kill and a TD restart, orders
//! keep filling and replicas keep agreeing.

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{notary_height, td_caught_up, tds_agree, wait, wait_for_ask};
use devnet::config::{Devnet, Node};
use devnet::gateway::Gateway;
use devnet::supervisor::Supervisor;
use types::order::{OrderBody, OrderKind, Side, SideKind, Stp};

fn fill_an_order(gw: &Gateway) {
    let ask = wait_for_ask(gw);
    let before = gw.lock().account.fills.len();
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
    wait("the order fills", Duration::from_secs(15), || {
        gw.lock().account.fills.len() > before
    });
}

#[test]
fn keys_roll_over_through_restarts() {
    let d = Devnet {
        base_port: 28_500,
        data_dir: std::env::temp_dir().join(format!("vtob-devnet-epochs-{}", std::process::id())),
        snapshot_every: 25,
        epoch_ms: 30_000,
        custody_window_ms: 10_000,
        ..Devnet::default()
    };
    let _ = std::fs::remove_dir_all(&d.data_dir);
    devnet::write_local_policy(&d).unwrap();
    let sup = Arc::new(Supervisor::new(d.clone(), env!("CARGO_BIN_EXE_vtob-devnet").into()));
    sup.start_all().unwrap();
    let gw = Gateway::start(d.clone(), 300).unwrap();
    gw.select_account(0);
    let first = gw.epoch().epoch;
    wait("finality", Duration::from_secs(20), || gw.lock().stats.finalized > 300);
    fill_an_order(&gw);

    let start = Instant::now();
    let mut events = Vec::new();
    // Epoch first+1: a custodian goes down and comes back.
    wait("the next epoch", Duration::from_secs(40), || gw.epoch().epoch > first);
    events.push(format!("epoch {} at {} s", gw.epoch().epoch, start.elapsed().as_secs()));
    sup.kill(Node::Custodian(1)).unwrap();
    std::thread::sleep(Duration::from_secs(3));
    sup.start(Node::Custodian(1)).unwrap();
    fill_an_order(&gw);
    wait("replicas agree", Duration::from_secs(20), || tds_agree(&gw, &d));

    // Epoch first+2: a TD restarts, from a snapshot sealed in an earlier
    // epoch, and fetches the keys it needs to replay and serve.
    wait("the epoch after", Duration::from_secs(40), || {
        gw.epoch().epoch > first + 1
    });
    events.push(format!("epoch {} at {} s", gw.epoch().epoch, start.elapsed().as_secs()));
    sup.restart(Node::Td(2)).unwrap();
    wait("td-2 catches up and serves", Duration::from_secs(60), || {
        td_caught_up(&gw, &d, 2)
    });
    fill_an_order(&gw);
    wait("replicas agree", Duration::from_secs(20), || tds_agree(&gw, &d));

    // Epoch first+3: still filling, still agreeing.
    wait("a third boundary", Duration::from_secs(40), || {
        gw.epoch().epoch > first + 2
    });
    events.push(format!("epoch {} at {} s", gw.epoch().epoch, start.elapsed().as_secs()));
    fill_an_order(&gw);
    wait("replicas agree", Duration::from_secs(20), || tds_agree(&gw, &d));
    let before = notary_height(&gw, &d);
    std::thread::sleep(Duration::from_secs(2));
    assert!(notary_height(&gw, &d) > before, "finality stalled");
    wait("every receipted order finalized", Duration::from_secs(30), || {
        gw.receipted_unfinalized(Duration::from_secs(5)) == 0
    });
    let s = gw.lock();
    println!("{}", events.join("\n"));
    println!(
        "submitted {}, receipted {}, finalized {}, refused {}",
        s.stats.submitted, s.stats.receipted, s.stats.finalized, s.stats.refused
    );
    assert_eq!(s.stats.refused, 0);
    drop(s);
    sup.stop_all();
    let _ = std::fs::remove_dir_all(&d.data_dir);
}
