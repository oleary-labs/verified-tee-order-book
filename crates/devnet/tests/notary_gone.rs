//! Chaos (chunk 9): a notary gone for good, as when its zone has no
//! capacity to restart it. Three of four notaries still finalize, and a TD
//! that has lost its state still catches up from genesis: none of the
//! batches it has to fetch may depend on the missing notary.
//!
//! On GCP, us-central1-f ran out of capacity with notary-3 stopped, and
//! every TD replaying from genesis stalled within a few blocks: each retry
//! for a batch went to the same notary as the first request, and a quarter
//! of the batches were assigned to notary-3.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{notary_height, td_caught_up, tds_agree, wait};
use devnet::config::{Devnet, Node};
use devnet::gateway::Gateway;
use devnet::supervisor::Supervisor;

#[test]
#[cfg_attr(
    debug_assertions,
    ignore = "release only: a debug TD can't replay 300+ blocks of encrypted orders within the 90 s limit (CI runs it in release)"
)]
fn tds_catch_up_with_a_notary_gone_for_good() {
    let d = Devnet {
        base_port: 28_300,
        data_dir: std::env::temp_dir().join(format!("vtob-devnet-gone-{}", std::process::id())),
        snapshot_every: 25,
        // The single KMS, as the GCP deploy still runs it: keeps that path
        // covered while the custody set replaces it.
        custodians: 0,
        ..Devnet::default()
    };
    let _ = std::fs::remove_dir_all(&d.data_dir);
    devnet::write_local_policy(&d).unwrap();
    let sup = Arc::new(Supervisor::new(d.clone(), env!("CARGO_BIN_EXE_vtob-devnet").into()));
    sup.start_all().unwrap();
    let gw = Gateway::start(d.clone(), 300).unwrap();
    wait("finality", Duration::from_secs(20), || gw.lock().stats.finalized > 300);
    wait("replicas agree", Duration::from_secs(10), || tds_agree(&gw, &d));

    // notary-3 goes away and never comes back.
    sup.kill(Node::Notary(3)).unwrap();
    let before = notary_height(&gw, &d);
    std::thread::sleep(Duration::from_secs(3));
    assert!(notary_height(&gw, &d) > before + 5, "three notaries stopped finalizing");

    // A history long enough that replaying it takes thousands of batch
    // fetches, a quarter of them first addressed to notary-3.
    wait("300 blocks", Duration::from_secs(120), || notary_height(&gw, &d) >= 300);

    // td-0 loses everything (as a TD VM recreated with a new data disk
    // does) and replays from genesis while the network keeps running.
    sup.kill(Node::Td(0)).unwrap();
    std::fs::remove_dir_all(d.dir(Node::Td(0))).unwrap();
    std::thread::sleep(Duration::from_secs(5));
    let behind = notary_height(&gw, &d);
    sup.start(Node::Td(0)).unwrap();
    let took = wait(
        "td-0 replays from genesis and serves, with notary-3 gone",
        Duration::from_secs(90),
        || td_caught_up(&gw, &d, 0),
    );
    println!("td-0 replayed {behind}+ blocks from genesis in {} ms", took.as_millis());
    wait("replicas agree", Duration::from_secs(30), || tds_agree(&gw, &d));

    // The other TDs, still up, keep following too.
    for j in [1, 2] {
        wait(&format!("td-{j} keeps up"), Duration::from_secs(30), || {
            td_caught_up(&gw, &d, j)
        });
    }
    wait("every receipted order finalized", Duration::from_secs(30), || {
        gw.receipted_unfinalized(Duration::from_secs(5)) == 0
    });
    assert_eq!(gw.lock().stats.refused, 0);
    sup.stop_all();
    let _ = std::fs::remove_dir_all(&d.data_dir);
}
