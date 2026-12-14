//! Perps on the devnet, on real processes: a UI account goes about 100
//! lots long BTC-PERP against the bots, a price shock leaves it below
//! maintenance but solvent, and the liquidation reaches it over its
//! attested session: a closing order in its activity, and a smaller
//! position. The replicas agree throughout.
//!
//! The shock is sized from the account's own position and margin, as its
//! session reports them: the drop that leaves its equity at half its new
//! maintenance requirement. The bots' prices drift a few basis points;
//! that target leaves about 125 bps of slack either way.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{tds_agree, wait};
use devnet::config::Devnet;
use devnet::gateway::Gateway;
use devnet::supervisor::Supervisor;
use td_node::Event;
use types::order::{OrderBody, OrderKind, Side, SideKind, Stp};

const ACCOUNT: u32 = 1;
const TARGET_LOTS: i64 = 100;

#[test]
fn a_shocked_perp_position_is_liquidated_and_its_owner_sees_it() {
    let d = Devnet {
        base_port: 28_500,
        data_dir: std::env::temp_dir().join(format!("vtob-devnet-perps-{}", std::process::id())),
        ..Devnet::default()
    };
    let perp = d.markets; // BTC-PERP
    let _ = std::fs::remove_dir_all(&d.data_dir);
    devnet::write_local_policy(&d).unwrap();
    let sup = Arc::new(Supervisor::new(d.clone(), env!("CARGO_BIN_EXE_vtob-devnet").into()));
    sup.start_all().unwrap();
    let gw = Gateway::start(d.clone(), 300).unwrap();
    gw.select_account(ACCOUNT);
    wait("trades in BTC-PERP", Duration::from_secs(30), || {
        gw.lock().trades.get(&perp).is_some_and(|t| !t.is_empty())
    });
    wait("the account's session", Duration::from_secs(15), || {
        let s = gw.lock();
        s.account.replica.is_some() && s.account.error.is_none()
    });

    // Go long, 20 lots at a time, until about 100.
    let size = |gw: &Gateway| {
        let s = gw.lock();
        s.account
            .positions
            .iter()
            .find(|p| p.market == perp)
            .map_or(0, |p| p.size_lots)
    };
    for _ in 0..30 {
        if size(&gw) >= TARGET_LOTS {
            break;
        }
        let ask = {
            let s = gw.lock();
            s.client.book(perp).and_then(|b| b.best().1)
        };
        if let Some(ask) = ask {
            gw.order(
                ACCOUNT,
                OrderBody::Place {
                    market: perp,
                    side_kind: SideKind::new(Side::Bid, OrderKind::Ioc, Stp::CancelTaker),
                    price_ticks: ask + ask / 1_000,
                    qty_lots: 20,
                },
            )
            .unwrap();
        }
        std::thread::sleep(Duration::from_millis(1_500));
    }
    wait("the long position", Duration::from_secs(10), || {
        size(&gw) >= TARGET_LOTS
    });
    // Let the session catch up with the last fill.
    std::thread::sleep(Duration::from_secs(2));

    // Size the drop: equity E falls by N·d (N the notional at the mark),
    // and maintenance is 2.5% of N·(1 − d). Aim for E − N·d = 1.25% of
    // N·(1 − d), so d = (E − 0.0125 N) / (0.9875 N).
    let (lots, mark, equity, maintenance) = {
        let s = gw.lock();
        let p = s.account.positions.iter().find(|p| p.market == perp).expect("position");
        (
            p.size_lots,
            p.mark_ticks.expect("marked"),
            s.account.margin.0,
            s.account.margin.1,
        )
    };
    let notional = lots as f64 * mark as f64;
    let drop = (equity as f64 - 0.0125 * notional) / (0.9875 * notional);
    assert!(
        (0.02..0.5).contains(&drop),
        "{lots} lots at {mark}, equity {equity}: drop {drop}"
    );
    let bps = -(drop * 10_000.0).round() as i64;
    println!("{lots} lots at {mark}; equity {equity}, maintenance {maintenance}; shock {bps} bps");
    let before = gw.lock().account.activity.len();
    gw.shock(perp, bps);

    // The liquidation reaches the owner: a closing order that filled, and
    // a smaller position.
    wait(
        "a liquidation in the account's activity",
        Duration::from_secs(30),
        || {
            let s = gw.lock();
            s.account
            .activity
            .iter()
            .take(s.account.activity.len().saturating_sub(before))
            .any(|r| matches!(r.event, Event::Liquidation { market, filled_lots, .. } if market == perp && filled_lots > 0))
        },
    );
    wait("a smaller position", Duration::from_secs(10), || size(&gw) < lots);
    {
        let s = gw.lock();
        let rows: Vec<_> = s
            .account
            .activity
            .iter()
            .filter(|r| !matches!(r.event, Event::Order(_)))
            .map(|r| (r.height, r.event))
            .collect();
        println!("liquidation activity: {rows:?}");
        println!("positions: {:?}; margin {:?}", s.account.positions, s.account.margin);
    }
    wait("replicas agree", Duration::from_secs(15), || tds_agree(&gw, &d));
    assert_eq!(gw.lock().stats.refused, 0);
    sup.stop_all();
    let _ = std::fs::remove_dir_all(&d.data_dir);
}
