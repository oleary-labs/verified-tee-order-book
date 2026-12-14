//! A minimal HTTP/1.1 server for the UI: the page, a server-sent event
//! stream of the gateway's view, and a few JSON actions.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use types::order::{OrderBody, OrderId, OrderKind, Side, SideKind, Stp};

use crate::config::{Node, now_ns};
use crate::gateway::{Gateway, HUMANS, percentile};
use crate::supervisor::Supervisor;

const PAGE: &str = include_str!("../ui/index.html");

/// `sup` is the process supervisor when the gateway runs inside the local
/// launcher; elsewhere (systemd on GCP) the UI's node controls are off.
pub fn serve(addr: SocketAddr, gw: Arc<Gateway>, sup: Option<Arc<Supervisor>>) -> io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    std::thread::spawn(move || {
        for s in listener.incoming().flatten() {
            let (gw, sup) = (gw.clone(), sup.clone());
            std::thread::spawn(move || {
                let _ = handle(s, &gw, sup.as_deref());
            });
        }
    });
    Ok(())
}

fn respond(s: &mut TcpStream, status: &str, ctype: &str, body: &[u8]) -> io::Result<()> {
    write!(
        s,
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    s.write_all(body)
}

fn handle(mut s: TcpStream, gw: &Gateway, sup: Option<&Supervisor>) -> io::Result<()> {
    let mut r = BufReader::new(s.try_clone()?);
    let mut line = String::new();
    r.read_line(&mut line)?;
    let mut parts = line.split_whitespace();
    let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or("/"));
    let mut len = 0usize;
    loop {
        let mut h = String::new();
        r.read_line(&mut h)?;
        let h = h.trim();
        if h.is_empty() {
            break;
        }
        if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
            len = v.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0u8; len.min(1 << 20)];
    r.read_exact(&mut body)?;
    match (method, path) {
        ("GET", "/") => respond(&mut s, "200 OK", "text/html; charset=utf-8", PAGE.as_bytes()),
        ("GET", "/events") => events(s, gw, sup),
        ("POST", p) if p.starts_with("/api/") => {
            let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            let out = match action(&p[5..], &v, gw, sup) {
                Ok(v) => v,
                Err(e) => json!({ "error": e }),
            };
            respond(&mut s, "200 OK", "application/json", out.to_string().as_bytes())
        }
        _ => respond(&mut s, "404 Not Found", "text/plain", b"not found"),
    }
}

fn num(v: &Value, k: &str) -> Result<u64, String> {
    v.get(k).and_then(Value::as_u64).ok_or(format!("missing {k}"))
}

fn action(name: &str, v: &Value, gw: &Gateway, sup: Option<&Supervisor>) -> Result<Value, String> {
    match name {
        "order" => {
            let account = num(v, "account")? as u32;
            let side = if v.get("side").and_then(Value::as_str) == Some("sell") {
                Side::Ask
            } else {
                Side::Bid
            };
            let kind = match v.get("kind").and_then(Value::as_str) {
                Some("ioc") => OrderKind::Ioc,
                Some("post") => OrderKind::PostOnly,
                Some("market") => OrderKind::Market,
                _ => OrderKind::Limit,
            };
            let body = OrderBody::Place {
                market: num(v, "market")? as u16,
                side_kind: SideKind::new(side, kind, Stp::CancelMaker),
                price_ticks: num(v, "price")?,
                qty_lots: num(v, "qty")?,
            };
            let nonce = gw.order(account, body)?;
            Ok(json!({ "ok": true, "order": nonce }))
        }
        "cancel" => {
            let body = OrderBody::Cancel {
                target: OrderId::Nonce(num(v, "order")?),
            };
            gw.order(num(v, "account")? as u32, body)?;
            Ok(json!({ "ok": true }))
        }
        "account" => {
            let a = num(v, "account")? as u32;
            if a >= HUMANS {
                return Err("UI accounts are 0..4".into());
            }
            gw.select_account(a);
            Ok(json!({ "ok": true }))
        }
        "bots" => {
            gw.lock().bots_rate = num(v, "rate")?.min(20_000);
            Ok(json!({ "ok": true }))
        }
        "shock" => {
            let market = num(v, "market")? as u16;
            let bps = v.get("bps").and_then(Value::as_i64).ok_or("missing bps")?;
            if !gw.d.all_markets().contains(&market) || !(-5_000..=5_000).contains(&bps) {
                return Err("a market, and a move within ±50%".into());
            }
            gw.shock(market, bps);
            Ok(json!({ "ok": true }))
        }
        "kill" | "restart" | "start" => {
            let sup = sup.ok_or("node controls are only available in a local devnet")?;
            let n: Node = v.get("node").and_then(Value::as_str).ok_or("missing node")?.parse()?;
            let r = match name {
                "kill" => sup.kill(n),
                "restart" => sup.restart(n),
                _ => sup.start(n),
            };
            r.map_err(|e| e.to_string())?;
            Ok(json!({ "ok": true }))
        }
        _ => Err(format!("unknown action {name}")),
    }
}

fn hex8(h: &[u8; 32]) -> String {
    h[..4].iter().map(|b| format!("{b:02x}")).collect()
}

/// The gateway's view as one JSON object.
pub fn snapshot(gw: &Gateway, sup: Option<&Supervisor>) -> Value {
    let s = gw.lock();
    let d = &gw.d;
    let markets: Vec<Value> = d
        .all_markets()
        .map(|m| {
            let (bids, asks) = s.client.book(m).map(|b| b.depth()).unwrap_or_default();
            let lvl = |v: &[(u64, u128, u32)]| -> Vec<Value> {
                v.iter()
                    .take(14)
                    .map(|(p, q, n)| json!([p, q.to_string(), n]))
                    .collect()
            };
            let trades: Vec<Value> = s
                .trades
                .get(&m)
                .map(|q| {
                    q.iter()
                        .take(25)
                        .map(|t| json!([t.price, t.qty, t.taker_side, t.at_ms]))
                        .collect()
                })
                .unwrap_or_default();
            json!({
                "id": m,
                "name": d.market_name(m),
                "perp": d.is_perp(m),
                // The price the gateway's oracle last published (perps only).
                "oracle": s.oracle.get(&m),
                "bids": lvl(&bids),
                "asks": lvl(&asks),
                "trades": trades,
            })
        })
        .collect();
    let now = std::time::Instant::now();
    let nodes: Vec<Value> = d
        .nodes()
        .into_iter()
        .map(|n| {
            let st = s
                .nodes
                .get(&n)
                .filter(|(_, t)| now.duration_since(*t) < Duration::from_secs(2));
            // Without a supervisor, a node is alive if it answers.
            let alive = sup.map_or(st.is_some(), |s| s.alive(n));
            match st {
                Some((st, _)) => json!({
                    "name": n.to_string(), "alive": alive, "responding": true, "pid": st.pid,
                    "height": st.height, "halted": st.halted, "serving": st.serving,
                    "snapshot": st.snapshot, "agreement": st.agreement.as_ref().map(hex8),
                    "items": st.items, "uptime_s": st.uptime_ms / 1000,
                }),
                None => json!({ "name": n.to_string(), "alive": alive, "responding": false, "pid": sup.and_then(|s| s.pid(n)) }),
            }
        })
        .collect();
    let a = &s.account;
    let st = &s.stats;
    json!({
        "controls": sup.is_some(),
        "now_ms": now_ns() / 1_000_000,
        "feed_height": s.client.height(),
        "finalized_height": s.finalized_height,
        "markets": markets,
        "nodes": nodes,
        "account": {
            "id": a.account, "height": a.height, "replica": a.replica, "error": a.error,
            "balances": a.balances.iter().map(|(asset, f, l)| json!([asset, f.to_string(), l.to_string()])).collect::<Vec<_>>(),
            "orders": a.orders.iter().map(|o| json!({
                "market": o.market, "id": match o.id { OrderId::Nonce(n) => n, OrderId::Channel { seq, .. } | OrderId::Liquidation { seq } => seq as u64 },
                "side": o.side, "price": o.price_ticks, "qty": o.qty_lots,
            })).collect::<Vec<_>>(),
            "activity": a.activity.iter().take(30).map(|r| {
                let td_node::Event::Order(o) = r.event else {
                    return json!({ "height": r.height, "text": describe(&r.event) });
                };
                json!({
                    "height": r.height,
                    "id": match o.id { OrderId::Nonce(n) => n, OrderId::Channel { seq, .. } | OrderId::Liquidation { seq } => seq as u64 },
                    "kind": format!("{:?}", o.kind),
                    "status": match o.status {
                        state::Status::Accepted => "accepted".to_string(),
                        state::Status::Rejected(c) => format!("{c:?}"),
                    },
                    "filled": o.filled,
                    "rested": o.rested,
                    "cancelled": o.cancelled.map(|(q, why)| json!([q, format!("{why:?}")])),
                })
            }).collect::<Vec<_>>(),
            "positions": a.positions.iter().map(|p| json!({
                "market": p.market, "size": p.size_lots, "entry": p.entry_cost.to_string(), "mark": p.mark_ticks,
                "funding": p.pending_funding.to_string(),
            })).collect::<Vec<_>>(),
            "equity": a.margin.0.to_string(),
            "maintenance": a.margin.1.to_string(),
            "fills": a.fills.iter().take(20).map(|f| json!({
                "height": f.height, "market": f.market, "side": f.side, "price": f.price_ticks,
                "qty": f.qty_lots, "maker": f.maker, "fee": f.fee.to_string(),
            })).collect::<Vec<_>>(),
        },
        "stats": {
            "bots_rate": s.bots_rate,
            "submitted": st.submitted, "receipted": st.receipted, "finalized": st.finalized,
            "refused": st.refused, "resent": st.resent, "last_refusal": st.last_refusal,
            "frames_verified": st.frames_verified, "frames_rejected": st.frames_rejected,
            "feed_restarts": st.feed_restarts,
            "receipt_p50": percentile(&st.receipt_ms, 0.5), "receipt_p99": percentile(&st.receipt_ms, 0.99),
            "final_p50": percentile(&st.final_ms, 0.5), "final_p99": percentile(&st.final_ms, 0.99),
        },
    })
}

fn events(mut s: TcpStream, gw: &Gateway, sup: Option<&Supervisor>) -> io::Result<()> {
    write!(
        s,
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-store\r\nConnection: keep-alive\r\n\r\n"
    )?;
    loop {
        let v = snapshot(gw, sup);
        write!(s, "data: {v}\n\n")?;
        s.flush()?;
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// A block-level account event, for the activity table.
fn describe(e: &td_node::Event) -> String {
    use td_node::Event;
    let side = |s: u8| if s == 0 { "buy" } else { "sell" };
    match *e {
        Event::Order(_) => String::new(),
        Event::Liquidation {
            market,
            side: s,
            qty_lots,
            limit_ticks,
            filled_lots,
            fee,
            ..
        } => format!(
            "liquidation: {} {qty_lots} in market {market}, no worse than {limit_ticks}: filled {filled_lots}, fee {fee}",
            side(s)
        ),
        Event::OrderCancelled {
            market,
            id,
            qty_lots,
            reason,
        } => format!("order {id:?} in market {market} cancelled ({reason:?}): {qty_lots} lots"),
        Event::Adl {
            market,
            bankrupt,
            side: s,
            qty_lots,
            price,
        } => format!(
            "{}: {} {qty_lots} in market {market} at {price}",
            if bankrupt {
                "deleveraged (bankrupt)"
            } else {
                "deleveraged against a bankrupt account"
            },
            side(s)
        ),
        Event::CollateralSeized { asset, amount, value } => {
            format!("collateral to the insurance fund: {amount} of asset {asset}, credited {value}")
        }
        Event::InsurancePayout { amount } => format!("insurance fund covered {amount}"),
        Event::Waiting { reason } => format!("below maintenance, waiting: {reason:?}"),
        Event::ChannelClosed { channel, end } => format!("channel {channel} closed ({end:?})"),
        Event::TriggerFired {
            market,
            trigger,
            status,
        } => match status {
            state::Status::Accepted => format!("trigger {trigger} in market {market} fired"),
            state::Status::Rejected(c) => {
                format!("trigger {trigger} in market {market} fired, its order refused: {c:?}")
            }
        },
        Event::TriggerCancelled { market, trigger } => {
            format!("trigger {trigger} in market {market} cancelled by cancel-all")
        }
        Event::TwapSlice {
            market,
            twap,
            slice,
            qty_lots,
            filled_lots,
            ..
        } => format!("TWAP {twap} in market {market}: slice {slice}, {filled_lots} of {qty_lots} filled"),
        Event::TwapEnded { market, twap, end } => format!("TWAP {twap} in market {market} ended: {end:?}"),
        Event::OrderQueued { market, id, until } => {
            format!("order {id:?} in market {market} waits out the speed bump until height {until}")
        }
        Event::OrderReleased { market, id, status } => match status {
            state::Status::Accepted => format!("order {id:?} in market {market} ran after the speed bump"),
            state::Status::Rejected(c) => {
                format!("order {id:?} in market {market} refused after the speed bump: {c:?}")
            }
        },
        Event::FundingSettled { market, amount } => {
            let verb = if amount < 0 { "paid" } else { "received" };
            format!("funding in market {market}: {verb} {}", amount.unsigned_abs())
        }
    }
}
