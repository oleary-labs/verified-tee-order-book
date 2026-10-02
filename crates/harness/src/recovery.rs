//! `vtob recovery-bench` (chunk 7): snapshot size and cost, recovery time
//! by phase at large live-order counts, replay cost per block, and how much
//! a concurrent snapshot slows `apply`.

use std::collections::{BTreeMap, VecDeque};
use std::time::Instant;

use lightclient::LightClient;
use merkle::Blinding;
use state::snapshot::{Image, check_encoding, check_shape, rebuild_state, rebuild_tree};
use state::{Committer, Input, InputBlock, State};
use td_node::snapshot;
use types::account::RegisterAccount;
use types::commitment::BlockCommitment;
use types::order::{Order, OrderBody, OrderId, OrderKind, Side, SideKind, Stp};
use types::system::{AdminAction, AdminTx, Deposit, MarketConfig, MarketStatus};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const BLINDING: [u8; 32] = [0x5a; 32];
const KEY: [u8; 32] = [0x77; 32];
const MARKETS: u16 = 8;
/// Bids rest below this price and asks above it, so nothing crosses.
const MID: u64 = 1_000_000;

fn place(account: u32, nonce: u64, i: u64) -> Input {
    let bid = i.is_multiple_of(2);
    let offset = 1 + (i / 2) % 50_000;
    Input::Order(Order {
        account,
        nonce,
        expiry_height: u32::MAX,
        body: OrderBody::Place {
            market: (i % MARKETS as u64) as u16,
            side_kind: SideKind::new(
                if bid { Side::Bid } else { Side::Ask },
                OrderKind::Limit,
                Stp::CancelTaker,
            ),
            price_ticks: if bid { MID - offset } else { MID + offset },
            qty_lots: 1 + i % 10,
        },
    })
}

struct Book {
    state: State,
    committer: Committer,
    image: Image,
    accounts: u32,
    nonces: Vec<u64>,
    height: u64,
    placed: u64,
    /// Live orders, oldest first: `(account, nonce that placed it)`.
    fifo: VecDeque<(u32, u64)>,
}

impl Book {
    fn apply(&mut self, inputs: Vec<Input>) -> (f64, f64, f64) {
        self.height += 1;
        let block = InputBlock {
            height: self.height,
            time_ns: 0,
            inputs,
        };
        let t = Instant::now();
        let out = self.state.apply(&block).expect("next height");
        let a = t.elapsed().as_secs_f64();
        let t = Instant::now();
        self.committer.commit(self.height, &out.changes);
        let c = t.elapsed().as_secs_f64();
        let t = Instant::now();
        self.image.apply(self.height, &out.changes);
        (a, c, t.elapsed().as_secs_f64())
    }

    fn next_order(&mut self) -> Input {
        let i = self.placed;
        self.placed += 1;
        let a = (i % self.accounts as u64) as u32;
        self.nonces[a as usize] += 1;
        self.fifo.push_back((a, self.nonces[a as usize]));
        place(a, self.nonces[a as usize], i)
    }

    /// A steady-state block: cancel the oldest live orders, place as many new ones.
    fn churn(&mut self, n: usize) -> Vec<Input> {
        let mut v = Vec::with_capacity(n);
        for _ in 0..n / 2 {
            let (a, placed_with) = self.fifo.pop_front().expect("live orders");
            let target = OrderId::Nonce(placed_with);
            self.nonces[a as usize] += 1;
            v.push(Input::Order(Order {
                account: a,
                nonce: self.nonces[a as usize],
                expiry_height: u32::MAX,
                body: OrderBody::Cancel { target },
            }));
            v.push(self.next_order());
        }
        v
    }

    fn live(&self) -> u64 {
        self.state.resting_orders() as u64
    }
}

fn build(orders: usize) -> Book {
    let accounts = (orders / 100).max(1_000) as u32;
    let mut b = Book {
        state: State::new(),
        committer: Committer::new(Blinding::new(BLINDING)),
        image: Image::new(),
        accounts,
        nonces: vec![0; accounts as usize],
        height: 0,
        placed: 0,
        fifo: VecDeque::with_capacity(orders),
    };
    let mut genesis: Vec<Input> = (0..MARKETS)
        .map(|m| {
            Input::Admin(AdminTx {
                seq: m as u64 + 1,
                action: AdminAction::MarketConfig(MarketConfig {
                    market: m,
                    base_asset: 1,
                    quote_asset: 0,
                    tick_size: 1,
                    lot_size: 1,
                    maker_fee_bps: 0,
                    taker_fee_bps: 5,
                    status: MarketStatus::Active,
                }),
                sig: [0; 64],
            })
        })
        .collect();
    for a in 0..accounts {
        genesis.push(Input::RegisterAccount(RegisterAccount {
            pubkey: [1; 32],
            possession: [0; 64],
        }));
        for asset in [0u16, 1] {
            genesis.push(Input::Deposit(Deposit {
                account: a,
                asset,
                amount: u64::MAX / 4,
                deposit_id: a as u64 * 2 + asset as u64,
                attestations: vec![],
            }));
        }
    }
    b.apply(genesis);
    while b.placed < orders as u64 {
        let n = (orders as u64 - b.placed).min(100_000) as usize;
        let block: Vec<Input> = (0..n).map(|_| b.next_order()).collect();
        b.apply(block);
    }
    assert_eq!(b.live(), orders as u64, "every order rests");
    b
}

fn rss_mb() -> f64 {
    std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.trim().parse::<f64>().ok())
        .map_or(0.0, |kb| kb / 1024.0)
}

/// A snapshot body's encoding, as `Replica::snapshot` writes it.
fn encoded_body(image: &Image) -> Vec<u8> {
    let lc = LightClient::new([0; 32], &[], BTreeMap::new());
    let mut pt = borsh::to_vec(&lc.checkpoint()).expect("encodable");
    image.encode_into(&mut pt);
    pt
}

pub fn run(order_counts: &[usize], threads: usize, block: usize) -> Result<()> {
    println!("recovery bench: {threads} threads, {block}-input churn blocks, {MARKETS} markets");
    for &orders in order_counts {
        let t = Instant::now();
        let mut b = build(orders);
        let build_s = t.elapsed().as_secs_f64();
        let leaves = b.committer.leaves();
        println!(
            "\n== {orders} live orders: {leaves} leaves, {} accounts; built in {build_s:.1} s; RSS {:.0} MB",
            b.accounts,
            rss_mb()
        );

        // Steady-state replay cost per block, image maintenance included.
        let mut apply = Vec::new();
        for _ in 0..10 {
            let inputs = b.churn(block);
            apply.push(b.apply(inputs));
        }
        let med = |k: usize| {
            let mut v: Vec<f64> = apply.iter().map(|x| [x.0, x.1, x.2][k]).collect();
            v.sort_by(f64::total_cmp);
            v[v.len() / 2] * 1e3
        };
        let (a_ms, c_ms, i_ms) = (med(0), med(1), med(2));
        println!(
            "replay per block: apply {a_ms:.1} ms + commit {c_ms:.1} ms = {:.1} ms; image upkeep {i_ms:.1} ms (snapshot worker)",
            a_ms + c_ms
        );

        // Snapshot: encode the image straight into one buffer, then seal.
        let t = Instant::now();
        let pt = encoded_body(&b.image);
        let export_s = t.elapsed().as_secs_f64();
        let commitment = BlockCommitment {
            height: b.height - 1,
            block_hash: [1; 32],
            prev_commitment: [0; 32],
            outcomes_root: [0; 32],
            state_root: b.committer.roots().state_root,
            market_data_hash: [0; 32],
            code_measurement: [0; 48],
        };
        let t = Instant::now();
        let sealed = snapshot::seal_encoded(&KEY, [0; 32], commitment, pt, [3; 16], threads);
        let seal_s = t.elapsed().as_secs_f64();
        println!(
            "snapshot: {:.1} MB ({:.0} B/leaf); export {:.2} s, seal {:.2} s; RSS {:.0} MB",
            sealed.len() as f64 / 1e6,
            sealed.len() as f64 / leaves as f64,
            export_s,
            seal_s,
            rss_mb()
        );

        // Apply while a snapshot worker seals concurrently.
        let worker_image = b.image.clone();
        let mut contended = Vec::new();
        std::thread::scope(|s| -> Result<()> {
            let h = s.spawn(move || {
                let pt = encoded_body(&worker_image);
                snapshot::seal_encoded(&KEY, [0; 32], commitment, pt, [4; 16], threads).len()
            });
            for _ in 0..10 {
                let inputs = b.churn(block);
                contended.push(b.apply(inputs));
            }
            h.join().map_err(|_| "snapshot worker panicked")?;
            Ok(())
        })?;
        let mut c: Vec<f64> = contended.iter().map(|x| x.0 + x.1).collect();
        c.sort_by(f64::total_cmp);
        println!(
            "apply + commit while sealing: median {:.1} ms per block ({:+.0}%), max {:.1} ms",
            c[c.len() / 2] * 1e3,
            (c[c.len() / 2] * 1e3 / (a_ms + c_ms) - 1.0) * 100.0,
            c[c.len() - 1] * 1e3
        );

        // Recovery from the sealed snapshot, by phase.
        let state_root = commitment.state_root;
        drop(b);
        let t0 = Instant::now();
        let (_, opened) = snapshot::open(&KEY, &sealed, threads).map_err(|e| format!("{e:?}"))?;
        let open_s = t0.elapsed().as_secs_f64();
        let img = opened.state;
        let t = Instant::now();
        check_shape(&img).map_err(|e| format!("{e:?}"))?;
        let shape_s = t.elapsed().as_secs_f64();
        let t = Instant::now();
        let committer = rebuild_tree(Blinding::new(BLINDING), &img.leaves, threads);
        let tree_s = t.elapsed().as_secs_f64();
        assert_eq!(committer.roots().state_root, state_root, "restored root");
        let t = Instant::now();
        let state = rebuild_state(&img).map_err(|e| format!("{e:?}"))?;
        let state_s = t.elapsed().as_secs_f64();
        let t = Instant::now();
        check_encoding(&state, &img, threads).map_err(|e| format!("{e:?}"))?;
        let enc_s = t.elapsed().as_secs_f64();
        let total = t0.elapsed().as_secs_f64();
        println!(
            "recovery: open {open_s:.2} s + checks {shape_s:.2} s + tree {tree_s:.2} s + state {state_s:.2} s + re-encode {enc_s:.2} s = {total:.2} s (before replay); RSS {:.0} MB",
            rss_mb()
        );
        // Replay must outrun new blocks arriving at `block` inputs every
        // 200 ms. Worst case: the snapshot is N blocks old.
        let per_block = (a_ms + c_ms) / 1e3;
        let (replay_bps, arrive_bps) = (1.0 / per_block, 5.0);
        let rows: Vec<String> = [100u64, 300, 1_000]
            .iter()
            .map(|n| {
                let backlog = *n as f64 + total * arrive_bps;
                let catch_up = backlog / (replay_bps - arrive_bps);
                format!("N={n}: {:.1} s", total + catch_up)
            })
            .collect();
        println!(
            "time to caught up, snapshot N blocks old, under {:.0}k inputs/s of new blocks (replay {:.1} blocks/s): {}",
            block as f64 * arrive_bps / 1e3,
            replay_bps,
            rows.join(", ")
        );
    }
    Ok(())
}
