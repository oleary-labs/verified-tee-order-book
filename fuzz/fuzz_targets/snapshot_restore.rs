//! Snapshot opening and state restore never panic: arbitrary bytes through
//! `snapshot::open`, and mutated state images through the restore phases.
//! Only authenticated snapshots reach restore, so this is defense in depth:
//! a malformed image must be refused, never crash a restarting replica.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use merkle::Blinding;
use state::snapshot::{Image, StateImage, check_encoding, check_shape, rebuild_state, restore};
use state::{Committer, Input, InputBlock, State};
use types::account::RegisterAccount;
use types::order::{Order, OrderBody, OrderKind, Side, SideKind, Stp};
use types::system::{AdminAction, AdminTx, Deposit, MarketConfig, MarketStatus};

/// A small valid image: two markets, a few accounts, resting orders.
fn seed() -> &'static (StateImage, [u8; 32]) {
    static S: OnceLock<(StateImage, [u8; 32])> = OnceLock::new();
    S.get_or_init(|| {
        let mut s = State::new();
        let mut c: Committer = Committer::new(Blinding::new([1; 32]));
        let mut img = Image::new();
        let mut inputs = vec![];
        for m in 0..2u16 {
            inputs.push(Input::Admin(AdminTx {
                seq: m as u64 + 1,
                action: AdminAction::MarketConfig(MarketConfig {
                    market: m,
                    base_asset: 1,
                    quote_asset: 0,
                    tick_size: 1,
                    lot_size: 1,
                    maker_fee_bps: -1,
                    taker_fee_bps: 3,
                    status: MarketStatus::Active,
                }),
                sig: [0; 64],
            }));
        }
        for a in 0..4u32 {
            inputs.push(Input::RegisterAccount(RegisterAccount { pubkey: [a as u8; 32], possession: [0; 64] }));
            for asset in 0..2u16 {
                inputs.push(Input::Deposit(Deposit {
                    account: a,
                    asset,
                    amount: 1 << 40,
                    deposit_id: (a * 2 + asset as u32) as u64,
                    attestations: vec![],
                }));
            }
        }
        for i in 0..24u64 {
            let bid = i % 2 == 0;
            inputs.push(Input::Order(Order {
                account: (i % 4) as u32,
                nonce: i / 4 + 1,
                expiry_height: u32::MAX,
                body: OrderBody::Place {
                    market: (i % 2) as u16,
                    side_kind: SideKind::new(if bid { Side::Bid } else { Side::Ask }, OrderKind::Limit, Stp::CancelTaker),
                    price_ticks: if bid { 90 - i } else { 110 + i },
                    qty_lots: 1 + i % 3,
                },
            }));
        }
        let out = s.apply(&InputBlock { height: 1, time_ns: 0, inputs }).expect("genesis");
        c.commit(1, &out.changes);
        img.apply(1, &out.changes);
        (img.to_state_image(), c.roots().state_root)
    })
}

fn phases(img: &StateImage) {
    if check_shape(img).is_ok()
        && let Ok(s) = rebuild_state(img)
    {
        let _ = check_encoding(&s, img, 1);
    }
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    match data[0] % 3 {
        // Arbitrary bytes as a sealed snapshot.
        0 => {
            let _ = td_node::snapshot::open(&[7; 32], &data[1..], 1);
        }
        // Arbitrary bytes as a state image.
        1 => {
            if let Ok(img) = borsh::from_slice::<StateImage>(&data[1..]) {
                phases(&img);
            }
        }
        // A valid image with bytes of one leaf's ID or value overwritten.
        _ => {
            let (base, root) = seed();
            let mut img = base.clone();
            let rest = &data[1..];
            if rest.len() < 3 {
                return;
            }
            let leaf = &mut img.leaves[rest[0] as usize % base.leaves.len()];
            let field = if rest[1] % 2 == 0 { &mut leaf.value } else { &mut leaf.id };
            let at = rest[2] as usize % (field.len() + 1);
            field.truncate(at);
            field.extend_from_slice(&rest[3..]);
            phases(&img);
            // The root check must refuse whatever the mutation broke.
            if &img != base {
                assert!(restore(Blinding::new([1; 32]), &img, root, 1).is_err());
            }
        }
    }
});
