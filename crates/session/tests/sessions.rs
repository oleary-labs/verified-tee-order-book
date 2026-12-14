//! Sessions (chunk 8): an authenticated account gets exactly its own
//! balances, open orders and fills; everything else is refused.

use std::collections::BTreeMap;
use std::sync::Arc;

use adapter::TEST_CHAIN;
use adapter::inputs::TEST_BLINDING_KEY;
use attest::{Measurement, MockQuoter};
use crypto::sig::Keypair;
use ingress::Pinned;
use session::proto::{Request, Response, read_msg, write_msg};
use session::view::{FILL_PAGE, NodeView};
use session::{Client, ClientError, Identity, Policy, Server, connect_unauthenticated};
use state::Effect;
use td_node::testkit::{Chain, config, keys};
use td_node::{Crypto, Replica};
use types::tx::Tx;
use workload::{Profile, WorkloadConfig, generate};

const MEASUREMENT: Measurement = Measurement {
    mrtd: [0x4d; 48],
    rtmr: [[0; 48]; 4],
};

fn quoter(seed: u8, measurement: Measurement) -> MockQuoter {
    MockQuoter {
        key: Keypair::from_seed([seed; 32]),
        measurement,
    }
}

/// The trust roots the test TD boots with, and its clients trust.
const ROOTS: [u8; 32] = [0x60; 32];

fn policy_for(q: &MockQuoter, measurements: Vec<Measurement>) -> Policy {
    Policy {
        chain: TEST_CHAIN,
        roots: ROOTS,
        attestation: attest::Policy {
            measurements,
            tcb_statuses: vec![],
            mock_attestor: Some(q.key.public()),
            ..attest::Policy::default()
        },
        registration: None,
    }
}
const HELD_BACK: usize = 5;

fn crypto() -> Crypto {
    Crypto {
        chain: TEST_CHAIN,
        epochs: BTreeMap::from([(1, adapter::epoch_secret())]),
        pinned: Pinned::default(),
        threads: 4,
        custody: None,
    }
}

struct Setup {
    view: Arc<NodeView<Crypto>>,
    chain: Chain,
    attestor: MockQuoter,
    /// Fills per account, counted from block outputs.
    fills: BTreeMap<u32, usize>,
}

/// A replica that has applied all but the last few blocks of a workload.
fn setup() -> Setup {
    setup_with(Profile::Mixed)
}

fn setup_with(profile: Profile) -> Setup {
    let w = generate(&WorkloadConfig {
        profile,
        seed: 4,
        duration_ns: 4_000_000_000,
        rate_per_sec: 1_500,
        markets: 3,
        accounts: 30,
    })
    .unwrap();
    let adapted = adapter::adapt(&w).unwrap();
    let txs: Vec<Tx> = adapter::envelopes::build(&w, &adapted);
    let chain = Chain::build(TEST_CHAIN, 4, &txs, 40, 2);
    let replica = Replica::genesis(
        config(TEST_CHAIN, 4, 2),
        keys(0, TEST_BLINDING_KEY),
        crypto(),
        adapter::inputs::genesis_inputs(&w),
    );
    let view = Arc::new(NodeView::new(replica, 100_000));
    let mut fills = BTreeMap::new();
    for fb in &chain.blocks[..chain.blocks.len() - HELD_BACK] {
        let batches = chain.batches_for(fb);
        view.with_replica(|r| {
            let a = r.apply_block(fb, &batches).unwrap();
            for e in a.output.outcomes.iter().flat_map(|o| &o.effects) {
                if let Effect::Fill { maker, taker, .. } = e {
                    *fills.entry(maker.account).or_default() += 1;
                    *fills.entry(taker.account).or_default() += 1;
                }
            }
            ((), Some(a))
        });
    }
    Setup {
        view,
        chain,
        attestor: quoter(0xa7, MEASUREMENT),
        fills,
    }
}

fn start(s: &Setup) -> (Server, Policy) {
    let identity = Identity::attested(
        &s.attestor,
        keys(0, TEST_BLINDING_KEY).output,
        ROOTS,
        b"registered".to_vec(),
    )
    .unwrap();
    let server = Server::start("127.0.0.1:0", TEST_CHAIN, identity, s.view.clone()).unwrap();
    (server, policy_for(&s.attestor, vec![MEASUREMENT]))
}

fn connect(server: &Server, policy: &Policy, account: u32) -> Client {
    Client::connect(server.addr, policy, account, &adapter::account_keypair(account)).unwrap()
}

#[test]
fn an_account_sees_exactly_its_own_data() {
    let s = setup();
    let (server, policy) = start(&s);
    let height = s.view.height();
    let mut checked_orders = 0;
    let mut activity = 0;
    for account in 0..30u32 {
        let mut c = connect(&server, &policy, account);
        let expected = s.view.with_replica(|r| {
            let st = r.state();
            ((st.balances_of(account), st.orders_of(account)), None)
        });
        match c.request(&Request::Balances).unwrap() {
            Response::Balances { height: h, rows } => {
                assert_eq!(h, height);
                let got: Vec<_> = rows.iter().map(|r| (r.asset, r.free, r.locked)).collect();
                let want: Vec<_> = expected.0.iter().map(|(a, b)| (*a, b.free, b.locked)).collect();
                assert_eq!(got, want, "account {account} balances");
            }
            other => panic!("{other:?}"),
        }
        match c.request(&Request::OpenOrders).unwrap() {
            Response::OpenOrders { orders, .. } => {
                let got: Vec<_> = orders
                    .iter()
                    .map(|o| (o.market, o.id, o.price_ticks, o.qty_lots))
                    .collect();
                let want: Vec<_> = expected
                    .1
                    .iter()
                    .map(|(m, r, _)| (*m, r.order.id, r.price_ticks, r.qty_lots))
                    .collect();
                assert_eq!(got, want, "account {account} orders");
                checked_orders += got.len();
            }
            other => panic!("{other:?}"),
        }
        // Page through every fill.
        let (mut after, mut n) = (0, 0);
        loop {
            match c.request(&Request::Fills { after }).unwrap() {
                Response::Fills {
                    fills, next, truncated, ..
                } => {
                    assert!(!truncated);
                    assert!(fills.len() <= FILL_PAGE);
                    if fills.is_empty() {
                        break;
                    }
                    assert!(fills.iter().all(|f| f.seq > after));
                    n += fills.len();
                    after = next;
                }
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(
            n,
            s.fills.get(&account).copied().unwrap_or(0),
            "account {account} fills"
        );
        // Every order outcome returned is the account's own.
        match c.request(&Request::Activity { after: 0 }).unwrap() {
            Response::Activity { rows, .. } => {
                assert!(!rows.is_empty(), "account {account} has activity");
                assert!(rows.iter().all(|r| match r.event {
                    td_node::Event::Order(o) => o.account == account,
                    _ => true,
                }));
                activity += rows.len();
            }
            other => panic!("{other:?}"),
        }
    }
    assert!(checked_orders > 20 && s.fills.values().sum::<usize>() > 100 && activity > 100);
}

/// On a perps workload, an account's positions and margin are the
/// replica's.
#[test]
fn an_account_sees_its_positions_and_margin() {
    let s = setup_with(Profile::PerpsMixed);
    let (server, policy) = start(&s);
    let height = s.view.height();
    let mut with_positions = 0;
    for account in 0..30u32 {
        let mut c = connect(&server, &policy, account);
        let (positions, margin, marks) = s.view.with_replica(|r| {
            let st = r.state();
            let positions = st.positions_of(account);
            let marks: Vec<_> = positions
                .iter()
                .map(|p| (st.mark(p.0), st.pending_funding(account, p.0)))
                .collect();
            ((positions, st.margin(account), marks), None)
        });
        match c.request(&Request::Positions).unwrap() {
            Response::Positions {
                height: h,
                rows,
                equity,
                initial,
                maintenance,
            } => {
                assert_eq!(h, height);
                let got: Vec<_> = rows
                    .iter()
                    .map(|r| ((r.market, r.size_lots, r.entry_cost), (r.mark_ticks, r.pending_funding)))
                    .collect();
                let want: Vec<_> = positions.iter().copied().zip(marks).collect();
                assert_eq!(got, want, "account {account} positions");
                assert_eq!(
                    (equity, initial, maintenance),
                    (margin.equity, margin.initial, margin.maintenance)
                );
                with_positions += usize::from(!rows.is_empty());
            }
            other => panic!("{other:?}"),
        }
    }
    assert!(with_positions > 10, "{with_positions} accounts hold positions");
}

#[test]
fn unauthenticated_or_forged_sessions_are_refused() {
    let s = setup();
    let (server, policy) = start(&s);
    // A request before authenticating.
    let (mut raw, _) = connect_unauthenticated(server.addr).unwrap();
    write_msg(&mut raw, &Request::Balances).unwrap();
    assert!(matches!(read_msg::<Response>(&mut raw).unwrap(), Response::Denied(_)));
    // Another account's key.
    let err = Client::connect(server.addr, &policy, 3, &adapter::account_keypair(4)).err();
    assert!(matches!(err, Some(ClientError::Denied(_))), "{err:?}");
    // An account that doesn't exist.
    let err = Client::connect(server.addr, &policy, 999, &adapter::account_keypair(999)).err();
    assert!(matches!(err, Some(ClientError::Denied(_))));
    // A signature from one session replayed on another: the exported keying
    // material differs, so it doesn't verify.
    let (mut first, _) = connect_unauthenticated(server.addr).unwrap();
    let exporter = first
        .conn
        .export_keying_material([0u8; 32], b"EXPORTER-vtob-session-auth", None)
        .unwrap();
    let sig = adapter::account_keypair(5).sign(&session::auth_message(&TEST_CHAIN, 5, &exporter));
    write_msg(&mut first, &Request::Auth { account: 5, sig }).unwrap();
    assert_eq!(read_msg::<Response>(&mut first).unwrap(), Response::Authenticated);
    let (mut second, _) = connect_unauthenticated(server.addr).unwrap();
    write_msg(&mut second, &Request::Auth { account: 5, sig }).unwrap();
    assert!(matches!(
        read_msg::<Response>(&mut second).unwrap(),
        Response::Denied(_)
    ));
}

#[test]
fn clients_refuse_unattested_servers() {
    let s = setup();
    let (server, policy) = start(&s);
    let key = adapter::account_keypair(1);
    // Another attestor pinned.
    let p = policy_for(&quoter(1, MEASUREMENT), vec![MEASUREMENT]);
    assert!(matches!(
        Client::connect(server.addr, &p, 1, &key).err(),
        Some(ClientError::Attestation(attest::Refused::BadMockSignature))
    ));
    // A measurement that isn't approved.
    let other = Measurement {
        mrtd: [0; 48],
        rtmr: [[0; 48]; 4],
    };
    let p = policy_for(&s.attestor, vec![other]);
    assert!(matches!(
        Client::connect(server.addr, &p, 1, &key).err(),
        Some(ClientError::Attestation(attest::Refused::Measurement))
    ));
    // Real-TDX policy: mock evidence is refused outright.
    let mut p = policy.clone();
    p.attestation.mock_attestor = None;
    assert!(matches!(
        Client::connect(server.addr, &p, 1, &key).err(),
        Some(ClientError::Attestation(attest::Refused::MockNotAllowed))
    ));
    // A server presenting genuine evidence for some other TD's certificate
    // (a man in the middle replaying it).
    let genuine = Identity::attested(&s.attestor, Keypair::from_seed([7; 32]), ROOTS, vec![]).unwrap();
    let mut forged = Identity::attested(&s.attestor, Keypair::from_seed([7; 32]), ROOTS, vec![]).unwrap();
    forged.hello = genuine.hello.clone();
    let mitm = Server::start("127.0.0.1:0", TEST_CHAIN, forged, s.view.clone()).unwrap();
    assert!(matches!(
        Client::connect(mitm.addr, &policy, 1, &key).err(),
        Some(ClientError::Attestation(attest::Refused::ReportData))
    ));
}

#[test]
fn a_replica_behind_the_latest_certified_height_refuses_queries() {
    let s = setup();
    let (server, policy) = start(&s);
    let total = s.chain.blocks.len() as u64;
    s.view.saw_certified(total);
    let mut c = connect(&server, &policy, 2);
    match c.request(&Request::Balances).unwrap() {
        Response::NotCaughtUp { height, latest } => assert_eq!((height, latest), (total - HELD_BACK as u64, total)),
        other => panic!("{other:?}"),
    }
    // Apply the rest while another session queries concurrently.
    let view = s.view.clone();
    let blocks: Vec<_> = s.chain.blocks[s.chain.blocks.len() - HELD_BACK..].to_vec();
    let batches: Vec<Vec<types::batch::Batch>> = blocks
        .iter()
        .map(|fb| {
            s.chain
                .batches_for(fb)
                .into_iter()
                .map(|b| b.unwrap().clone())
                .collect()
        })
        .collect();
    let applier = std::thread::spawn(move || {
        for (fb, bs) in blocks.iter().zip(&batches) {
            let refs: Vec<Option<&types::batch::Batch>> = bs.iter().map(Some).collect();
            view.with_replica(|r| {
                let a = r.apply_block(fb, &refs).unwrap();
                ((), Some(a))
            });
        }
    });
    let mut answered = None;
    for _ in 0..10_000 {
        if let Response::Balances { height, .. } = c.request(&Request::Balances).unwrap() {
            answered = Some(height);
            break;
        }
    }
    applier.join().unwrap();
    assert_eq!(answered, Some(total), "answered only once caught up");
}

/// A client that requires a registration accepts only a registered output
/// key: what lets it inherit the custodians' host-provenance check.
#[test]
fn clients_require_a_registered_output_key() {
    let s = setup();
    let (server, mut policy) = start(&s);
    let key = adapter::account_keypair(1);
    let accept = |what: &'static [u8]| {
        Some(session::RegistrationCheck(Arc::new(move |reg: &[u8], _: &[u8; 32]| {
            reg == what
        })))
    };
    policy.registration = accept(b"registered");
    assert!(Client::connect(server.addr, &policy, 1, &key).is_ok());
    policy.registration = accept(b"someone else's");
    assert!(matches!(
        Client::connect(server.addr, &policy, 1, &key).err(),
        Some(ClientError::Unregistered)
    ));
}

/// A forged quote can name a registered output key next to the forger's own
/// TLS certificate (report data is whatever the quote's signer chooses), and
/// replay that key's registration. It can't sign with the key: the client
/// refuses.
#[test]
fn a_server_without_the_output_key_is_refused() {
    let s = setup();
    let (_, mut policy) = start(&s);
    policy.registration = Some(session::RegistrationCheck(Arc::new(|reg: &[u8], _: &[u8; 32]| {
        reg == b"registered"
    })));
    let registered = Keypair::from_seed([0x51; 32]).public();
    let tls = session::TlsKey::generate();
    let rd = attest::td_report_data(&registered, &tls.cert, &[0; 32], &[0; 32], &ROOTS);
    let hello = session::proto::Hello {
        evidence: attest::Quoter::evidence(&s.attestor, rd).unwrap(),
        output_key: registered,
        wrap_key: [0; 32],
        nonce: [0; 32],
        roots: ROOTS,
        registration: b"registered".to_vec(),
        possession: [0; 64],
    };
    // The forger signs with its own key, not the registered one.
    let forged = Identity::new(tls, hello, Keypair::from_seed([0x52; 32]));
    let server = Server::start("127.0.0.1:0", TEST_CHAIN, forged, s.view.clone()).unwrap();
    assert!(matches!(
        Client::connect(server.addr, &policy, 1, &adapter::account_keypair(1)).err(),
        Some(ClientError::Possession)
    ));
}

/// A host configures a TD (peers, committee, key source), so it could point
/// a genuine TD at a committee it controls and replay clients' orders
/// through a forged log. The quote binds the roots the TD booted with, and
/// a client refuses roots that aren't its own; a host that also lies in the
/// hello breaks the quote's binding.
#[test]
fn a_td_booted_with_other_trust_roots_is_refused() {
    let s = setup();
    let (_, policy) = start(&s);
    let other = Identity::attested(&s.attestor, Keypair::from_seed([8; 32]), [0x61; 32], vec![]).unwrap();
    let server = Server::start("127.0.0.1:0", TEST_CHAIN, other, s.view.clone()).unwrap();
    assert!(matches!(
        Client::connect(server.addr, &policy, 1, &adapter::account_keypair(1)).err(),
        Some(ClientError::Roots)
    ));
    let mut lying = Identity::attested(&s.attestor, Keypair::from_seed([8; 32]), [0x61; 32], vec![]).unwrap();
    lying.hello.roots = ROOTS;
    let server = Server::start("127.0.0.1:0", TEST_CHAIN, lying, s.view.clone()).unwrap();
    assert!(matches!(
        Client::connect(server.addr, &policy, 1, &adapter::account_keypair(1)).err(),
        Some(ClientError::Attestation(attest::Refused::ReportData))
    ));
}
