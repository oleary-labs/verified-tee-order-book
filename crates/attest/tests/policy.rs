//! Gates (chunk 9), on a real quote captured from a GCP TDX VM (td-0,
//! us-central1-a, stock Ubuntu 24.04 image, RTMR3 extended once with a
//! vtob-devnet build) and its Intel collateral: it verifies, and every
//! policy refusal fires.

use attest::{Evidence, MockBody, MockQuoter, Policy, Refused, unhex, verify};
use crypto::sig::Keypair;

const MRTD: &str = "c1ee9c16e3afc506cfe042c5b846a368528f3b37618eafb27469bc114cf914e9222c91618470e7f2b28ac360968270a5";
const RTMR: [&str; 4] = [
    "2eccde064b5da2462c73d3a51fbc22ce6ed4559f62b6ebbca3d37b4d0d3daa9854fb1024990b6044114ce5edfca061c9",
    "28d79edd08188dcf07fe95c974f9caa32beaf29574a06970ff19a0680c24790e05b393106184dfc72804c9e5eece0129",
    "05625e4f23b67aec47d02e33d11698e14f21396b4c3285d1ceb9d03c4538bc89d755d0eadee0b58b0a80bdddc4013df6",
    "448086dcf4f5496a287c86ab818dfe35e739a41149092a86f6cb862518207a9eebe1ba679ff911af4f2ff323f7fd3445",
];
const BINARY: &str = "1ac1dbea07866fc1ec204300bfb6dfb9d3d656567e2a7af828ac74f03f6aa73229f4ed50a178b52facb3554399d54856";

fn measurement() -> attest::Measurement {
    attest::Measurement {
        mrtd: unhex(MRTD).unwrap(),
        rtmr: RTMR.map(|r| unhex(r).unwrap()),
    }
}

fn evidence() -> Evidence {
    Evidence::Tdx {
        quote: include_bytes!("fixtures/gcp-td-quote.bin").to_vec(),
        collateral: include_bytes!("fixtures/gcp-td-collateral.json").to_vec(),
    }
}

fn now() -> u64 {
    include_str!("fixtures/captured-at").trim().parse().unwrap()
}

fn policy() -> Policy {
    Policy {
        measurements: vec![measurement()],
        tcb_statuses: vec!["UpToDate".into(), "SWHardeningNeeded".into()],
        allow_debug: false,
        mock_attestor: None,
    }
}

const RD: [u8; 64] = [0x11; 64];

#[test]
fn real_quote_verifies() {
    let a = verify(&evidence(), &policy(), &RD, now()).unwrap();
    assert_eq!(a.measurement, measurement());
    assert_eq!(a.tcb_status, "UpToDate");
    assert!(!a.mock);
    // RTMR3 is exactly one extension with the approved binary.
    assert_eq!(a.measurement.rtmr[3], attest::rtmr3_after(&unhex(BINARY).unwrap()));
}

#[test]
fn policy_refusals() {
    // A modified binary: RTMR3 differs from every approved measurement.
    let mut p = policy();
    p.measurements[0].rtmr[3] = attest::rtmr3_after(&[0xab; 48]);
    assert_eq!(verify(&evidence(), &p, &RD, now()), Err(Refused::Measurement));
    // Another image or firmware: MRTD differs.
    let mut p = policy();
    p.measurements[0].mrtd[0] ^= 1;
    assert_eq!(verify(&evidence(), &p, &RD, now()), Err(Refused::Measurement));
    // A TCB status outside policy.
    let mut p = policy();
    p.tcb_statuses = vec!["SWHardeningNeeded".into()];
    assert_eq!(
        verify(&evidence(), &p, &RD, now()),
        Err(Refused::TcbStatus("UpToDate".into()))
    );
    // Report data that doesn't bind what the verifier expects (another
    // key, or a replayed quote for an old nonce).
    assert_eq!(
        verify(&evidence(), &policy(), &[0x22; 64], now()),
        Err(Refused::ReportData)
    );
    // Mock evidence under a real policy.
    let mock = MockQuoter {
        key: Keypair::from_seed([1; 32]),
        measurement: measurement(),
    };
    let e = mock.sign(MockBody {
        measurement: measurement(),
        report_data: RD,
        debug: false,
    });
    assert_eq!(verify(&e, &policy(), &RD, now()), Err(Refused::MockNotAllowed));
}

#[test]
fn tampering_breaks_the_quote() {
    let Evidence::Tdx { quote, collateral } = evidence() else {
        unreachable!()
    };
    // A byte of the TD report body (inside the signed region).
    let mut q = quote.clone();
    q[48 + 200] ^= 1;
    let e = Evidence::Tdx {
        quote: q,
        collateral: collateral.clone(),
    };
    assert!(matches!(verify(&e, &policy(), &RD, now()), Err(Refused::Quote(_))));
    // Report data rewritten to match a different key: the signature breaks.
    let mut q = quote.clone();
    let rd_at = 48 + 584 - 64;
    q[rd_at..rd_at + 64].copy_from_slice(&[0x22; 64]);
    let e = Evidence::Tdx {
        quote: q,
        collateral: collateral.clone(),
    };
    assert!(matches!(
        verify(&e, &policy(), &[0x22; 64], now()),
        Err(Refused::Quote(_))
    ));
    // Collateral altered.
    let mut c: serde_json::Value = serde_json::from_slice(&collateral).unwrap();
    let tcb = c["tcb_info"].as_str().unwrap().replace("UpToDate", "UpToDatf");
    c["tcb_info"] = serde_json::Value::String(tcb);
    let e = Evidence::Tdx {
        quote: quote.clone(),
        collateral: serde_json::to_vec(&c).unwrap(),
    };
    assert!(matches!(verify(&e, &policy(), &RD, now()), Err(Refused::Quote(_))));
    // Stale collateral: verification a year later fails on expiry.
    assert!(matches!(
        verify(&evidence(), &policy(), &RD, now() + 365 * 86_400),
        Err(Refused::Quote(_))
    ));
}

#[test]
fn mock_evidence_and_debug() {
    let mock = MockQuoter {
        key: Keypair::from_seed([1; 32]),
        measurement: measurement(),
    };
    let mut p = policy();
    p.mock_attestor = Some(mock.key.public());
    let body = MockBody {
        measurement: measurement(),
        report_data: RD,
        debug: false,
    };
    assert!(verify(&mock.sign(body), &p, &RD, 0).unwrap().mock);
    // A TD with DEBUG on (only mock evidence can show one: GCP doesn't run
    // debug TDs) is refused unless the policy allows it.
    let dbg = mock.sign(MockBody { debug: true, ..body });
    assert_eq!(verify(&dbg, &p, &RD, 0), Err(Refused::Debug));
    p.allow_debug = true;
    assert!(verify(&dbg, &p, &RD, 0).is_ok());
    // Another attestor's signature.
    let other = MockQuoter {
        key: Keypair::from_seed([2; 32]),
        measurement: measurement(),
    };
    assert_eq!(verify(&other.sign(body), &p, &RD, 0), Err(Refused::BadMockSignature));
}

#[test]
fn policy_round_trips_through_json() {
    let p = policy();
    let s = serde_json::to_string_pretty(&p).unwrap();
    assert!(s.contains(MRTD));
    let q: Policy = serde_json::from_str(&s).unwrap();
    assert_eq!(p, q);
}
