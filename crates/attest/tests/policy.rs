//! Gates (chunk 9), on a real quote captured from a GCP TDX VM (td-0,
//! us-central1-a, stock Ubuntu 24.04 image, RTMR3 extended once with a
//! vtob-devnet build), its Intel collateral (standard track, evaluation 20,
//! as fetched at capture; and early track, evaluation 22, fetched later),
//! and Google's endorsements of the two firmware builds seen on the
//! testnet: it verifies, and every policy refusal fires.

use attest::{
    Evidence, Firmware, Image, MockBody, MockQuoter, NoRegistry, Policy, Refused, endorsement, unhex, verify,
};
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

const ENDORSEMENT: &[u8] = include_bytes!("fixtures/endorsement-c1ee9c16.binarypb");
const ENDORSEMENT_ZONE_C: &[u8] = include_bytes!("fixtures/endorsement-f21e6b48.binarypb");

fn evidence() -> Evidence {
    Evidence::Tdx {
        quote: include_bytes!("fixtures/gcp-td-quote.bin").to_vec(),
        collateral: include_bytes!("fixtures/gcp-td-collateral.json").to_vec(),
        endorsement: ENDORSEMENT.to_vec(),
        event_log: vec![],
        gce_instance: None,
    }
}

fn early_evidence() -> Evidence {
    let Evidence::Tdx { quote, endorsement, .. } = evidence() else {
        unreachable!()
    };
    Evidence::Tdx {
        quote,
        collateral: include_bytes!("fixtures/gcp-td-collateral-early.json").to_vec(),
        endorsement,
        event_log: vec![],
        gce_instance: None,
    }
}

fn early_now() -> u64 {
    include_str!("fixtures/early-fetched-at").trim().parse().unwrap()
}

fn now() -> u64 {
    include_str!("fixtures/captured-at").trim().parse().unwrap()
}

fn policy() -> Policy {
    Policy {
        measurements: vec![measurement()],
        tcb_statuses: vec!["UpToDate".into(), "SWHardeningNeeded".into()],
        ..Policy::default()
    }
}

/// Firmware by Google's endorsement, RTMR0 and the image approved
/// separately: the policy the testnet deploys.
fn structured() -> Policy {
    let m = measurement();
    Policy {
        firmware: Firmware {
            google_endorsed: true,
            mrtds: vec![],
            rtmr0: vec![m.rtmr[0]],
        },
        images: vec![Image {
            name: "fixture".into(),
            rtmr1: m.rtmr[1],
            rtmr2: m.rtmr[2],
            rtmr3: m.rtmr[3],
        }],
        tcb_statuses: vec!["UpToDate".into(), "SWHardeningNeeded".into()],
        ..Policy::default()
    }
}

const RD: [u8; 64] = [0x11; 64];

#[test]
fn real_quote_verifies() {
    let a = verify(&evidence(), &policy(), &RD, now(), &NoRegistry).unwrap();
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
    assert_eq!(
        verify(&evidence(), &p, &RD, now(), &NoRegistry),
        Err(Refused::Measurement)
    );
    // Another image or firmware: MRTD differs.
    let mut p = policy();
    p.measurements[0].mrtd[0] ^= 1;
    assert_eq!(
        verify(&evidence(), &p, &RD, now(), &NoRegistry),
        Err(Refused::Measurement)
    );
    // A TCB status outside policy.
    let mut p = policy();
    p.tcb_statuses = vec!["SWHardeningNeeded".into()];
    assert_eq!(
        verify(&evidence(), &p, &RD, now(), &NoRegistry),
        Err(Refused::TcbStatus("UpToDate".into()))
    );
    // Report data that doesn't bind what the verifier expects (another
    // key, or a replayed quote for an old nonce).
    assert_eq!(
        verify(&evidence(), &policy(), &[0x22; 64], now(), &NoRegistry),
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
    assert_eq!(
        verify(&e, &policy(), &RD, now(), &NoRegistry),
        Err(Refused::MockNotAllowed)
    );
}

#[test]
fn tampering_breaks_the_quote() {
    let Evidence::Tdx { quote, collateral, .. } = evidence() else {
        unreachable!()
    };
    // A byte of the TD report body (inside the signed region).
    let mut q = quote.clone();
    q[48 + 200] ^= 1;
    let e = Evidence::Tdx {
        quote: q,
        collateral: collateral.clone(),
        endorsement: vec![],
        event_log: vec![],
        gce_instance: None,
    };
    assert!(matches!(
        verify(&e, &policy(), &RD, now(), &NoRegistry),
        Err(Refused::Quote(_))
    ));
    // Report data rewritten to match a different key: the signature breaks.
    let mut q = quote.clone();
    let rd_at = 48 + 584 - 64;
    q[rd_at..rd_at + 64].copy_from_slice(&[0x22; 64]);
    let e = Evidence::Tdx {
        quote: q,
        collateral: collateral.clone(),
        endorsement: vec![],
        event_log: vec![],
        gce_instance: None,
    };
    assert!(matches!(
        verify(&e, &policy(), &[0x22; 64], now(), &NoRegistry),
        Err(Refused::Quote(_))
    ));
    // Collateral altered.
    let mut c: serde_json::Value = serde_json::from_slice(&collateral).unwrap();
    let tcb = c["tcb_info"].as_str().unwrap().replace("UpToDate", "UpToDatf");
    c["tcb_info"] = serde_json::Value::String(tcb);
    let e = Evidence::Tdx {
        quote: quote.clone(),
        collateral: serde_json::to_vec(&c).unwrap(),
        endorsement: vec![],
        event_log: vec![],
        gce_instance: None,
    };
    assert!(matches!(
        verify(&e, &policy(), &RD, now(), &NoRegistry),
        Err(Refused::Quote(_))
    ));
    // Stale collateral: verification a year later fails on expiry.
    assert!(matches!(
        verify(&evidence(), &policy(), &RD, now() + 365 * 86_400, &NoRegistry),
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
    assert!(verify(&mock.sign(body), &p, &RD, 0, &NoRegistry).unwrap().mock);
    // A TD with DEBUG on (only mock evidence can show one: GCP doesn't run
    // debug TDs) is refused unless the policy allows it.
    let dbg = mock.sign(MockBody { debug: true, ..body });
    assert_eq!(verify(&dbg, &p, &RD, 0, &NoRegistry), Err(Refused::Debug));
    p.allow_debug = true;
    assert!(verify(&dbg, &p, &RD, 0, &NoRegistry).is_ok());
    // Another attestor's signature.
    let other = MockQuoter {
        key: Keypair::from_seed([2; 32]),
        measurement: measurement(),
    };
    assert_eq!(
        verify(&other.sign(body), &p, &RD, 0, &NoRegistry),
        Err(Refused::BadMockSignature)
    );
}

#[test]
fn policy_round_trips_through_json() {
    let p = policy();
    let s = serde_json::to_string_pretty(&p).unwrap();
    assert!(s.contains(MRTD));
    let q: Policy = serde_json::from_str(&s).unwrap();
    assert_eq!(p, q);
}

#[test]
fn google_endorsements_verify() {
    let root = endorsement::GOOGLE_TCB_ROOT;
    let a = endorsement::verify(ENDORSEMENT, root, now()).unwrap();
    assert_eq!(a.mrtds, vec![unhex::<48>(MRTD).unwrap()]);
    // The firmware td-2 (us-central1-c) booted: another build, also Google's.
    let c = endorsement::verify(ENDORSEMENT_ZONE_C, root, now()).unwrap();
    assert_eq!(attest::hex(&c.mrtds[0][..4]), "f21e6b48");
    assert_ne!(a.digest, c.digest);
    println!(
        "svn {} built {}; zone c svn {} built {}",
        a.svn, a.timestamp, c.svn, c.timestamp
    );
    // Any flipped byte breaks it: the signed message, the signature, or the
    // certificate.
    for at in [40, ENDORSEMENT.len() - 10, 200] {
        let mut b = ENDORSEMENT.to_vec();
        b[at] ^= 1;
        assert!(endorsement::verify(&b, root, now()).is_err(), "flip at {at}");
    }
    // Another root.
    let other = include_bytes!("fixtures/endorsement-c1ee9c16.binarypb");
    assert!(endorsement::verify(ENDORSEMENT, &other[..100], now()).is_err());
    // Outside the signing certificate's validity.
    assert!(endorsement::verify(ENDORSEMENT, root, now() + 10 * 365 * 86_400).is_err());
}

#[test]
fn firmware_by_endorsement_and_image_separately() {
    let p = structured();
    let a = verify(&evidence(), &p, &RD, now(), &NoRegistry).unwrap();
    assert!(a.firmware_svn.is_some());
    assert_eq!(a.fmspc, "00806f050000");
    // No endorsement stapled, and the MRTD isn't approved outright.
    let Evidence::Tdx { quote, collateral, .. } = evidence() else {
        unreachable!()
    };
    let bare = Evidence::Tdx {
        quote: quote.clone(),
        collateral: collateral.clone(),
        endorsement: vec![],
        event_log: vec![],
        gce_instance: None,
    };
    assert!(matches!(
        verify(&bare, &p, &RD, now(), &NoRegistry),
        Err(Refused::Firmware(_))
    ));
    // ...but it passes if the policy approves the MRTD itself.
    let mut q = structured();
    q.firmware.mrtds = vec![measurement().mrtd];
    assert_eq!(verify(&bare, &q, &RD, now(), &NoRegistry).unwrap().firmware_svn, None);
    // The other zone's endorsement doesn't cover this MRTD.
    let wrong = Evidence::Tdx {
        quote,
        collateral,
        endorsement: ENDORSEMENT_ZONE_C.to_vec(),
        event_log: vec![],
        gce_instance: None,
    };
    assert!(matches!(
        verify(&wrong, &p, &RD, now(), &NoRegistry),
        Err(Refused::Firmware(_))
    ));
    // Endorsements not accepted by policy.
    let mut q = structured();
    q.firmware.google_endorsed = false;
    assert!(matches!(
        verify(&evidence(), &q, &RD, now(), &NoRegistry),
        Err(Refused::Firmware(_))
    ));
    // Firmware configuration (RTMR0) not approved.
    let mut q = structured();
    q.firmware.rtmr0 = vec![[0; 48]];
    assert_eq!(
        verify(&evidence(), &q, &RD, now(), &NoRegistry),
        Err(Refused::FirmwareConfig)
    );
    // Another image: the boot chain or the binary differs.
    for r in 1..4 {
        let mut q = structured();
        let i = &mut q.images[0];
        [&mut i.rtmr1, &mut i.rtmr2, &mut i.rtmr3][r - 1][0] ^= 1;
        assert_eq!(
            verify(&evidence(), &q, &RD, now(), &NoRegistry),
            Err(Refused::Image),
            "RTMR{r}"
        );
    }
}

#[test]
fn tcb_evaluation_and_advisories() {
    // The collateral fetched at capture was Intel's standard track:
    // evaluation 20 (the August 2025 TCB recovery).
    let a = verify(&evidence(), &policy(), &RD, now(), &NoRegistry).unwrap();
    assert_eq!(a.tcb_evaluation, 20);
    let mut p = policy();
    p.min_tcb_evaluation = 22;
    assert_eq!(
        verify(&evidence(), &p, &RD, now(), &NoRegistry),
        Err(Refused::TcbEvaluation { have: 20, need: 22 })
    );
    // The same quote against the early track (evaluation 22, the August
    // 2026 recovery): this platform hadn't been patched to it, so it is
    // OutOfDate, missing fixes for two microcode advisories (and a
    // non-security SVN bump, INTEL-DOC-10003).
    assert_eq!(
        verify(&early_evidence(), &p, &RD, early_now(), &NoRegistry),
        Err(Refused::TcbStatus("OutOfDate".into()))
    );
    let missing: Vec<String> = ["INTEL-DOC-10003", "INTEL-SA-01439", "INTEL-SA-01442"]
        .map(String::from)
        .to_vec();
    let grace = |until, advisories: &[String]| {
        let mut q = p.clone();
        q.out_of_date = Some(attest::Grace {
            until,
            advisories: advisories.to_vec(),
            reason: "test".into(),
        });
        q
    };
    // A time-limited exception covering exactly those advisories passes.
    let a = verify(
        &early_evidence(),
        &grace(early_now() + 1, &missing),
        &RD,
        early_now(),
        &NoRegistry,
    )
    .unwrap();
    assert_eq!((a.tcb_status.as_str(), a.tcb_evaluation), ("OutOfDate", 22));
    assert_eq!(a.advisories, missing);
    // After its deadline it doesn't.
    assert_eq!(
        verify(
            &early_evidence(),
            &grace(early_now(), &missing),
            &RD,
            early_now(),
            &NoRegistry
        ),
        Err(Refused::TcbStatus("OutOfDate".into()))
    );
    // Nor with an advisory nobody reviewed.
    assert_eq!(
        verify(
            &early_evidence(),
            &grace(early_now() + 1, &missing[..2]),
            &RD,
            early_now(),
            &NoRegistry
        ),
        Err(Refused::Advisory("INTEL-SA-01442".into()))
    );
    // Listing OutOfDate as a plain status still needs reviewed advisories.
    let mut q = p.clone();
    q.tcb_statuses.push("OutOfDate".into());
    assert_eq!(
        verify(&early_evidence(), &q, &RD, early_now(), &NoRegistry),
        Err(Refused::Advisory("INTEL-DOC-10003".into()))
    );
}

#[test]
fn td_attributes() {
    use attest::{check_attributes, td_attr};
    // The fixture quote (and every GCP TD seen so far): SEPT_VE_DISABLE only.
    let quote = include_bytes!("fixtures/gcp-td-quote.bin");
    let attrs = u64::from_le_bytes(quote[48 + 120..48 + 128].try_into().unwrap());
    assert_eq!(attrs, td_attr::SEPT_VE_DISABLE);
    let p = policy();
    assert_eq!(check_attributes(attrs, &p), Ok(()));
    assert!(verify(&evidence(), &p, &RD, now(), &NoRegistry).is_ok());
    // A migratable TD is refused, whatever else it has.
    assert_eq!(
        check_attributes(attrs | td_attr::MIGRATABLE, &p),
        Err(Refused::Attributes("MIGRATABLE".into()))
    );
    // So is one the host can inject #VE into.
    assert_eq!(
        check_attributes(0, &p),
        Err(Refused::Attributes("SEPT_VE_DISABLE not set".into()))
    );
    // DEBUG only if the policy allows it; even then, not migratable.
    assert_eq!(check_attributes(attrs | td_attr::DEBUG, &p), Err(Refused::Debug));
    // Bits 1–7 are debug features too, not just bit 0.
    for bit in 1..8 {
        assert_eq!(check_attributes(attrs | 1 << bit, &p), Err(Refused::Debug), "bit {bit}");
    }
    let mut dbg = policy();
    dbg.allow_debug = true;
    assert_eq!(check_attributes(attrs | td_attr::DEBUG, &dbg), Ok(()));
    assert_eq!(
        check_attributes(attrs | td_attr::DEBUG | td_attr::MIGRATABLE, &dbg),
        Err(Refused::Attributes("MIGRATABLE".into()))
    );
}

// Host provenance (provenance doc): the fixture quote's platform is a Google
// host, listed in Google's registry under its PPID.

const FIXTURE_PPID: &str = "72349346cd9aa89f4fc15bc0b7ee0ce5";

fn listed() -> attest::MockRegistry {
    let mut r = attest::MockRegistry::default();
    r.hosts.insert(
        FIXTURE_PPID.into(),
        attest::RegistryEntry {
            timestamp: "2026-10-14T19:21:01Z".into(),
            zone: "us-central1-a".into(),
        },
    );
    r
}

fn gcp(projects: Vec<u64>) -> Policy {
    let mut p = policy();
    p.providers = vec![attest::Provider::Gcp {
        host_registry: true,
        project_numbers: projects,
        zones: vec![],
    }];
    p
}

#[test]
fn provenance_needs_a_listed_google_host() {
    // Listed: accepted, and the PPID is the PCK certificate's.
    let a = verify(&evidence(), &gcp(vec![]), &RD, now(), &listed()).unwrap();
    assert_eq!(a.ppid, FIXTURE_PPID);
    assert_eq!(a.provider, Some("gcp"));
    assert_ne!(a.mr_owner, [0; 48], "Google sets MR_OWNER on its hosts");
    // Not listed: refused. (A forged quote carries the forger's own PPID.)
    assert_eq!(
        verify(&evidence(), &gcp(vec![]), &RD, now(), &attest::MockRegistry::default()),
        Err(Refused::HostNotRegistered)
    );
    // Registry unreachable: refused (fail closed).
    let down = attest::MockRegistry {
        fail: true,
        ..Default::default()
    };
    assert!(matches!(
        verify(&evidence(), &gcp(vec![]), &RD, now(), &down),
        Err(Refused::Registry(_))
    ));
    // No registry at all, with a policy that needs one: refused.
    assert!(matches!(
        verify(&evidence(), &gcp(vec![]), &RD, now(), &NoRegistry),
        Err(Refused::Registry(_))
    ));
    // verify_offline skips provenance (deterministic checks, clients).
    assert!(attest::verify_offline(&evidence(), &gcp(vec![]), &RD, now()).is_ok());
}

#[test]
fn provenance_binds_the_instance() {
    // A project list needs the instance identity, which must hash to
    // MR_OWNER: a made-up identity doesn't.
    assert!(matches!(
        verify(&evidence(), &gcp(vec![123]), &RD, now(), &listed()),
        Err(Refused::Instance(_))
    ));
    let Evidence::Tdx {
        quote,
        collateral,
        endorsement,
        event_log,
        ..
    } = evidence()
    else {
        unreachable!()
    };
    let claimed = Evidence::Tdx {
        quote,
        collateral,
        endorsement,
        event_log,
        gce_instance: Some(attest::GceInstance {
            project_number: 123,
            zone: "us-central1-a".into(),
            instance_id: 456,
        }),
    };
    assert!(matches!(
        verify(&claimed, &gcp(vec![123]), &RD, now(), &listed()),
        Err(Refused::Instance(why)) if why.contains("MR_OWNER")
    ));
}

#[test]
fn instance_digest_matches_googles_payload() {
    // google/go-tdx-guest gce/pzid_test.go: the exact payload.
    let i = attest::GceInstance {
        project_number: 123456789012,
        zone: "us-central1-a".into(),
        instance_id: 112233445566778899,
    };
    assert_eq!(
        i.payload().unwrap(),
        r#"{"instanceId":112233445566778899,"numericalProjectId":123456789012,"zone":"us-central1-a"}"#
    );
    use sha2::Digest;
    let want: [u8; 48] = sha2::Sha384::digest(i.payload().unwrap().as_bytes()).into();
    assert_eq!(i.digest(), Some(want));
    // Zones Google refuses: empty, or with characters outside [a-z0-9-].
    for bad in ["", "us-central1-a\"", "US-CENTRAL1"] {
        let mut j = i.clone();
        j.zone = bad.into();
        assert!(j.payload().is_none(), "{bad:?}");
    }
}

#[test]
fn production_policies_need_a_provider() {
    let mut p = gcp(vec![]);
    assert!(p.check_production().is_ok());
    p.providers.clear();
    assert!(p.check_production().is_err());
    let mut m = gcp(vec![]);
    m.mock_attestor = Some([1; 32]);
    assert!(m.check_production().is_err());
}

/// Google's live registry, over TLS pinned to Google Trust Services. Needs
/// the network: `cargo test -p attest -- --ignored live_registry`.
#[test]
#[ignore]
fn live_registry() {
    use attest::HostRegistry;
    let r = attest::GcpRegistry::new();
    let e = r.lookup(FIXTURE_PPID).unwrap().expect("our testnet host is listed");
    assert_eq!(e.zone, "us-central1-a");
    assert_eq!(r.lookup("00000000000000000000000000000001").unwrap(), None);
    assert!(r.lookup("not-a-ppid").is_err());
    // The real quote, end to end against the live registry.
    let a = verify(&evidence(), &gcp(vec![]), &RD, now(), &r).unwrap();
    assert_eq!(a.provider, Some("gcp"));
}

/// The fixture quote's MR_OWNER is the digest Google wrote for the instance
/// that produced it: td-0 as created on Oct 4, 2026 (from the project's
/// audit log), in our project. So the payload format is Google's, on a real
/// quote, and a project list accepts it.
#[test]
fn fixture_mr_owner_is_our_instance() {
    let ours = attest::GceInstance {
        project_number: 907_622_910_728,
        zone: "us-central1-a".into(),
        instance_id: 1_209_155_514_440_360_608,
    };
    let Evidence::Tdx {
        quote,
        collateral,
        endorsement,
        event_log,
        ..
    } = evidence()
    else {
        unreachable!()
    };
    let with = |i: attest::GceInstance| Evidence::Tdx {
        quote: quote.clone(),
        collateral: collateral.clone(),
        endorsement: endorsement.clone(),
        event_log: event_log.clone(),
        gce_instance: Some(i),
    };
    let a = verify(&with(ours.clone()), &gcp(vec![907_622_910_728]), &RD, now(), &listed()).unwrap();
    assert_eq!(Some(a.mr_owner), ours.digest());
    // Another project's list refuses it; so does another instance's claim.
    assert!(matches!(
        verify(&with(ours.clone()), &gcp(vec![1]), &RD, now(), &listed()),
        Err(Refused::Instance(_))
    ));
    let mut other = ours;
    other.instance_id += 1;
    assert!(matches!(
        verify(&with(other), &gcp(vec![907_622_910_728]), &RD, now(), &listed()),
        Err(Refused::Instance(_))
    ));
}
