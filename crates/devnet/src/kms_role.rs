//! The KMS process (implementation plan, chunk 9): releases the epoch,
//! snapshot and blinding keys only to TDs whose evidence satisfies its
//! policy.
//!
//! 1. A TD asks for a nonce. Nonces are random, single use, and expire
//!    after a minute, so a recorded quote can't be replayed.
//! 2. The TD quotes with report data binding its output key, its TLS
//!    certificate, a one-time wrapping key and the nonce, and sends the
//!    evidence with everything it binds.
//! 3. The KMS verifies the evidence (`attest::verify`: quote, collateral,
//!    TCB status, measurement, DEBUG, report data), then wraps the keys to
//!    the TD's wrapping key and signs a registration of its output key.
//!
//! The KMS generates its secrets at first start and keeps them in its data
//! directory; it publishes its signing key and the epoch public key in
//! `kms-public.json`. For the PoC it is one trusted process; threshold
//! release by an attestor quorum is later.

use std::collections::BTreeMap;
use std::io;
use std::time::{Duration, Instant};

use borsh::{BorshDeserialize, BorshSerialize};
use crypto::envelope::EpochSecret;
use crypto::rng::TestRng;
use crypto::sig::Keypair;

use crate::config::{Devnet, Node, random32};
use crate::net::{
    Event, KeyRelease, KeyRequest, Msg, Net, NodeStatus, RELEASE_INFO, ReleasedKeys, epoch_message, next_event,
};

const NONCE_TTL: Duration = Duration::from_secs(60);
pub const EPOCH: u16 = 1;

#[derive(BorshSerialize, BorshDeserialize)]
struct Secrets {
    signing: [u8; 32],
    epoch_ikm: [u8; 32],
    snapshot: [u8; 32],
    blinding: [u8; 32],
}

fn load_or_create(path: &std::path::Path) -> io::Result<Secrets> {
    if let Ok(b) = std::fs::read(path) {
        return borsh::from_slice(&b).map_err(io::Error::other);
    }
    let s = Secrets {
        signing: random32(),
        epoch_ikm: random32(),
        snapshot: random32(),
        blinding: random32(),
    };
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, borsh::to_vec(&s)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(s)
}

pub struct Kms {
    dir: std::path::PathBuf,
    policy: attest::Policy,
    registry: Box<dyn attest::HostRegistry>,
    secrets: Secrets,
    signing: Keypair,
    /// The trust roots a TD must have booted with (`Devnet::trust_roots`).
    pub roots: [u8; 32],
    nonces: BTreeMap<[u8; 32], Instant>,
    rng: TestRng,
    pub released: u64,
    pub refused: u64,
}

impl Kms {
    pub fn open(dir: &std::path::Path, policy: attest::Policy) -> io::Result<Kms> {
        std::fs::create_dir_all(dir)?;
        let secrets = load_or_create(&dir.join("kms-secrets.bin"))?;
        Ok(Kms {
            dir: dir.to_path_buf(),
            signing: Keypair::from_seed(secrets.signing),
            roots: [0; 32],
            registry: crate::config::registry_for(&policy),
            policy,
            secrets,
            nonces: BTreeMap::new(),
            rng: TestRng::new(&random32()),
            released: 0,
            refused: 0,
        })
    }

    pub fn signing_public(&self) -> [u8; 32] {
        self.signing.public()
    }

    pub fn epoch_public(&self) -> [u8; crypto::envelope::EPOCH_PK] {
        EpochSecret::derive(EPOCH, &self.secrets.epoch_ikm).public().pk
    }

    pub fn challenge(&mut self) -> [u8; 32] {
        let now = Instant::now();
        self.nonces.retain(|_, t| now.duration_since(*t) < NONCE_TTL);
        let n = random32();
        self.nonces.insert(n, now);
        n
    }

    /// Keeps each TD's latest evidence (quote, collateral, endorsement,
    /// event log): what an operator approving a new image or firmware
    /// inspects, since the locked image has no SSH.
    fn keep_evidence(&mut self, from: Node, e: &attest::Evidence) -> &mut Self {
        let path = self.dir.join(format!("evidence-{from}.bin"));
        if let Ok(b) = borsh::to_vec(e) {
            let _ = std::fs::write(path, b);
        }
        self
    }

    /// Checks a request and, if it passes, releases keys to it.
    pub fn request(&mut self, r: &KeyRequest, now_secs: u64) -> Result<KeyRelease, String> {
        let issued = self
            .nonces
            .remove(&r.nonce)
            .ok_or("unknown, expired or already used nonce")?;
        if issued.elapsed() >= NONCE_TTL {
            return Err("expired nonce".into());
        }
        if r.roots != self.roots {
            return Err("the TD booted with other trust roots".into());
        }
        let rd = attest::td_report_data(&r.output_key, &r.tls_cert, &r.wrap_key, &r.nonce, &r.roots);
        let a =
            attest::verify(&r.evidence, &self.policy, &rd, now_secs, &*self.registry).map_err(|e| format!("{e:?}"))?;
        let keys = ReleasedKeys {
            epoch: EPOCH,
            epoch_ikm: self.secrets.epoch_ikm,
            snapshot: self.secrets.snapshot,
            blinding: self.secrets.blinding,
        };
        let pt = borsh::to_vec(&keys).expect("encodable");
        let (enc, sealed) = crypto::wrap::seal(&r.wrap_key, RELEASE_INFO, &r.nonce, &pt, &mut self.rng)
            .map_err(|_| "bad wrapping key")?;
        let registration = attest::Registration::issue(&self.signing, r.output_key, a.measurement, a.mock, now_secs);
        Ok(KeyRelease {
            enc,
            sealed,
            registration,
        })
    }

    pub fn publish(&self, path: &std::path::Path) -> io::Result<()> {
        let v = serde_json::json!({
            "signing": attest::hex(&self.signing_public()),
            "epoch": EPOCH,
            "epoch_public": attest::hex(&self.epoch_public()),
        });
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(&v).map_err(io::Error::other)?)?;
        std::fs::rename(tmp, path)
    }
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub fn run(d: &Devnet) -> io::Result<()> {
    let started = Instant::now();
    let policy = d.load_policy()?;
    // Across machines (GCP), refuse a policy without host provenance: a
    // quote forged on any Xeon would pass it.
    if !d.hosts.is_empty() {
        policy
            .check_production()
            .map_err(|e| io::Error::other(format!("policy not fit for a real deployment: {e}")))?;
    }
    eprintln!(
        "kms: policy with {} measurement(s), statuses {:?}, mock {}, providers {:?}",
        policy.measurements.len(),
        policy.tcb_statuses,
        policy.mock_attestor.is_some(),
        policy.providers
    );
    let mut kms = Kms::open(&d.dir(Node::Kms), policy)?;
    kms.roots = d.trust_roots(Some(&kms.signing_public()));
    kms.publish(&d.kms_public_path())?;
    let (net, rx) = Net::start(Node::Kms, d.listen_addr(Node::Kms), BTreeMap::new())?;
    loop {
        let Some(Event::Msg(from, msg)) = next_event(&rx, None) else {
            continue;
        };
        match *msg {
            Msg::KmsChallenge => {
                let n = kms.challenge();
                net.send(from, &Msg::KmsNonce(n));
            }
            Msg::KmsRequest(r) => match kms.keep_evidence(from, &r.evidence).request(&r, now_secs()) {
                Ok(rel) => {
                    kms.released += 1;
                    eprintln!(
                        "kms: released keys to {from} (output key {}…, {})",
                        attest::hex(&r.output_key[..4]),
                        if rel.registration.mock { "mock" } else { "TDX" }
                    );
                    net.send(from, &Msg::KmsRelease(Box::new(rel)));
                }
                Err(why) => {
                    kms.refused += 1;
                    eprintln!("kms: refused {from}: {why}");
                    if let Some(m) = attest::claimed_measurement(&r.evidence) {
                        eprintln!(
                            "kms: {from} claims MRTD {} RTMR0 {} RTMR1 {} RTMR2 {} RTMR3 {}",
                            attest::hex(&m.mrtd),
                            attest::hex(&m.rtmr[0]),
                            attest::hex(&m.rtmr[1]),
                            attest::hex(&m.rtmr[2]),
                            attest::hex(&m.rtmr[3])
                        );
                    }
                    net.send(from, &Msg::KmsRefused(why));
                }
            },
            Msg::KmsEpoch => {
                let pk = kms.epoch_public();
                let sig = kms.signing.sign(&epoch_message(EPOCH, &pk));
                net.send(from, &Msg::KmsEpochPublic { epoch: EPOCH, pk, sig });
            }
            Msg::Status => {
                net.send(
                    from,
                    &Msg::NodeStatus(NodeStatus {
                        height: kms.released,
                        items: kms.refused,
                        uptime_ms: started.elapsed().as_millis() as u64,
                        pid: std::process::id(),
                        ..NodeStatus::default()
                    }),
                );
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOTS: [u8; 32] = [0x60; 32];

    fn request(q: &dyn attest::Quoter, nonce: [u8; 32]) -> (KeyRequest, crypto::wrap::WrapKey) {
        let output = Keypair::from_seed([5; 32]).public();
        let wrap = crypto::wrap::WrapKey::from_seed(&[6; 32]);
        let cert = b"certificate".to_vec();
        let rd = attest::td_report_data(&output, &cert, &wrap.public(), &nonce, &ROOTS);
        (
            KeyRequest {
                evidence: q.evidence(rd).unwrap(),
                output_key: output,
                tls_cert: cert,
                wrap_key: wrap.public(),
                nonce,
                roots: ROOTS,
            },
            wrap,
        )
    }

    fn kms(dir: &str) -> (Kms, Devnet) {
        let d = Devnet {
            data_dir: std::env::temp_dir().join(format!("vtob-kms-{dir}-{}", std::process::id())),
            ..Devnet::default()
        };
        let _ = std::fs::remove_dir_all(&d.data_dir);
        let mut k = Kms::open(&d.data_dir, d.local_policy()).unwrap();
        k.roots = ROOTS;
        (k, d)
    }

    #[test]
    fn releases_once_per_nonce_and_only_to_the_bound_key() {
        let (mut k, d) = kms("release");
        let q = d.mock_quoter();
        let n = k.challenge();
        let (req, wrap) = request(&q, n);
        let rel = k.request(&req, 1).unwrap();
        let keys: ReleasedKeys =
            borsh::from_slice(&wrap.open(RELEASE_INFO, &n, &rel.enc, &rel.sealed).unwrap()).unwrap();
        assert_eq!(keys.snapshot, k.secrets.snapshot);
        assert!(rel.registration.verify(&k.signing_public()));
        assert_eq!(rel.registration.output_key, req.output_key);
        // The same request again: the nonce is spent.
        assert!(k.request(&req, 1).unwrap_err().contains("nonce"));
        // A nonce the KMS never issued.
        let (req, _) = request(&q, [9; 32]);
        assert!(k.request(&req, 1).unwrap_err().contains("nonce"));
        // Evidence for one wrapping key, sent with another: report data mismatch.
        let n = k.challenge();
        let (mut req, _) = request(&q, n);
        req.wrap_key = crypto::wrap::WrapKey::from_seed(&[7; 32]).public();
        assert!(k.request(&req, 1).unwrap_err().contains("ReportData"));
        // A TD the host configured with another committee or key source.
        let n = k.challenge();
        let (mut req, _) = request(&q, n);
        req.roots = [0x61; 32];
        assert!(k.request(&req, 1).unwrap_err().contains("trust roots"));
        // An unapproved measurement.
        let n = k.challenge();
        let other = attest::MockQuoter {
            key: Keypair::from_seed([0; 32]),
            measurement: q.measurement,
        };
        let (req, _) = request(&other, n);
        assert!(k.request(&req, 1).unwrap_err().contains("BadMockSignature"));
        // Secrets survive a restart.
        let snapshot = k.secrets.snapshot;
        let k2 = Kms::open(&d.data_dir, d.local_policy()).unwrap();
        assert_eq!(k2.secrets.snapshot, snapshot);
        let _ = std::fs::remove_dir_all(&d.data_dir);
    }
}
