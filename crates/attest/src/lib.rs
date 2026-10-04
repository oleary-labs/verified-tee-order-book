//! TDX attestation (implementation plan, chunk 9).
//!
//! - [`Quoter`] produces [`Evidence`] binding 64 bytes of report data:
//!   [`TsmQuoter`] asks the kernel's configfs-tsm interface for a real TDX
//!   quote and staples Intel's collateral to it, so verifiers need no
//!   network; [`MockQuoter`] signs a stand-in for local devnets.
//! - [`measure_binary`] extends RTMR3 with this process's binary. On a stock
//!   guest image nothing else measures our code, so the policy pins RTMR3 to
//!   one extension with an approved binary. That is weaker than a measured
//!   image (root could extend RTMR3 with an approved hash and run something
//!   else); the reproducible image comes later in chunk 9.
//! - [`verify`] checks evidence with `dcap-qvl` (quote signature, PCK chain,
//!   CRLs, TCB status) and then against a [`Policy`]: approved measurements,
//!   no DEBUG, allowed TCB statuses, and the expected report data.

use std::io;

use borsh::{BorshDeserialize, BorshSerialize};
use crypto::sig::Keypair;
use dcap_qvl::QuoteCollateralV3;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384, Sha512};
use types::PublicKey;

/// MRTD and RTMR0–3.
#[derive(BorshSerialize, BorshDeserialize, Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Measurement {
    #[serde(with = "hex48")]
    pub mrtd: [u8; 48],
    #[serde(with = "hex48x4")]
    pub rtmr: [[u8; 48]; 4],
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub enum Evidence {
    /// A TDX quote and the collateral it verifies against (JSON).
    Tdx { quote: Vec<u8>, collateral: Vec<u8> },
    /// A local stand-in, signed by a mock attestor.
    Mock { body: Box<MockBody>, sig: types::Signature },
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct MockBody {
    pub measurement: Measurement,
    pub report_data: [u8; 64],
    pub debug: bool,
}

/// What a verifier accepts.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub measurements: Vec<Measurement>,
    /// TCB statuses accepted from `dcap-qvl`, e.g. `UpToDate`.
    pub tcb_statuses: Vec<String>,
    #[serde(default)]
    pub allow_debug: bool,
    /// Accept mock evidence signed by this key. Local devnets only.
    #[serde(default, with = "opt_hex32")]
    pub mock_attestor: Option<PublicKey>,
}

impl Policy {
    pub fn load(path: &std::path::Path) -> io::Result<Policy> {
        serde_json::from_slice(&std::fs::read(path)?).map_err(io::Error::other)
    }
}

/// What a successful verification establishes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attested {
    pub measurement: Measurement,
    pub tcb_status: String,
    pub advisories: Vec<String>,
    pub mock: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    Malformed(String),
    /// The quote, its certificate chain, CRLs or collateral didn't verify.
    Quote(String),
    MockNotAllowed,
    BadMockSignature,
    Debug,
    TcbStatus(String),
    Measurement,
    ReportData,
}

/// Report data binding `parts` under a domain: SHA-512 of the domain, then
/// each part's length and bytes.
pub fn binding(domain: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update((domain.len() as u32).to_le_bytes());
    h.update(domain);
    for p in parts {
        h.update((p.len() as u32).to_le_bytes());
        h.update(p);
    }
    h.finalize().into()
}

fn mock_message(b: &MockBody) -> Vec<u8> {
    let mut m = b"vtob/v1/mock-quote".to_vec();
    m.extend(borsh::to_vec(b).expect("encodable"));
    m
}

/// Verifies evidence against a policy and the report data it must bind.
pub fn verify(e: &Evidence, policy: &Policy, report_data: &[u8; 64], now_secs: u64) -> Result<Attested, Refused> {
    let (attested, rd, debug) = match e {
        Evidence::Mock { body, sig } => {
            let key = policy.mock_attestor.ok_or(Refused::MockNotAllowed)?;
            if !crypto::sig::verify(&key, &mock_message(body), sig) {
                return Err(Refused::BadMockSignature);
            }
            let a = Attested {
                measurement: body.measurement,
                tcb_status: "Mock".into(),
                advisories: vec![],
                mock: true,
            };
            (a, body.report_data, body.debug)
        }
        Evidence::Tdx { quote, collateral } => {
            let collateral: QuoteCollateralV3 =
                serde_json::from_slice(collateral).map_err(|e| Refused::Malformed(format!("collateral: {e}")))?;
            // DEBUG TDs are let through here and refused by policy below,
            // so the refusal names the reason.
            let v = dcap_qvl::verify::QuoteVerifier::new_prod()
                .allow_debug(true)
                .verify(quote, &collateral, now_secs)
                .map_err(|e| Refused::Quote(format!("{e:#}")))?;
            let td = v.report.as_td10().ok_or(Refused::Malformed("not a TD report".into()))?;
            let a = Attested {
                measurement: Measurement {
                    mrtd: td.mr_td,
                    rtmr: [td.rt_mr0, td.rt_mr1, td.rt_mr2, td.rt_mr3],
                },
                tcb_status: v.status.clone(),
                advisories: v.advisory_ids.clone(),
                mock: false,
            };
            // TDATTRIBUTES bit 0 is DEBUG.
            (a, td.report_data, td.td_attributes[0] & 1 == 1)
        }
    };
    if debug && !policy.allow_debug {
        return Err(Refused::Debug);
    }
    if !attested.mock && !policy.tcb_statuses.contains(&attested.tcb_status) {
        return Err(Refused::TcbStatus(attested.tcb_status));
    }
    if !policy.measurements.contains(&attested.measurement) {
        return Err(Refused::Measurement);
    }
    if rd != *report_data {
        return Err(Refused::ReportData);
    }
    Ok(attested)
}

/// A KMS's statement that `output_key` belongs to a TD it attested with
/// `measurement`: what lets replicas, relays and settlement trust a
/// replica's commitments without seeing its quote.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registration {
    pub output_key: PublicKey,
    pub measurement: Measurement,
    pub mock: bool,
    pub issued_at: u64,
    pub sig: types::Signature,
}

impl Registration {
    fn message(output_key: &PublicKey, measurement: &Measurement, mock: bool, issued_at: u64) -> Vec<u8> {
        let mut m = b"vtob/v1/registration".to_vec();
        m.extend(borsh::to_vec(&(output_key, measurement, mock, issued_at)).expect("encodable"));
        m
    }

    pub fn issue(kms: &Keypair, output_key: PublicKey, measurement: Measurement, mock: bool, issued_at: u64) -> Self {
        Registration {
            output_key,
            measurement,
            mock,
            issued_at,
            sig: kms.sign(&Self::message(&output_key, &measurement, mock, issued_at)),
        }
    }

    pub fn verify(&self, kms: &PublicKey) -> bool {
        crypto::sig::verify(
            kms,
            &Self::message(&self.output_key, &self.measurement, self.mock, self.issued_at),
            &self.sig,
        )
    }
}

/// What a TD's boot quote binds: its output key, its TLS certificate, the
/// one-time key the KMS wraps secrets to, and the KMS's nonce. One quote
/// serves both key release and client sessions.
pub fn td_report_data(output_key: &PublicKey, tls_cert: &[u8], wrap_key: &[u8; 32], nonce: &[u8; 32]) -> [u8; 64] {
    binding(b"vtob/v1/td-boot", &[output_key, tls_cert, wrap_key, nonce])
}

/// A digest of a measurement, for the 48-byte `code_measurement` field of
/// commitments.
pub fn measurement_digest(m: &Measurement) -> [u8; 48] {
    Sha384::digest(borsh::to_vec(m).expect("encodable")).into()
}

pub trait Quoter: Send + Sync {
    fn evidence(&self, report_data: [u8; 64]) -> io::Result<Evidence>;
    /// The current measurement registers.
    fn measurement(&self) -> io::Result<Measurement>;
}

const TSM_REPORT: &str = "/sys/kernel/config/tsm/report";
const MEASUREMENTS: &str = "/sys/class/misc/tdx_guest/measurements";

/// Real TDX quotes from configfs-tsm, with collateral from a PCS or PCCS.
pub struct TsmQuoter {
    pub pccs_url: String,
}

impl TsmQuoter {
    pub fn intel() -> Self {
        TsmQuoter {
            pccs_url: dcap_qvl::collateral::INTEL_PCS_URL.to_string(),
        }
    }

    /// Whether this machine is a TDX guest with configfs-tsm.
    pub fn available() -> bool {
        std::path::Path::new(TSM_REPORT).is_dir() && std::path::Path::new(MEASUREMENTS).is_dir()
    }

    pub fn quote(&self, report_data: [u8; 64]) -> io::Result<Vec<u8>> {
        let dir = std::path::Path::new(TSM_REPORT).join(format!("vtob-{}", std::process::id()));
        let _ = std::fs::remove_dir(&dir);
        std::fs::create_dir(&dir)?;
        let result = (|| {
            let provider = std::fs::read_to_string(dir.join("provider"))?;
            if provider.trim() != "tdx_guest" {
                return Err(io::Error::other(format!("tsm provider is {provider:?}")));
            }
            std::fs::write(dir.join("inblob"), report_data)?;
            std::fs::read(dir.join("outblob"))
        })();
        let _ = std::fs::remove_dir(&dir);
        result
    }

    pub fn collateral(&self, quote: &[u8]) -> io::Result<QuoteCollateralV3> {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let client =
            dcap_qvl::collateral::CollateralClient::with_default_http(&self.pccs_url).map_err(io::Error::other)?;
        rt.block_on(client.fetch(quote)).map_err(io::Error::other)
    }
}

fn read48(path: &str) -> io::Result<[u8; 48]> {
    let b = std::fs::read(path)?;
    b.get(..48)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| io::Error::other(format!("{path}: short read")))
}

impl Quoter for TsmQuoter {
    fn evidence(&self, report_data: [u8; 64]) -> io::Result<Evidence> {
        let quote = self.quote(report_data)?;
        let collateral = serde_json::to_vec(&self.collateral(&quote)?).map_err(io::Error::other)?;
        Ok(Evidence::Tdx { quote, collateral })
    }

    fn measurement(&self) -> io::Result<Measurement> {
        Ok(Measurement {
            mrtd: read48(&format!("{MEASUREMENTS}/mrtd:sha384"))?,
            rtmr: [
                read48(&format!("{MEASUREMENTS}/rtmr0:sha384"))?,
                read48(&format!("{MEASUREMENTS}/rtmr1:sha384"))?,
                read48(&format!("{MEASUREMENTS}/rtmr2:sha384"))?,
                read48(&format!("{MEASUREMENTS}/rtmr3:sha384"))?,
            ],
        })
    }
}

/// SHA-384 of a file: what goes into RTMR3 for a binary.
pub fn file_hash(path: &std::path::Path) -> io::Result<[u8; 48]> {
    Ok(Sha384::digest(std::fs::read(path)?).into())
}

/// RTMR3 after one extension of a zero register with `hash`.
pub fn rtmr3_after(hash: &[u8; 48]) -> [u8; 48] {
    let mut h = Sha384::new();
    h.update([0u8; 48]);
    h.update(hash);
    h.finalize().into()
}

/// Measures this process's binary into RTMR3, once per boot: if RTMR3 is
/// still zero, extend it; if it already holds exactly this binary, leave
/// it. Anything else (another binary since boot) is an error, since the
/// quote could then never match policy; the VM must be rebooted.
pub fn measure_binary(q: &TsmQuoter) -> io::Result<[u8; 48]> {
    let hash = file_hash(&std::env::current_exe()?)?;
    let current = q.measurement()?.rtmr[3];
    if current == rtmr3_after(&hash) {
        return Ok(hash);
    }
    if current != [0; 48] {
        return Err(io::Error::other(
            "RTMR3 already holds another measurement since boot; reboot the VM to run a different binary",
        ));
    }
    std::fs::write(format!("{MEASUREMENTS}/rtmr3:sha384"), hash)?;
    Ok(hash)
}

/// Local stand-in for a TDX guest.
pub struct MockQuoter {
    pub key: Keypair,
    pub measurement: Measurement,
}

impl Quoter for MockQuoter {
    fn evidence(&self, report_data: [u8; 64]) -> io::Result<Evidence> {
        let body = MockBody {
            measurement: self.measurement,
            report_data,
            debug: false,
        };
        Ok(Evidence::Mock {
            sig: self.key.sign(&mock_message(&body)),
            body: Box::new(body),
        })
    }

    fn measurement(&self) -> io::Result<Measurement> {
        Ok(self.measurement)
    }
}

impl MockQuoter {
    /// Signs arbitrary mock evidence; for negative tests.
    pub fn sign(&self, body: MockBody) -> Evidence {
        Evidence::Mock {
            sig: self.key.sign(&mock_message(&body)),
            body: Box::new(body),
        }
    }
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex<const N: usize>(s: &str) -> Result<[u8; N], String> {
    if s.len() != 2 * N {
        return Err(format!("expected {} hex digits", 2 * N));
    }
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

mod hex48 {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[u8; 48], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&super::hex(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 48], D::Error> {
        super::unhex(&String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

mod hex48x4 {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[[u8; 48]; 4], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(v.iter().map(|r| super::hex(r)))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[[u8; 48]; 4], D::Error> {
        let v = Vec::<String>::deserialize(d)?;
        if v.len() != 4 {
            return Err(serde::de::Error::custom("expected four RTMRs"));
        }
        let mut out = [[0u8; 48]; 4];
        for (o, s) in out.iter_mut().zip(v) {
            *o = super::unhex(&s).map_err(serde::de::Error::custom)?;
        }
        Ok(out)
    }
}

mod opt_hex32 {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &Option<[u8; 32]>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(k) => s.serialize_str(&super::hex(k)),
            None => s.serialize_none(),
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u8; 32]>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(|s| super::unhex(&s).map_err(serde::de::Error::custom))
            .transpose()
    }
}
