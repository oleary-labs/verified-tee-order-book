//! TDX attestation (implementation plan, chunk 9).
//!
//! - [`Quoter`] produces [`Evidence`] binding 64 bytes of report data:
//!   [`TsmQuoter`] asks the kernel's configfs-tsm interface for a real TDX
//!   quote and staples what a verifier needs to check it offline: Intel's
//!   collateral (early track, cached), Google's endorsement of the
//!   firmware, and the boot event log. [`MockQuoter`] signs a stand-in for
//!   local devnets.
//! - [`verify`] checks evidence with `dcap-qvl` (quote signature, PCK chain,
//!   CRLs, collateral validity) and then against a [`Policy`]: TCB status,
//!   advisories and evaluation number; approved firmware, firmware
//!   configuration and image; no DEBUG; and the expected report data.
//! - On the locked image (`deploy/image`), RTMR1–2 measure the unified
//!   kernel image, which carries the dm-verity root hash of a read-only
//!   root holding our binary, and RTMR3 stays zero. On a stock guest image,
//!   [`measure_binary`] extends RTMR3 with the binary instead; that only
//!   catches mistakes, since root on the guest can extend RTMR3 with an
//!   approved hash and run something else.

use std::io;
use std::path::PathBuf;

use borsh::{BorshDeserialize, BorshSerialize};
use crypto::sig::Keypair;
use dcap_qvl::QuoteCollateralV3;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384, Sha512};
use types::PublicKey;

pub mod endorsement;
pub mod eventlog;
pub mod provenance;

pub use provenance::{GceInstance, GcpRegistry, HostRegistry, MockRegistry, NoRegistry, Provider, RegistryEntry};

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
    /// A TDX quote, with what verifying it needs. Everything but the quote
    /// is signed by someone else or checked against the quote, so it can
    /// travel through untrusted hands.
    Tdx {
        quote: Vec<u8>,
        /// Intel's collateral (JSON).
        collateral: Vec<u8>,
        /// Google's launch endorsement of the firmware (MRTD), if fetched.
        endorsement: Vec<u8>,
        /// The CC event log (CCEL), if the guest exposes it.
        event_log: Vec<u8>,
        /// The GCE instance the TD says it is (from the metadata server),
        /// checked against the quote's `MR_OWNER` ([`provenance`]).
        gce_instance: Option<GceInstance>,
    },
    /// A local stand-in, signed by a mock attestor.
    Mock { body: Box<MockBody>, sig: types::Signature },
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct MockBody {
    pub measurement: Measurement,
    pub report_data: [u8; 64],
    pub debug: bool,
}

/// Approved firmware: MRTD (Google's firmware) and RTMR0 (the
/// configuration Google's host hands it).
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Firmware {
    /// Accept any MRTD that a valid Google launch endorsement lists.
    #[serde(default)]
    pub google_endorsed: bool,
    /// MRTDs approved outright.
    #[serde(default, with = "hex48vec")]
    pub mrtds: Vec<[u8; 48]>,
    /// Approved RTMR0 values.
    #[serde(default, with = "hex48vec")]
    pub rtmr0: Vec<[u8; 48]>,
}

/// An approved guest image: what its boot chain puts in RTMR1–2, and
/// RTMR3 (zero on the locked image).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Image {
    #[serde(default)]
    pub name: String,
    #[serde(with = "hex48")]
    pub rtmr1: [u8; 48],
    #[serde(with = "hex48")]
    pub rtmr2: [u8; 48],
    #[serde(with = "hex48")]
    pub rtmr3: [u8; 48],
}

/// What a verifier accepts.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    /// Exact approved register sets. Mock devnets use these.
    #[serde(default)]
    pub measurements: Vec<Measurement>,
    /// Firmware and images, approved independently: a TD passes if its
    /// firmware and its image are each approved.
    #[serde(default)]
    pub firmware: Firmware,
    #[serde(default)]
    pub images: Vec<Image>,
    /// TCB statuses accepted from `dcap-qvl`, e.g. `UpToDate`.
    pub tcb_statuses: Vec<String>,
    /// Advisory IDs we have reviewed and accept under those statuses. Any
    /// other advisory refuses the quote.
    #[serde(default)]
    pub advisories: Vec<String>,
    /// The oldest Intel TCB evaluation (TCB recovery) whose collateral is
    /// acceptable. Raising it refuses collateral, and so platforms, that
    /// predate a recovery.
    #[serde(default)]
    pub min_tcb_evaluation: u32,
    /// A time-limited exception for platforms one TCB recovery behind (the
    /// cloud hasn't patched yet): OutOfDate is accepted until a deadline,
    /// and only with advisories reviewed for it.
    #[serde(default)]
    pub out_of_date: Option<Grace>,
    #[serde(default)]
    pub allow_debug: bool,
    /// Accept mock evidence signed by this key. Local devnets only.
    #[serde(default, with = "opt_hex32")]
    pub mock_attestor: Option<PublicKey>,
    /// Platforms we accept TDX quotes from, each with its own provenance
    /// check ([`provenance`]). Empty: no provenance check, which only a
    /// mock devnet may use ([`Policy::check_production`]).
    #[serde(default)]
    pub providers: Vec<Provider>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Grace {
    /// Unix seconds after which OutOfDate is refused again.
    pub until: u64,
    /// The advisories the platforms may be missing fixes for.
    pub advisories: Vec<String>,
    /// Why this exception exists, for the record.
    #[serde(default)]
    pub reason: String,
}

impl Policy {
    pub fn load(path: &std::path::Path) -> io::Result<Policy> {
        serde_json::from_slice(&std::fs::read(path)?).map_err(io::Error::other)
    }

    /// Whether this policy may guard a real deployment: no mock attestor,
    /// and at least one provider with a provenance check (without one, a
    /// quote forged with any Xeon's extracted key would pass).
    pub fn check_production(&self) -> Result<(), String> {
        if self.mock_attestor.is_some() {
            return Err("a mock attestor is allowed".into());
        }
        if self.providers.is_empty() {
            return Err("no providers: quotes from any Intel platform would pass".into());
        }
        Ok(())
    }
}

/// What a successful verification establishes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attested {
    pub measurement: Measurement,
    pub tcb_status: String,
    pub advisories: Vec<String>,
    /// The TCB evaluation number of the collateral used.
    pub tcb_evaluation: u32,
    /// The platform family (from the PCK certificate), hex.
    pub fmspc: String,
    /// The platform itself (from the PCK certificate), hex: what a
    /// provider's host registry is keyed by.
    pub ppid: String,
    /// The quote's MR_OWNER (on GCP, the launching instance's digest).
    pub mr_owner: [u8; 48],
    /// The provider whose provenance check accepted it, if one ran.
    pub provider: Option<&'static str>,
    /// Google's SVN for the firmware, if it was accepted by endorsement.
    pub firmware_svn: Option<u32>,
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
    /// TD attributes outside what we accept: a migratable TD, or one
    /// without `SEPT_VE_DISABLE`.
    Attributes(String),
    TcbStatus(String),
    /// An advisory outside the reviewed list.
    Advisory(String),
    /// Collateral from before the minimum TCB evaluation.
    TcbEvaluation {
        have: u32,
        need: u32,
    },
    /// MRTD neither approved nor endorsed by Google (with the reason the
    /// endorsement failed, if there was one).
    Firmware(String),
    /// RTMR0 not approved.
    FirmwareConfig,
    /// RTMR1–3 match no approved image.
    Image,
    /// No exact measurement set matches (policies without firmware/images).
    Measurement,
    ReportData,
    /// No accepted provider matched.
    Provider(String),
    /// The platform isn't in the provider's host registry: not its host.
    HostNotRegistered,
    /// The host registry couldn't be asked (refused: fail closed).
    Registry(String),
    /// The quote's instance binding (`MR_OWNER`) doesn't match, or names a
    /// project or zone the policy doesn't accept.
    Instance(String),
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

/// Checks a measurement against the policy's approved sets, firmware and
/// images. Returns Google's firmware SVN when the MRTD was accepted by
/// endorsement.
fn check_measurement(
    m: &Measurement,
    policy: &Policy,
    endorsement: &[u8],
    now_secs: u64,
) -> Result<Option<u32>, Refused> {
    if policy.measurements.contains(m) {
        return Ok(None);
    }
    if policy.images.is_empty() {
        return Err(Refused::Measurement);
    }
    let svn = if policy.firmware.mrtds.contains(&m.mrtd) {
        None
    } else if !policy.firmware.google_endorsed {
        return Err(Refused::Firmware("MRTD not approved".into()));
    } else if endorsement.is_empty() {
        return Err(Refused::Firmware("MRTD not approved, and no endorsement".into()));
    } else {
        let e = endorsement::verify(endorsement, endorsement::GOOGLE_TCB_ROOT, now_secs)
            .map_err(|e| Refused::Firmware(format!("endorsement: {e}")))?;
        if !e.mrtds.contains(&m.mrtd) {
            return Err(Refused::Firmware("endorsement doesn't list this MRTD".into()));
        }
        Some(e.svn)
    };
    if !policy.firmware.rtmr0.contains(&m.rtmr[0]) {
        return Err(Refused::FirmwareConfig);
    }
    if !policy
        .images
        .iter()
        .any(|i| i.rtmr1 == m.rtmr[1] && i.rtmr2 == m.rtmr[2] && i.rtmr3 == m.rtmr[3])
    {
        return Err(Refused::Image);
    }
    Ok(svn)
}

/// Verifies evidence against a policy and the report data it must bind,
/// including host provenance: a TDX quote must come from a host of one of
/// the policy's providers, looked up in `registry`.
pub fn verify(
    e: &Evidence,
    policy: &Policy,
    report_data: &[u8; 64],
    now_secs: u64,
    registry: &dyn HostRegistry,
) -> Result<Attested, Refused> {
    let mut a = verify_offline(e, policy, report_data, now_secs)?;
    if let Evidence::Tdx { gce_instance, .. } = e
        && !policy.providers.is_empty()
    {
        a.provider = Some(provenance::check(
            &policy.providers,
            &a.ppid,
            &a.mr_owner,
            gce_instance.as_ref(),
            registry,
        )?);
    }
    Ok(a)
}

/// Everything [`verify`] checks except host provenance, which needs a
/// network lookup. Only for verifiers that can't do I/O or don't need it:
/// deterministic checks inside pre-validation (a custodian's credential in
/// a link, which custodians themselves check with provenance), and clients,
/// which rely on a TD's registration by custodians that checked it.
pub fn verify_offline(
    e: &Evidence,
    policy: &Policy,
    report_data: &[u8; 64],
    now_secs: u64,
) -> Result<Attested, Refused> {
    let (mut attested, rd) = appraise(e, policy, now_secs)?;
    let endorsement = match e {
        Evidence::Tdx { endorsement, .. } => &endorsement[..],
        Evidence::Mock { .. } => &[],
    };
    attested.firmware_svn = check_measurement(&attested.measurement, policy, endorsement, now_secs)?;
    if rd != *report_data {
        return Err(Refused::ReportData);
    }
    Ok(attested)
}

/// TD attributes (TDATTRIBUTES in the TD report; bit numbers as in Linux's
/// `arch/x86/include/asm/shared/tdx.h`).
pub mod td_attr {
    /// The host can read and write the TD's memory and registers.
    pub const DEBUG: u64 = 1 << 0;
    /// The "TD under debug" group: bit 0 and bits 1–7, which Intel reserves
    /// for debug features. Any of them makes a debug TD (the dstack audit
    /// found `dcap-qvl` checking bit 0 alone).
    pub const DEBUG_GROUP: u64 = 0xFF;
    /// The TDX module doesn't let the host inject #VE on pending pages;
    /// Linux refuses to run as a TDX guest without it.
    pub const SEPT_VE_DISABLE: u64 = 1 << 28;
    /// The TD can be live-migrated. A migration-time race let a host turn a
    /// migratable TD into a debug TD (CVE-2025-30513, INTEL-SA-01397), and a
    /// migrated TD runs on a platform its quote never described.
    pub const MIGRATABLE: u64 = 1 << 29;
}

/// Checks TD attributes against the policy: DEBUG only if the policy
/// allows it; never migratable; `SEPT_VE_DISABLE` required.
pub fn check_attributes(attrs: u64, policy: &Policy) -> Result<(), Refused> {
    if attrs & td_attr::DEBUG_GROUP != 0 && !policy.allow_debug {
        return Err(Refused::Debug);
    }
    if attrs & td_attr::MIGRATABLE != 0 {
        return Err(Refused::Attributes("MIGRATABLE".into()));
    }
    if attrs & td_attr::SEPT_VE_DISABLE == 0 {
        return Err(Refused::Attributes("SEPT_VE_DISABLE not set".into()));
    }
    Ok(())
}

/// Everything [`verify`] checks except the measurements and the report
/// data: the quote, collateral and TCB rules, and TD attributes. Returns what was
/// attested and the report data, for operators approving a new image.
pub fn appraise(e: &Evidence, policy: &Policy, now_secs: u64) -> Result<(Attested, [u8; 64]), Refused> {
    let (attested, rd, attrs) = match e {
        Evidence::Mock { body, sig } => {
            let key = policy.mock_attestor.ok_or(Refused::MockNotAllowed)?;
            if !crypto::sig::verify(&key, &mock_message(body), sig) {
                return Err(Refused::BadMockSignature);
            }
            let a = Attested {
                measurement: body.measurement,
                tcb_status: "Mock".into(),
                advisories: vec![],
                tcb_evaluation: 0,
                fmspc: String::new(),
                ppid: String::new(),
                mr_owner: [0; 48],
                provider: None,
                firmware_svn: None,
                mock: true,
            };
            // A mock TD is a well-formed one, apart from DEBUG if it says so.
            let attrs = td_attr::SEPT_VE_DISABLE | if body.debug { td_attr::DEBUG } else { 0 };
            (a, body.report_data, attrs)
        }
        Evidence::Tdx { quote, collateral, .. } => {
            let collateral: QuoteCollateralV3 =
                serde_json::from_slice(collateral).map_err(|e| Refused::Malformed(format!("collateral: {e}")))?;
            // DEBUG TDs are let through here and refused by
            // `check_attributes` below, so the refusal names the reason. Policy is ours: dcap-qvl
            // only verifies and reports (its own `is_valid` accepts every
            // status but Revoked).
            let c = dcap_qvl::verify::QuoteVerifier::new_prod()
                .allow_debug(true)
                .verify_with_policy(
                    quote,
                    &collateral,
                    now_secs,
                    &dcap_qvl::QuotePolicy::claims_only(now_secs),
                )
                .map_err(|e| Refused::Quote(format!("{e:#}")))?;
            let td = c.report.as_td10().ok_or(Refused::Malformed("not a TD report".into()))?;
            let a = Attested {
                measurement: Measurement {
                    mrtd: td.mr_td,
                    rtmr: [td.rt_mr0, td.rt_mr1, td.rt_mr2, td.rt_mr3],
                },
                tcb_status: c.tcb.status.to_string(),
                advisories: c.tcb.advisory_ids.clone(),
                tcb_evaluation: c.tcb.eval_data_number.min(c.qe.tcb_eval_data_number),
                fmspc: hex(&c.platform.pck.fmspc),
                ppid: hex(&c.platform.pck.ppid),
                mr_owner: td.mr_owner,
                provider: None,
                firmware_svn: None,
                mock: false,
            };
            (a, td.report_data, u64::from_le_bytes(td.td_attributes))
        }
    };
    check_attributes(attrs, policy)?;
    if !attested.mock {
        let grace = policy
            .out_of_date
            .as_ref()
            .filter(|g| attested.tcb_status == "OutOfDate" && now_secs < g.until);
        let reviewed = match grace {
            Some(g) => &g.advisories,
            None if policy.tcb_statuses.contains(&attested.tcb_status) => &policy.advisories,
            None => return Err(Refused::TcbStatus(attested.tcb_status)),
        };
        if let Some(a) = attested.advisories.iter().find(|a| !reviewed.contains(a)) {
            return Err(Refused::Advisory(a.clone()));
        }
        if attested.tcb_evaluation < policy.min_tcb_evaluation {
            return Err(Refused::TcbEvaluation {
                have: attested.tcb_evaluation,
                need: policy.min_tcb_evaluation,
            });
        }
    }
    Ok((attested, rd))
}

/// The registers evidence claims, without verifying anything: for logs and
/// for operators approving a new image, never for decisions.
pub fn claimed_measurement(e: &Evidence) -> Option<Measurement> {
    match e {
        Evidence::Mock { body, .. } => Some(body.measurement),
        Evidence::Tdx { quote, .. } => {
            let q = dcap_qvl::quote::Quote::parse(quote).ok()?;
            let td = q.report.as_td10()?;
            Some(Measurement {
                mrtd: td.mr_td,
                rtmr: [td.rt_mr0, td.rt_mr1, td.rt_mr2, td.rt_mr3],
            })
        }
    }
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
/// one-time key the KMS wraps secrets to, the KMS's nonce, and a digest of
/// the trust roots it booted with (chain, genesis committee, key source).
/// One quote serves both key release and client sessions.
///
/// The roots come from host-supplied configuration, so they must be bound:
/// a verifier recomputes this with the roots *it* trusts, and a TD the host
/// pointed at another committee gets no keys and no clients.
pub fn td_report_data(
    output_key: &PublicKey,
    tls_cert: &[u8],
    wrap_key: &[u8; 32],
    nonce: &[u8; 32],
    roots: &[u8; 32],
) -> [u8; 64] {
    binding(b"vtob/v2/td-boot", &[output_key, tls_cert, wrap_key, nonce, roots])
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
    /// Which TCB evaluation to fetch. Early: Intel's latest recovery, the
    /// day it's published. Standard (Intel's default) lags by up to a year,
    /// so a platform missing a recovery's fixes still rates UpToDate.
    pub evaluation: dcap_qvl::collateral::TcbEvaluationDataSet,
    /// Where collateral and endorsements are cached. Intel asks production
    /// systems not to fetch collateral for every quote; collateral is good
    /// for 30 days, and we refetch after a day.
    pub cache: Option<PathBuf>,
}

const COLLATERAL_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(86_400);

impl TsmQuoter {
    pub fn intel(cache: Option<PathBuf>) -> Self {
        TsmQuoter {
            pccs_url: dcap_qvl::collateral::INTEL_PCS_URL.to_string(),
            evaluation: dcap_qvl::collateral::TcbEvaluationDataSet::Early,
            cache,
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

    fn cached(&self, name: &str, max_age: Option<std::time::Duration>) -> Option<Vec<u8>> {
        let path = self.cache.as_ref()?.join(name);
        if let Some(max) = max_age {
            let age = std::fs::metadata(&path).ok()?.modified().ok()?.elapsed().ok()?;
            if age > max {
                return None;
            }
        }
        std::fs::read(path).ok()
    }

    fn store(&self, name: &str, bytes: &[u8]) {
        if let Some(dir) = &self.cache {
            let _ = std::fs::create_dir_all(dir);
            let tmp = dir.join(format!("{name}.tmp"));
            if std::fs::write(&tmp, bytes).is_ok() {
                let _ = std::fs::rename(tmp, dir.join(name));
            }
        }
    }

    /// Collateral for this platform (cached per PCK chain), as JSON.
    pub fn collateral(&self, quote: &[u8]) -> io::Result<Vec<u8>> {
        let chain = dcap_qvl::quote::Quote::parse(quote)
            .and_then(|q| q.raw_cert_chain().map(|c| c.to_vec()))
            .map_err(io::Error::other)?;
        let name = format!("collateral-{}.json", &hex(&Sha256::digest(&chain))[..16]);
        if let Some(c) = self.cached(&name, Some(COLLATERAL_MAX_AGE)) {
            return Ok(c);
        }
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let client = dcap_qvl::collateral::CollateralClient::with_default_http(&self.pccs_url)
            .map_err(io::Error::other)?
            .with_evaluation_data_set(self.evaluation);
        let c = rt.block_on(client.fetch(quote)).map_err(io::Error::other)?;
        let c = serde_json::to_vec(&c).map_err(io::Error::other)?;
        self.store(&name, &c);
        Ok(c)
    }

    /// Google's endorsement of the firmware with this MRTD (immutable, so
    /// cached for good). Empty if Google publishes none.
    pub fn endorsement(&self, mrtd: &[u8; 48]) -> io::Result<Vec<u8>> {
        let name = format!("endorsement-{}.binarypb", hex(mrtd));
        if let Some(e) = self.cached(&name, None) {
            return Ok(e);
        }
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let e = rt.block_on(async {
            let r = reqwest::get(endorsement::url(mrtd)).await?;
            if r.status() == reqwest::StatusCode::NOT_FOUND {
                return Ok(Vec::new());
            }
            Ok::<_, reqwest::Error>(r.error_for_status()?.bytes().await?.to_vec())
        });
        let e = e.map_err(io::Error::other)?;
        if !e.is_empty() {
            self.store(&name, &e);
        }
        Ok(e)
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
        let collateral = self.collateral(&quote)?;
        // A missing endorsement or event log isn't fatal here: the
        // verifier's policy decides whether it can do without.
        let mrtd = self.measurement()?.mrtd;
        let endorsement = self.endorsement(&mrtd).unwrap_or_else(|e| {
            eprintln!("attest: no firmware endorsement: {e}");
            Vec::new()
        });
        let event_log = std::fs::read(eventlog::CCEL_PATH).unwrap_or_default();
        Ok(Evidence::Tdx {
            quote,
            collateral,
            endorsement,
            event_log,
            gce_instance: GceInstance::from_metadata(),
        })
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

mod hex48vec {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[[u8; 48]], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(v.iter().map(|r| super::hex(r)))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<[u8; 48]>, D::Error> {
        Vec::<String>::deserialize(d)?
            .iter()
            .map(|s| super::unhex(s).map_err(serde::de::Error::custom))
            .collect()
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
