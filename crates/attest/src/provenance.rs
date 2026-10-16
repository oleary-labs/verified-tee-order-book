//! Host provenance: is a quote from a host of a provider we accept?
//!
//! A genuine-looking quote proves a genuine Intel platform, not whose. Since
//! TEE.fail (Oct 2025), anyone who extracts an attestation key from a recent
//! Xeon they physically control can forge a quote with our measurements
//! ([provenance doc](../../../docs/verified-tee-order-book-provenance.md)).
//!
//! **GCP.** Google publishes a registry of its TDX hosts, keyed by each
//! platform's PPID: `storage.googleapis.com/confidential-host-registry/<ppid>`
//! holds a JSON document for every Google host and nothing for anyone else.
//! The PPID comes from the PCK certificate, which Intel signed and the quote's
//! signature covers, so a forger can't choose it. On a genuine host, Google
//! also sets `MR_OWNER` to SHA-384 of the launching instance's identity
//! ([`GceInstance::digest`]), which ties the quote to our project.
//!
//! The registry document is unsigned, so it can't travel in evidence: each
//! verifier looks it up itself, through a [`HostRegistry`] passed into
//! [`crate::verify`], which stays pure.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};

/// The GCE instance a TD says it is, from the metadata server. Unsigned:
/// checked against `MR_OWNER`, like everything in evidence but the quote.
#[derive(BorshSerialize, BorshDeserialize, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct GceInstance {
    pub project_number: u64,
    pub zone: String,
    pub instance_id: u64,
}

impl GceInstance {
    /// The payload Google hashes into `MR_OWNER`, byte for byte as
    /// `gce.PZIDPayload` in google/go-tdx-guest builds it. `None` for a zone
    /// Google would refuse (empty, or outside `[a-z0-9-]`).
    pub fn payload(&self) -> Option<String> {
        let ok = !self.zone.is_empty()
            && self
                .zone
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        ok.then(|| {
            format!(
                r#"{{"instanceId":{},"numericalProjectId":{},"zone":"{}"}}"#,
                self.instance_id, self.project_number, self.zone
            )
        })
    }

    pub fn digest(&self) -> Option<[u8; 48]> {
        Some(Sha384::digest(self.payload()?.as_bytes()).into())
    }

    /// Reads this instance's identity from the metadata server (on GCE
    /// only; `None` elsewhere).
    pub fn from_metadata() -> Option<GceInstance> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .ok()?;
        rt.block_on(async {
            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs(2))
                .build()
                .ok()?;
            let get = |path: &'static str| {
                let client = client.clone();
                async move {
                    let r = client
                        .get(format!("http://metadata.google.internal/computeMetadata/v1/{path}"))
                        .header("Metadata-Flavor", "Google")
                        .send()
                        .await
                        .ok()?
                        .error_for_status()
                        .ok()?;
                    r.text().await.ok()
                }
            };
            let instance_id = get("instance/id").await?.trim().parse().ok()?;
            let project_number = get("project/numeric-project-id").await?.trim().parse().ok()?;
            // "projects/<number>/zones/<zone>"
            let zone = get("instance/zone").await?.rsplit('/').next()?.trim().to_string();
            Some(GceInstance {
                project_number,
                zone,
                instance_id,
            })
        })
    }
}

/// A platform whose quotes we accept, with its own provenance check.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Provider {
    Gcp {
        /// Require the PCK's PPID in Google's host registry.
        host_registry: bool,
        /// Accept only TDs launched in these projects (the `MR_OWNER`
        /// check). Empty: any project.
        #[serde(default)]
        project_numbers: Vec<u64>,
        /// Accept only these zones. Empty: any.
        #[serde(default)]
        zones: Vec<String>,
    },
}

/// What Google's registry says about a host.
#[derive(Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RegistryEntry {
    #[serde(default)]
    pub timestamp: String,
    #[serde(default)]
    pub zone: String,
}

/// Looks a platform up in a provider's host registry.
pub trait HostRegistry: Send + Sync {
    /// `Ok(Some(entry))` if the host is listed, `Ok(None)` if it isn't,
    /// `Err` if the registry couldn't be asked (callers fail closed).
    fn lookup(&self, ppid: &str) -> Result<Option<RegistryEntry>, String>;
}

/// No registry: every lookup fails, so a policy that needs one refuses.
/// For verifiers whose policy has no providers (mock devnets), and for
/// deterministic code that must not do I/O.
pub struct NoRegistry;

impl HostRegistry for NoRegistry {
    fn lookup(&self, _: &str) -> Result<Option<RegistryEntry>, String> {
        Err("no host registry configured".into())
    }
}

/// A fixed registry, for tests.
#[derive(Default)]
pub struct MockRegistry {
    pub hosts: BTreeMap<String, RegistryEntry>,
    pub fail: bool,
}

impl HostRegistry for MockRegistry {
    fn lookup(&self, ppid: &str) -> Result<Option<RegistryEntry>, String> {
        if self.fail {
            return Err("mock registry unreachable".into());
        }
        Ok(self.hosts.get(&ppid.to_lowercase()).cloned())
    }
}

/// Google Trust Services roots R1–R4 (self-signed, valid to 2036), pinned
/// for the registry's TLS instead of the host's certificate store. SHA-256:
/// R1 d947432a…57a7f4cf, R2 8d25cd97…841c7ea8, R3 34d8a73e…010a6f48,
/// R4 349dfa40…031b3c7d (from pki.goog/repo/certs).
const GTS_ROOTS: &[u8] = include_bytes!("gts-roots.pem");

const REGISTRY_URL: &str = "https://storage.googleapis.com/confidential-host-registry";
const POSITIVE_TTL: Duration = Duration::from_secs(3_600);
const NEGATIVE_TTL: Duration = Duration::from_secs(60);

/// Google's host registry over HTTPS, with TLS pinned to Google Trust
/// Services, and a cache: listed hosts for an hour, unlisted ones for a
/// minute (so a new host isn't refused for long).
pub struct GcpRegistry {
    url: String,
    cache: Mutex<BTreeMap<String, (Instant, Option<RegistryEntry>)>>,
}

impl Default for GcpRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl GcpRegistry {
    pub fn new() -> Self {
        GcpRegistry {
            url: REGISTRY_URL.to_string(),
            cache: Mutex::new(BTreeMap::new()),
        }
    }

    fn fetch(&self, ppid: &str) -> Result<Option<RegistryEntry>, String> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        rt.block_on(async {
            let roots = reqwest::Certificate::from_pem_bundle(GTS_ROOTS).map_err(|e| e.to_string())?;
            let client = reqwest::Client::builder()
                .tls_certs_only(roots)
                .timeout(Duration::from_secs(5))
                .build()
                .map_err(|e| e.to_string())?;
            let r = client
                .get(format!("{}/{ppid}", self.url))
                .send()
                .await
                .map_err(|e| format!("registry: {e}"))?;
            let status = r.status();
            let body = r.bytes().await.map_err(|e| format!("registry: {e}"))?;
            match status.as_u16() {
                200 => serde_json::from_slice(&body)
                    .map(Some)
                    .map_err(|e| format!("registry: malformed entry: {e}")),
                // GCS answers NoSuchKey with 404: the host isn't Google's.
                404 if String::from_utf8_lossy(&body).contains("NoSuchKey") => Ok(None),
                s => Err(format!("registry: HTTP {s}")),
            }
        })
    }
}

impl HostRegistry for GcpRegistry {
    fn lookup(&self, ppid: &str) -> Result<Option<RegistryEntry>, String> {
        let ppid = ppid.to_lowercase();
        if ppid.len() != 32 || !ppid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("not a PPID: {ppid}"));
        }
        let now = Instant::now();
        if let Some((at, e)) = self.cache.lock().unwrap_or_else(|e| e.into_inner()).get(&ppid) {
            let ttl = if e.is_some() { POSITIVE_TTL } else { NEGATIVE_TTL };
            if now.duration_since(*at) < ttl {
                return Ok(e.clone());
            }
        }
        let e = self.fetch(&ppid)?;
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(ppid, (now, e.clone()));
        Ok(e)
    }
}

/// Checks a TDX quote's provenance against the policy's providers: one must
/// accept it. Returns the provider's name. (GCP is the only one so far; other
/// clouds or vetted bare metal would be chosen by what the evidence carries.)
pub(crate) fn check(
    providers: &[Provider],
    ppid: &str,
    mr_owner: &[u8; 48],
    instance: Option<&GceInstance>,
    registry: &dyn HostRegistry,
) -> Result<&'static str, crate::Refused> {
    use crate::Refused;
    let Some(Provider::Gcp {
        host_registry,
        project_numbers,
        zones,
    }) = providers.first()
    else {
        return Err(Refused::Provider("no provider accepts it".into()));
    };
    if *host_registry {
        match registry.lookup(ppid) {
            Ok(Some(_)) => {}
            Ok(None) => return Err(Refused::HostNotRegistered),
            Err(e) => return Err(Refused::Registry(e)),
        }
    }
    // The host is Google's; MR_OWNER now says which instance launched it.
    if !project_numbers.is_empty() || !zones.is_empty() {
        let i = instance.ok_or(Refused::Instance("no instance identity".into()))?;
        if i.digest() != Some(*mr_owner) {
            return Err(Refused::Instance("MR_OWNER doesn't match the instance identity".into()));
        }
        if !project_numbers.is_empty() && !project_numbers.contains(&i.project_number) {
            return Err(Refused::Instance(format!("project {} not allowed", i.project_number)));
        }
        if !zones.is_empty() && !zones.contains(&i.zone) {
            return Err(Refused::Instance(format!("zone {} not allowed", i.zone)));
        }
    }
    Ok("gcp")
}
