//! A TD on the locked image takes its configuration from GCE instance
//! metadata: there is no SSH to copy files in, and nothing in the measured
//! image can depend on one deployment.
//!
//! Metadata is set by whoever controls the GCP project, so it is untrusted
//! input. The hosts file also sets the committee's size, and with it which
//! notaries the TD trusts: a host could point a keyed TD at a committee it
//! controls and replay clients' orders through a forged log. So the TD's
//! quote binds a digest of everything it trusts (`Devnet::trust_roots`),
//! and the KMS, custodians and clients refuse roots other than their own.
//! What's left to the host is stopping the TD from working, which it can do
//! anyway. Attributes:
//!
//! - `vtob-role`: `td-0`, `td-1`, ...
//! - `vtob-hosts`: the hosts file (JSON).
//! - `vtob-kms-public`: the KMS's `kms-public.json`.
//! - `vtob-base-port`, `vtob-snapshot-every`: as the CLI flags.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::time::Duration;

const SERVER: &str = "169.254.169.254:80";

/// One instance attribute, or None if it isn't set.
pub fn attribute(name: &str) -> io::Result<Option<String>> {
    let mut s = TcpStream::connect_timeout(&SERVER.parse().expect("address"), Duration::from_secs(2))?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    write!(
        s,
        "GET /computeMetadata/v1/instance/attributes/{name} HTTP/1.0\r\nHost: metadata.google.internal\r\nMetadata-Flavor: Google\r\n\r\n"
    )?;
    let mut resp = Vec::new();
    s.read_to_end(&mut resp)?;
    let text = String::from_utf8(resp).map_err(io::Error::other)?;
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| io::Error::other("bad response"))?;
    match head.split_whitespace().nth(1) {
        Some("200") => Ok(Some(body.to_string())),
        Some("404") => Ok(None),
        other => Err(io::Error::other(format!("metadata server answered {other:?}"))),
    }
}

/// Waits until every attribute in `names` is set (the deploy sets the KMS
/// key only once the KMS is up).
pub fn wait_for(names: &[&str]) -> io::Result<Vec<String>> {
    let mut logged = false;
    loop {
        let mut got = Vec::new();
        for n in names {
            match attribute(n) {
                Ok(Some(v)) => got.push(v),
                Ok(None) => break,
                Err(e) => {
                    eprintln!("metadata: {n}: {e}");
                    break;
                }
            }
        }
        if got.len() == names.len() {
            return Ok(got);
        }
        if !logged {
            eprintln!("metadata: waiting for {names:?}");
            logged = true;
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// The node's configuration from metadata: writes the hosts file and the
/// KMS's public keys into `data`, and returns (role, base port, snapshot
/// interval).
pub fn configure(data: &Path) -> io::Result<(String, Option<u16>, Option<u64>)> {
    let v = wait_for(&["vtob-role", "vtob-hosts", "vtob-kms-public"])?;
    std::fs::create_dir_all(data)?;
    std::fs::write(data.join("hosts.json"), &v[1])?;
    std::fs::write(data.join("kms-public.json"), &v[2])?;
    let num = |n: &str| attribute(n).ok().flatten().and_then(|s| s.trim().parse().ok());
    Ok((
        v[0].trim().to_string(),
        num("vtob-base-port").map(|p: u64| p as u16),
        num("vtob-snapshot-every"),
    ))
}
