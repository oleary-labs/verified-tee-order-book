//! Local devnet (implementation plan, chunk 8.5).
//!
//! Every role runs as its own process over TCP on localhost, using the same
//! sans-IO components the simulator runs, with a real clock:
//!
//! - [`sequencer_role`]: batches, receipts, push to notaries;
//! - [`notary_role`]: batch store and the devnet's consensus (not BFT-safe;
//!   Malachite replaces it in chunk 12);
//! - [`td_role`]: a replica with snapshots, commitment exchange, a feed
//!   publisher and a session server;
//! - [`relay_role`]: untrusted feed fan-out.
//!
//! `vtob-devnet up` starts them all under a [`supervisor`], and runs the
//! [`gateway`] (feed verification, custodial dev accounts, bots) and the
//! [`http`] UI.

pub mod approve;
pub mod config;
pub mod custodian_role;
pub mod gateway;
pub mod http;
pub mod kms_role;
pub mod metadata;
pub mod net;
pub mod notary_role;
pub mod relay_role;
pub mod sequencer_role;
pub mod supervisor;
pub mod td_role;

use config::{Devnet, Node};

/// Runs one role until killed. Exits if the launcher that started it dies.
/// Writes the local devnet's attestation policy (mock evidence only) into
/// the data directory, for the KMS and clients.
pub fn write_local_policy(d: &Devnet) -> std::io::Result<()> {
    std::fs::create_dir_all(&d.data_dir)?;
    let json = serde_json::to_vec_pretty(&d.local_policy()).map_err(std::io::Error::other)?;
    std::fs::write(d.policy_path(), json)?;
    // Custodians: epoch 0 ends just after one DKG window from now, so the
    // first key is ready a few seconds after start.
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |t| t.as_millis() as u64);
    let origin = unix + d.custody_window_ms + 3_000 - d.epoch_ms;
    std::fs::write(d.custody_origin_path(), origin.to_string())
}

pub fn run_node(d: &Devnet, n: Node) -> std::io::Result<()> {
    let parent = std::os::unix::process::parent_id();
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(std::time::Duration::from_millis(500));
            if std::os::unix::process::parent_id() != parent {
                std::process::exit(0);
            }
        }
    });
    match n {
        Node::Sequencer => sequencer_role::run(d),
        Node::Notary(i) => notary_role::run(d, i),
        Node::Td(j) => td_role::run(d, j),
        Node::Relay => relay_role::run(d),
        Node::Kms => kms_role::run(d),
        Node::Custodian(i) => custodian_role::run(d, i),
        Node::Client(_) => Err(std::io::Error::other("clients aren't a role")),
    }
}
