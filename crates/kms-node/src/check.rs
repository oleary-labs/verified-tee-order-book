//! Invariants a simulation run must satisfy, shared by the tests and the
//! soak runner.

use std::collections::{BTreeMap, BTreeSet};

use frost_p256 as frost;

use crate::chain::Chain;
use crate::msg::{Epoch, NodeId};
use crate::node::{Outcome, threshold};
use crate::sim::{Config, Report, context};

/// Safety, for every epoch: honest nodes that consider it ready agree on
/// one announcement; and its holders' shares, taken t at a time in several
/// different subsets, reconstruct one secret whose public key is the
/// announced group key, while one share alone gives another key. Returns,
/// per ready epoch, the holders.
pub fn safety(cfg: &Config, r: &Report) -> Result<BTreeMap<Epoch, BTreeSet<NodeId>>, String> {
    let mut holders_by_epoch = BTreeMap::new();
    let epochs: BTreeSet<Epoch> = r.outcomes.values().flat_map(|o| o.keys().copied()).collect();
    for e in epochs {
        let mut hashes = BTreeSet::new();
        let mut shares = Vec::new();
        let mut announcements = Vec::new();
        for (id, outs) in &r.outcomes {
            if !cfg.honest(*id) {
                continue;
            }
            if let Some(Outcome::Ready {
                hash,
                share,
                announcement,
            }) = outs.get(&e)
            {
                hashes.insert(*hash);
                if let Some(s) = share {
                    shares.push(s.as_ref().clone());
                }
                if let Some(a) = announcement {
                    announcements.push(a.as_ref().clone());
                }
            }
        }
        if hashes.len() > 1 {
            return Err(format!("epoch {e}: honest nodes disagree: {hashes:02x?}"));
        }
        let Some(a) = announcements.first() else { continue };
        if announcements.iter().any(|x| x != a) {
            return Err(format!("epoch {e}: announcements differ"));
        }
        let t = a.threshold as usize;
        if t != threshold(a.members.len()) as usize {
            return Err(format!("epoch {e}: threshold {t} for {} members", a.members.len()));
        }
        if shares.len() >= t {
            let key = |subset: &[frost::keys::KeyPackage]| -> Result<Vec<u8>, String> {
                let sk = frost::keys::reconstruct(subset).map_err(|x| x.to_string())?;
                frost::VerifyingKey::from(&sk).serialize().map_err(|x| x.to_string())
            };
            let first = key(&shares[..t])?;
            let last = key(&shares[shares.len() - t..])?;
            if first != last {
                return Err(format!("epoch {e}: subsets reconstruct different keys"));
            }
            if first != a.group_key {
                return Err(format!("epoch {e}: reconstructed key isn't the announced one"));
            }
            if t > 1 {
                let partial = frost::keys::KeyPackage::new(
                    *shares[0].identifier(),
                    *shares[0].signing_share(),
                    *shares[0].verifying_share(),
                    *shares[0].verifying_key(),
                    1,
                );
                if key(&[partial])? == a.group_key {
                    return Err(format!("epoch {e}: one share alone gives the group key"));
                }
            }
        }
        holders_by_epoch.insert(e, a.holders.iter().copied().collect());
    }
    Ok(holders_by_epoch)
}

/// The announcement chain, as a client sees it: every sequenced link
/// verifies from the genesis pin, and every running node's head is on that
/// chain, at most one epoch behind (a link still in flight when the run
/// ends).
pub fn chain(r: &Report) -> Result<Chain, String> {
    let mut c = Chain::new(context(), r.genesis.clone());
    for l in &r.archive {
        c.add(l)
            .map_err(|e| format!("epoch {}: link refused: {e}", l.announcement.epoch))?;
    }
    let head = c.head().epoch;
    for (id, h) in &r.heads {
        if c.link(&h.2).is_none() || h.0 + 1 < head {
            return Err(format!(
                "node {id}'s head (epoch {} gen {}) isn't on the chain, or lags its head (epoch {head})",
                h.0, h.1
            ));
        }
    }
    Ok(c)
}
