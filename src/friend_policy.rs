//! Local persistent authorization fence, shared by the UI and both receive paths.
//! The same process serializes a revocation with final inbox commits.
use crate::{discovery::LabScope, offline_crypto::Contact, route_record::now_ms, social};
use anyhow::{ensure, Result};
use libp2p::PeerId;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
};
static WRITE: Mutex<()> = Mutex::new(());
pub(crate) fn guard() -> Result<MutexGuard<'static, ()>> {
    WRITE
        .lock()
        .map_err(|_| anyhow::anyhow!("Authorization lock poisoned"))
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Rule {
    pub state: String,
    pub since_ms: u64,
}
fn path(root: &Path, peer: PeerId) -> PathBuf {
    root.join("friend-policy").join(format!("{peer}.json"))
}
pub(crate) fn rule(root: &Path, peer: PeerId) -> Result<Option<Rule>> {
    match social::read_bounded(&path(root, peer), 512) {
        Ok(bytes) => {
            let r: Rule = serde_json::from_slice(&bytes)?;
            ensure!(
                matches!(r.state.as_str(), "blocked" | "removed" | "reopened"),
                "Invalid authorization rule"
            );
            Ok(Some(r))
        }
        Err(e)
            if e.downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}
pub(crate) fn set(root: &Path, peer: PeerId, state: &str) -> Result<Rule> {
    ensure!(
        matches!(state, "blocked" | "removed" | "reopened"),
        "Invalid authorization rule"
    );
    let old = rule(root, peer)?;
    if state == "reopened" {
        ensure!(
            old.as_ref().is_some_and(|r| r.state != "reopened"),
            "No removed or blocked identity"
        );
    }
    let p = path(root, peer);
    if !p.exists() {
        ensure!(
            fs::read_dir(root.join("friend-policy"))?.count() < 256,
            "Authorization rule quota"
        );
    }
    let since_ms = if state == "reopened" {
        old.expect("existing fence").since_ms
    } else {
        now_ms()?.max(old.map_or(0, |r| r.since_ms))
    };
    let r = Rule {
        state: state.into(),
        since_ms,
    };
    social::atomic_private(&p, &serde_json::to_vec(&r)?)?;
    Ok(r)
}
pub(crate) fn denies(root: &Path, peer: PeerId, issued: Option<u64>) -> Result<bool> {
    Ok(rule(root, peer)?
        .is_some_and(|r| r.state != "reopened" || issued.is_some_and(|t| t <= r.since_ms)))
}
pub(crate) fn authorized(
    contact: &Path,
    scope: &LabScope,
    owner: PeerId,
    sender: PeerId,
    issued: u64,
) -> Result<bool> {
    let root = contact.parent().unwrap_or(Path::new("."));
    if denies(root, sender, Some(issued))? {
        return Ok(false);
    }
    Ok(Contact::read(contact)?
        .verify(owner, scope, now_ms()?)?
        .senders
        .contains(&sender))
}
