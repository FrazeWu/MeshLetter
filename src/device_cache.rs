//! Local encrypted, bounded secondary-device message cache and send journal.
//! The vault's random preview secret is domain-separated for this purpose.
//! Cache contents are never used as network authorization.
use crate::{
    device,
    device_link::{message_digest, KnownMessage, MessageView, SendReceipt},
    social, vault,
};
use anyhow::{ensure, Context, Result};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};
use uuid::Uuid;
use zeroize::Zeroizing;

const FILE: &str = "device-cache-v1.sealed";
const MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_CONVERSATIONS: usize = 32;
const MAX_MESSAGES: usize = 100;
const MAX_OPERATIONS: usize = 128;
const DOMAIN: &[u8] = b"p2pchat/device-cache-key/v1\0";
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Operation {
    pub id: Uuid,
    pub peer: String,
    pub text: String,
    pub receipt: Option<SendReceipt>,
}
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Data {
    conversations: BTreeMap<String, Vec<MessageView>>,
    operations: BTreeMap<Uuid, Operation>,
}
pub(crate) struct Cache {
    root: PathBuf,
    key: Zeroizing<[u8; 32]>,
    aad: Vec<u8>,
    data: Data,
}
fn verify_message(m: &MessageView) -> Result<()> {
    ensure!(
        m.id.parse::<Uuid>().is_ok()
            && !m.text.is_empty()
            && m.text.len() <= crate::protocol::MAX_TEXT_BYTES
            && matches!(
                m.state.as_str(),
                "pending"
                    | "partial_storage"
                    | "stored_awaiting_receipt"
                    | "delivered"
                    | "expired"
                    | "received"
            ),
        "Invalid message in cache"
    );
    Ok(())
}
impl Cache {
    pub(crate) fn open(root: &Path) -> Result<Self> {
        let (identity, account) = device::link_device_key(root)?;
        let peer = identity.public().to_peer_id();
        let secret =
            vault::key_for(&root.join("preview.key"))?.context("Unlock device vault first")?;
        ensure!(secret.len() == 32, "Invalid device cache key");
        let mut hash = Sha256::new();
        hash.update(DOMAIN);
        hash.update(secret.as_slice());
        let key = Zeroizing::new(<[u8; 32]>::from(hash.finalize()));
        let aad = format!("p2pchat/device-cache/v1\0{account}\0{peer}").into_bytes();
        let path = root.join(FILE);
        let data = match fs::symlink_metadata(&path) {
            Ok(meta) => {
                ensure!(
                    meta.is_file() && !meta.file_type().is_symlink(),
                    "Invalid device cache path"
                );
                #[cfg(unix)]
                ensure!(
                    meta.permissions().mode() & 0o077 == 0,
                    "Cache must be private"
                );
                let bytes = social::read_bounded(&path, MAX_BYTES + 41)?;
                ensure!(bytes.len() >= 41 && bytes[0] == 1, "Invalid cache format");
                let cipher = XChaCha20Poly1305::new((&*key).into());
                let plain = Zeroizing::new(
                    cipher
                        .decrypt(
                            XNonce::from_slice(&bytes[1..25]),
                            Payload {
                                msg: &bytes[25..],
                                aad: &aad,
                            },
                        )
                        .map_err(|_| anyhow::anyhow!("Device cache authentication failed"))?,
                );
                serde_json::from_slice(&plain)?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Data::default(),
            Err(e) => return Err(e.into()),
        };
        ensure!(
            data.conversations.len() <= MAX_CONVERSATIONS
                && data.operations.len() <= MAX_OPERATIONS,
            "Cache quota exceeded"
        );
        Ok(Self {
            root: root.to_owned(),
            key,
            aad,
            data,
        })
    }
    fn save(&self) -> Result<()> {
        let plain = Zeroizing::new(serde_json::to_vec(&self.data)?);
        ensure!(
            plain.len() <= MAX_BYTES,
            "Encrypted cache quota exceeded; clear acknowledged operations or cached history"
        );
        let mut nonce = [0; 24];
        OsRng.fill_bytes(&mut nonce);
        let cipher = XChaCha20Poly1305::new((&*self.key).into());
        let sealed = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &plain,
                    aad: &self.aad,
                },
            )
            .map_err(|_| anyhow::anyhow!("Cache encryption failed"))?;
        let mut bytes = vec![1];
        bytes.extend_from_slice(&nonce);
        bytes.extend_from_slice(&sealed);
        social::atomic_private(&self.root.join(FILE), &bytes)?;
        #[cfg(unix)]
        fs::File::open(&self.root)?.sync_all()?;
        Ok(())
    }
    pub(crate) fn known(&self, peer: &str) -> Result<Vec<KnownMessage>> {
        let target: libp2p::PeerId = peer.parse()?;
        self.data
            .conversations
            .get(&target.to_string())
            .into_iter()
            .flatten()
            .map(|m| {
                Ok(KnownMessage {
                    id: m.id.clone(),
                    outgoing: m.outgoing,
                    digest: message_digest(m)?,
                })
            })
            .collect()
    }
    pub(crate) fn merge(&mut self, peer: &str, messages: Vec<MessageView>) -> Result<usize> {
        let target: libp2p::PeerId = peer.parse()?;
        let peer = target.to_string();
        ensure!(
            self.data.conversations.contains_key(&peer)
                || self.data.conversations.len() < MAX_CONVERSATIONS,
            "Cached conversation limit"
        );
        let rows = self.data.conversations.entry(peer).or_default();
        let mut changed = 0;
        for m in messages {
            verify_message(&m)?;
            if let Some(old) = rows
                .iter_mut()
                .find(|v| v.id == m.id && v.outgoing == m.outgoing)
            {
                ensure!(
                    old.text == m.text && old.timestamp_ms == m.timestamp_ms,
                    "Conflicting immutable message"
                );
                if old.state != m.state {
                    *old = m;
                    changed += 1;
                }
            } else {
                rows.push(m);
                changed += 1;
            }
        }
        rows.sort_by(|a, b| {
            (a.timestamp_ms, &a.id, a.outgoing).cmp(&(b.timestamp_ms, &b.id, b.outgoing))
        });
        if rows.len() > MAX_MESSAGES {
            rows.drain(..rows.len() - MAX_MESSAGES);
        }
        self.save()?;
        Ok(changed)
    }
    pub(crate) fn history(&self, peer: &str) -> Result<Vec<MessageView>> {
        let status = device::status(&self.root)?;
        ensure!(
            status.state == "authorized",
            "Cached history access requires current local authorization; reconnect if expired"
        );
        let p: libp2p::PeerId = peer.parse()?;
        Ok(self
            .data
            .conversations
            .get(&p.to_string())
            .cloned()
            .unwrap_or_default())
    }
    pub(crate) fn create_operation(&mut self, peer: &str, text: String) -> Result<Uuid> {
        let p: libp2p::PeerId = peer.parse()?;
        ensure!(
            !text.is_empty()
                && text.len() <= crate::protocol::MAX_TEXT_BYTES
                && !crate::attachment::is_reserved(&text)
                && !crate::file_wire::reserved(&text),
            "Invalid message text"
        );
        ensure!(
            self.data.operations.len() < MAX_OPERATIONS,
            "Local operation journal full"
        );
        let id = Uuid::new_v4();
        self.data.operations.insert(
            id,
            Operation {
                id,
                peer: p.to_string(),
                text,
                receipt: None,
            },
        );
        self.save()?;
        Ok(id)
    }
    pub(crate) fn operation(&self, id: Uuid) -> Result<Operation> {
        Ok(self
            .data
            .operations
            .get(&id)
            .context("Unknown local send operation")?
            .clone())
    }
    pub(crate) fn acknowledge(&mut self, id: Uuid, receipt: SendReceipt) -> Result<()> {
        let operation = self
            .data
            .operations
            .get_mut(&id)
            .context("Unknown local send operation")?;
        ensure!(receipt.operation == id, "Receipt operation mismatch");
        if let Some(prior) = &operation.receipt {
            ensure!(
                prior.message_id == receipt.message_id,
                "Conflicting message ID"
            );
        }
        operation.receipt = Some(receipt);
        self.save()
    }
    pub(crate) fn operations(&self) -> Vec<(Uuid, String, Option<String>)> {
        self.data
            .operations
            .values()
            .map(|op| {
                (
                    op.id,
                    op.peer.clone(),
                    op.receipt.as_ref().map(|r| r.message_id.clone()),
                )
            })
            .collect()
    }
    pub(crate) fn clear_history(&mut self) -> Result<()> {
        self.data.conversations.clear();
        self.save()
    }
    pub(crate) fn clear_acknowledged(&mut self) -> Result<()> {
        self.data.operations.retain(|_, op| op.receipt.is_none());
        self.save()
    }
}
