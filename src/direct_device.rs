//! Root-offline, explicitly paired private device-to-device text transport.
//! Separate protocol and durable store: no legacy packet or account-root
//! impersonation, no mailbox fanout and no silent legacy downgrade.
use crate::{
    delivery_receipt,
    device::{self, DirectGrant},
    discovery::{LabScope, LabTransport},
    offline_crypto::{self, Contact, Packet},
    offline_net,
    route_record::now_ms,
    social, vault,
};
use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use futures::StreamExt;
use libp2p::{
    allow_block_list, connection_limits,
    core::{multiaddr::Protocol, upgrade, Transport},
    identity::{Keypair, PublicKey},
    noise, request_response,
    swarm::{NetworkBehaviour, SwarmEvent},
    tcp, yamux, Multiaddr, PeerId, StreamProtocol, Swarm,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    time::Duration,
};
use uuid::Uuid;
use zeroize::Zeroizing;

const PROTOCOL: &str = "/p2pchat/direct-device/1.0.0";
const STORE: &str = "direct-device-v1.sealed";
const MAX_STORE: usize = 12 * 1024 * 1024;
const MAX_SYNC_ROWS: usize = 1024;
const SYNC_PROTOCOL: &str = "/p2pchat/account-sync/1.0.0";
const SYNC_PAGE: usize = 8;
const MAX_ROWS: usize = 512;
const MAX_ACCOUNTS: usize = 32;
const MAX_ROUTE: usize = 2048;
const ROUTE_TTL: u64 = 4 * 3600 * 1000;
const MESSAGE_TTL: u64 = 24 * 3600 * 1000;
fn bytes<T: Serialize>(domain: &[u8], value: &T) -> Result<Vec<u8>> {
    let mut v = domain.to_vec();
    v.extend(serde_json::to_vec(value)?);
    Ok(v)
}
fn digest<T: Serialize>(value: &T) -> Result<String> {
    Ok(format!("{:x}", Sha256::digest(serde_json::to_vec(value)?)))
}
fn public(key: &Keypair) -> String {
    B64.encode(key.public().encode_protobuf())
}
fn signature<T: Serialize>(key: &Keypair, domain: &[u8], value: &T) -> Result<String> {
    Ok(B64.encode(key.sign(&bytes(domain, value)?)?))
}
fn verify<T: Serialize>(peer: PeerId, pk: &str, sig: &str, domain: &[u8], value: &T) -> Result<()> {
    let key = PublicKey::try_decode_protobuf(&B64.decode(pk)?)?;
    ensure!(
        key.to_peer_id() == peer && key.verify(&bytes(domain, value)?, &B64.decode(sig)?),
        "Invalid independent device signature"
    );
    Ok(())
}
fn valid_text(text: &str) -> Result<()> {
    ensure!(
        !text.is_empty()
            && text.len() <= crate::protocol::MAX_TEXT_BYTES
            && !crate::attachment::is_reserved(text)
            && !crate::file_wire::reserved(text),
        "Invalid direct text"
    );
    Ok(())
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageBody {
    version: u8,
    id: Uuid,
    from_account: String,
    from_device: String,
    to_account: String,
    to_device: String,
    issued: u64,
    expires: u64,
    text: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Message {
    body: MessageBody,
    public: String,
    signature: String,
}
impl Message {
    fn create(
        key: &Keypair,
        local: &DirectGrant,
        remote: &DirectGrant,
        text: String,
    ) -> Result<Self> {
        Self::create_for(key, local, remote, text, Uuid::new_v4(), now_ms()?)
    }
    fn create_for(
        key: &Keypair,
        local: &DirectGrant,
        remote: &DirectGrant,
        text: String,
        id: Uuid,
        now: u64,
    ) -> Result<Self> {
        valid_text(&text)?;
        let body = MessageBody {
            version: 1,
            id,
            from_account: local.account()?.to_string(),
            from_device: local.device()?.to_string(),
            to_account: remote.account()?.to_string(),
            to_device: remote.device()?.to_string(),
            issued: now,
            expires: now.checked_add(MESSAGE_TTL).context("Time overflow")?,
            text,
        };
        Ok(Self {
            public: public(key),
            signature: signature(key, b"p2pchat/direct-message/v1\0", &body)?,
            body,
        })
    }
    fn verify_history(&self) -> Result<()> {
        let b = &self.body;
        valid_text(&b.text)?;
        let from: PeerId = b.from_device.parse()?;
        let to: PeerId = b.to_device.parse()?;
        let a: PeerId = b.from_account.parse()?;
        let z: PeerId = b.to_account.parse()?;
        ensure!(
            b.version == 1
                && b.id.get_version_num() == 4
                && a != z
                && from != to
                && b.issued <= now_ms()?.saturating_add(120_000)
                && b.expires == b.issued.checked_add(MESSAGE_TTL).context("Time overflow")?,
            "Invalid archived message"
        );
        verify(
            from,
            &self.public,
            &self.signature,
            b"p2pchat/direct-message/v1\0",
            &self.body,
        )
    }
    fn verify(&self, from: &DirectGrant, to: &DirectGrant, now: u64) -> Result<()> {
        let b = &self.body;
        valid_text(&b.text)?;
        ensure!(
            b.version == 1
                && b.id.get_version_num() == 4
                && b.from_account == from.account()?.to_string()
                && b.from_device == from.device()?.to_string()
                && b.to_account == to.account()?.to_string()
                && b.to_device == to.device()?.to_string(),
            "Message account/device mismatch"
        );
        ensure!(
            b.issued <= now.saturating_add(120_000)
                && b.expires == b.issued.checked_add(MESSAGE_TTL).context("Time overflow")?
                && now < b.expires,
            "Invalid or expired direct message"
        );
        verify(
            from.device()?,
            &self.public,
            &self.signature,
            b"p2pchat/direct-message/v1\0",
            b,
        )
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptBody {
    version: u8,
    id: Uuid,
    message_digest: String,
    recipient_account: String,
    recipient_device: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    body: ReceiptBody,
    public: String,
    signature: String,
}
impl Receipt {
    fn create(key: &Keypair, local: &DirectGrant, m: &Message) -> Result<Self> {
        let body = ReceiptBody {
            version: 1,
            id: m.body.id,
            message_digest: digest(m)?,
            recipient_account: local.account()?.to_string(),
            recipient_device: local.device()?.to_string(),
        };
        Ok(Self {
            public: public(key),
            signature: signature(key, b"p2pchat/direct-receipt/v1\0", &body)?,
            body,
        })
    }
    fn verify_history(&self, m: &Message) -> Result<()> {
        let b = &self.body;
        ensure!(
            b.version == 1
                && b.id == m.body.id
                && b.message_digest == digest(m)?
                && b.recipient_account == m.body.to_account
                && b.recipient_device == m.body.to_device,
            "Archived receipt mismatch"
        );
        verify(
            b.recipient_device.parse()?,
            &self.public,
            &self.signature,
            b"p2pchat/direct-receipt/v1\0",
            b,
        )
    }
    fn verify(&self, remote: &DirectGrant, m: &Message) -> Result<()> {
        let b = &self.body;
        ensure!(
            b.version == 1
                && b.id == m.body.id
                && b.message_digest == digest(m)?
                && b.recipient_account == remote.account()?.to_string()
                && b.recipient_device == remote.device()?.to_string(),
            "Receipt not bound to message and recipient"
        );
        verify(
            remote.device()?,
            &self.public,
            &self.signature,
            b"p2pchat/direct-receipt/v1\0",
            b,
        )
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    message: Message,
    receipt: Option<Receipt>,
    outgoing: bool,
    #[serde(default)]
    offline: Option<OfflineRecord>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OfflineRecord {
    packet: Packet,
    stored: Vec<String>,
    proof: Option<delivery_receipt::Receipt>,
}
impl Entry {
    fn delivered(&self) -> bool {
        self.receipt.is_some() || self.offline.as_ref().is_some_and(|m| m.proof.is_some())
    }
    fn stored(&self, now: u64) -> bool {
        self.offline
            .as_ref()
            .is_some_and(|m| !m.stored.is_empty() && m.packet.header().expires > now)
    }
    fn state(&self, now: u64) -> &'static str {
        if !self.outgoing {
            "received"
        } else if self.delivered() {
            "delivered"
        } else if now >= self.message.body.expires {
            "expired"
        } else if self.stored(now) {
            "stored_awaiting_receipt"
        } else if serde_json::to_vec(&self.message)
            .is_ok_and(|v| v.len() > crate::protocol::MAX_TEXT_BYTES)
        {
            "pending_direct_only"
        } else {
            "pending"
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SyncedRow {
    message: Message,
    outgoing: bool,
    receipt: Option<Receipt>,
    reported_delivery: bool,
}
impl SyncedRow {
    fn from_local(e: &Entry) -> Self {
        Self {
            message: e.message.clone(),
            outgoing: e.outgoing,
            receipt: e.receipt.clone(),
            reported_delivery: e.delivered(),
        }
    }
    fn verify(
        &self,
        account: PeerId,
        source: PeerId,
        local_registry: &str,
        remote_registry: &str,
    ) -> Result<()> {
        self.message.verify_history()?;
        let b = &self.message.body;
        let (own, device, remote, other) = if self.outgoing {
            (&b.from_account, &b.from_device, &b.to_account, &b.to_device)
        } else {
            (&b.to_account, &b.to_device, &b.from_account, &b.from_device)
        };
        ensure!(
            own == &account.to_string() && device == &source.to_string(),
            "History not owned by authenticated sibling"
        );
        device::verify_historical_member(account, local_registry, source, b.issued)?;
        device::verify_historical_member(
            remote.parse()?,
            remote_registry,
            other.parse()?,
            b.issued,
        )?;
        if let Some(r) = &self.receipt {
            r.verify_history(&self.message)?;
        }
        ensure!(
            self.outgoing || self.receipt.is_some(),
            "Incoming history missing recipient proof"
        );
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyContact {
    peer: String,
    username: Option<String>,
    display_name: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyRow {
    peer: String,
    id: Uuid,
    outgoing: bool,
    text: String,
    issued: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyBody {
    version: u8,
    account: String,
    created: u64,
    contacts: Vec<LegacyContact>,
    messages: Vec<LegacyRow>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyArchive {
    body: LegacyBody,
    public: String,
    signature: String,
}
impl LegacyArchive {
    fn create(root: &Path, key: &Keypair, ips: Vec<String>) -> Result<Self> {
        let c = crate::client::Client::open(root.to_owned(), ips)?;
        let mut contacts = Vec::new();
        let mut messages = Vec::new();
        for conv in c.conversations()? {
            contacts.push(LegacyContact {
                peer: conv.peer.clone(),
                username: conv.username,
                display_name: conv.display_name,
            });
            for row in c.history(&conv.peer)? {
                ensure!(messages.len()<512,"Legacy history exceeds 512-row migration limit; retain full backup or migrate without history");
                let text = row.text.unwrap_or_else(|| {
                    format!(
                        "[Legacy attachment: {} - {} bytes; original remains in root profile]",
                        row.file_name.unwrap_or_else(|| "unknown".into()),
                        row.file_size
                    )
                });
                ensure!(text.len() <= 8192, "Legacy history row exceeds limit");
                messages.push(LegacyRow {
                    peer: conv.peer.clone(),
                    id: row.id.parse()?,
                    outgoing: row.outgoing,
                    text,
                    issued: row.timestamp_ms,
                });
            }
        }
        let body = LegacyBody {
            version: 1,
            account: c.peer_id(),
            created: now_ms()?,
            contacts,
            messages,
        };
        let out = Self {
            public: public(key),
            signature: signature(key, b"p2pchat/root-legacy-history/v1\0", &body)?,
            body,
        };
        out.verify(key.public().to_peer_id())?;
        Ok(out)
    }
    fn verify(&self, account: PeerId) -> Result<()> {
        ensure!(
            self.body.version == 1
                && self.body.account == account.to_string()
                && self.body.contacts.len() <= 128
                && self.body.messages.len() <= 512
                && serde_json::to_vec(self)?.len() <= 2 * 1024 * 1024,
            "Invalid legacy archive"
        );
        verify(
            account,
            &self.public,
            &self.signature,
            b"p2pchat/root-legacy-history/v1\0",
            &self.body,
        )?;
        let mut seen = std::collections::HashSet::new();
        for c in &self.body.contacts {
            let peer: PeerId = c.peer.parse()?;
            ensure!(
                peer != account && seen.insert(c.peer.clone()),
                "Invalid legacy contacts"
            );
            if let Some(n) = &c.username {
                social::validate_name(n)?;
            }
            if let Some(n) = &c.display_name {
                social::validate_display_name(n)?;
            }
        }
        for row in &self.body.messages {
            ensure!(
                seen.contains(&row.peer) && row.text.len() <= 8192,
                "Invalid archived message"
            );
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FriendOffer {
    bundle: device::AccountBundle,
    mailbox: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum FriendConfigResponse {
    Offer(Box<FriendOffer>),
    Rejected,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BundlePair {
    own: device::AccountBundle,
    remote: device::AccountBundle,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SyncCursor {
    revision: String,
    after: Option<String>,
    complete: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SyncPage {
    registry: String,
    revision: String,
    rows: Vec<SyncedRow>,
    next: Option<String>,
    done: bool,
    bundles: Vec<BundlePair>,
    contacts: Vec<String>,
    history_registries: BTreeMap<String, String>,
    offers: Vec<device::AccountBundle>,
    legacy: Option<LegacyArchive>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SyncRequest {
    registry: String,
    revision: String,
    after: Option<String>,
    complete: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum SyncResponse {
    Page(Box<SyncPage>),
    Unchanged,
    Rejected,
}
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Data {
    registries: BTreeMap<String, String>,
    entries: BTreeMap<String, Entry>,
    #[serde(default)]
    peers: BTreeMap<String, SavedPeer>,
    #[serde(default)]
    account_targets: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    local_mailbox: Option<Contact>,
    #[serde(default)]
    bundles: BTreeMap<String, BundlePair>,
    #[serde(default)]
    sync_denied: std::collections::BTreeSet<String>,
    #[serde(default)]
    synced: BTreeMap<String, SyncedRow>,
    #[serde(default)]
    cursors: BTreeMap<String, SyncCursor>,
    #[serde(default)]
    own_offers: BTreeMap<String, device::AccountBundle>,
    #[serde(default)]
    legacy: Option<LegacyArchive>,
}
struct Store {
    dir: PathBuf,
    key: Zeroizing<[u8; 32]>,
    aad: Vec<u8>,
    data: Data,
}
impl Store {
    fn open(dir: &Path) -> Result<Self> {
        let (identity, account) = device::link_device_key(dir)?;
        let secret =
            vault::key_for(&dir.join("preview.key"))?.context("Unlock independent device")?;
        ensure!(secret.len() == 32, "Invalid vault secret");
        let mut hash = Sha256::new();
        hash.update(b"p2pchat/direct-device-store-key/v1\0");
        hash.update(secret.as_slice());
        let key = Zeroizing::new(<[u8; 32]>::from(hash.finalize()));
        let aad = format!(
            "p2pchat/direct-device-store/v1\0{account}\0{}",
            identity.public().to_peer_id()
        )
        .into_bytes();
        let path = dir.join(STORE);
        let mut data: Data = match fs::symlink_metadata(&path) {
            Ok(m) => {
                ensure!(
                    m.is_file() && !m.file_type().is_symlink(),
                    "Invalid direct store"
                );
                #[cfg(unix)]
                ensure!(
                    m.permissions().mode() & 0o077 == 0,
                    "Direct store must be private"
                );
                let b = social::read_bounded(&path, MAX_STORE + 41)?;
                ensure!(b.len() >= 41 && b[0] == 1, "Invalid direct store format");
                let plain = Zeroizing::new(
                    XChaCha20Poly1305::new((&*key).into())
                        .decrypt(
                            XNonce::from_slice(&b[1..25]),
                            Payload {
                                msg: &b[25..],
                                aad: &aad,
                            },
                        )
                        .map_err(|_| anyhow::anyhow!("Direct store authentication failed"))?,
                );
                serde_json::from_slice(&plain)?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Data::default(),
            Err(e) => return Err(e.into()),
        };
        let mut migrated = BTreeMap::new();
        for (old, e) in std::mem::take(&mut data.entries) {
            let new = Self::key_for(&e.message);
            let legacy = format!("{}#{}", e.message.body.from_device, e.message.body.id);
            ensure!(old == new || old == legacy, "Invalid stored message index");
            ensure!(
                migrated.insert(new, e).is_none(),
                "Duplicate stored message index"
            );
        }
        data.entries = migrated;
        ensure!(
            data.entries.len() <= MAX_ROWS
                && data.registries.len() <= MAX_ACCOUNTS
                && data.peers.len() <= 16
                && data.account_targets.len() <= 16
                && data.bundles.len() <= 16
                && data.synced.len() <= MAX_SYNC_ROWS
                && data.cursors.len() <= 32
                && data.sync_denied.len() <= MAX_ACCOUNTS
                && data.own_offers.len() <= 16,
            "Direct store quota exceeded"
        );
        Ok(Self {
            dir: dir.to_owned(),
            key,
            aad,
            data,
        })
    }
    fn commit(&mut self, next: Data) -> Result<()> {
        ensure!(
            next.entries.len() <= MAX_ROWS
                && next.registries.len() <= MAX_ACCOUNTS
                && next.peers.len() <= 16
                && next.account_targets.len() <= 16
                && next.bundles.len() <= 16
                && next.synced.len() <= MAX_SYNC_ROWS
                && next.cursors.len() <= 32
                && next.sync_denied.len() <= MAX_ACCOUNTS
                && next.own_offers.len() <= 16,
            "Direct store record quota exceeded"
        );
        let plain = Zeroizing::new(serde_json::to_vec(&next)?);
        ensure!(plain.len() <= MAX_STORE, "Direct store size quota exceeded");
        let mut nonce = [0; 24];
        OsRng.fill_bytes(&mut nonce);
        let sealed = XChaCha20Poly1305::new((&*self.key).into())
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &plain,
                    aad: &self.aad,
                },
            )
            .map_err(|_| anyhow::anyhow!("Direct store encryption failed"))?;
        let mut b = vec![1];
        b.extend_from_slice(&nonce);
        b.extend_from_slice(&sealed);
        social::atomic_private(&self.dir.join(STORE), &b)?;
        // Never acknowledge an uncertain commit. Every CLI session holds
        // the profile lock, and on an error the service stops accepting
        // new writes until its durable state is reopened.
        #[cfg(unix)]
        fs::File::open(&self.dir)?.sync_all()?;
        self.data = next;
        Ok(())
    }
    fn observe(&mut self, account: PeerId, record: &str, known_only: bool) -> Result<()> {
        let name = account.to_string();
        let old = self.data.registries.get(&name);
        ensure!(
            !known_only || old.is_some(),
            "Remote account not previously pinned"
        );
        let next = device::advance_remote_registry(account, old.map(String::as_str), record)?;
        if old == Some(&next) {
            return Ok(());
        }
        let mut data = self.data.clone();
        data.registries.insert(name, next);
        self.commit(data)
    }
    fn check_floor(&self, grant: &DirectGrant) -> Result<()> {
        let name = grant.account()?.to_string();
        let old = self
            .data
            .registries
            .get(&name)
            .context("Remote account not pinned")?;
        ensure!(
            device::advance_remote_registry(grant.account()?, Some(old), grant.registry())? == *old,
            "Remote registry has changed"
        );
        Ok(())
    }
    fn key_for(m: &Message) -> String {
        format!("{}#{}#{}", m.body.from_device, m.body.id, m.body.to_device)
    }
    fn queue(&mut self, m: Message) -> Result<()> {
        self.queue_many(vec![m])
    }
    fn queue_many(&mut self, messages: Vec<Message>) -> Result<()> {
        ensure!(
            !messages.is_empty() && self.data.entries.len() + messages.len() <= MAX_ROWS,
            "Message store quota exceeded"
        );
        let mut next = self.data.clone();
        for m in messages {
            let index = Self::key_for(&m);
            ensure!(
                !next.entries.contains_key(&index),
                "Duplicate local message ID"
            );
            next.entries.insert(
                index,
                Entry {
                    message: m,
                    receipt: None,
                    outgoing: true,
                    offline: None,
                },
            );
        }
        self.commit(next)
    }
    fn outgoing(&self, device: PeerId, id: Uuid, target: PeerId) -> Result<Message> {
        let e = self
            .data
            .entries
            .get(&format!("{device}#{id}#{target}"))
            .context("Unknown direct operation for this recipient")?;
        ensure!(e.outgoing, "Not an outgoing message");
        Ok(e.message.clone())
    }
    fn receive(&mut self, key: &Keypair, local: &DirectGrant, m: Message) -> Result<Receipt> {
        let index = Self::key_for(&m);
        if let Some(old) = self.data.entries.get(&index) {
            ensure!(
                !old.outgoing && digest(&old.message)? == digest(&m)?,
                "Conflicting direct message ID"
            );
            return old.receipt.clone().context("Missing durable receipt");
        }
        let receipt = Receipt::create(key, local, &m)?;
        let mut next = self.data.clone();
        next.entries.insert(
            index,
            Entry {
                message: m,
                receipt: Some(receipt.clone()),
                outgoing: false,
                offline: None,
            },
        );
        self.commit(next)?;
        Ok(receipt)
    }
    fn acknowledge(&mut self, m: &Message, receipt: Receipt) -> Result<()> {
        let mut next = self.data.clone();
        let e = next
            .entries
            .get_mut(&Self::key_for(m))
            .context("Missing direct operation")?;
        ensure!(
            e.outgoing && digest(&e.message)? == digest(m)?,
            "Operation mismatch"
        );
        if let Some(old) = &e.receipt {
            ensure!(digest(old)? == digest(&receipt)?, "Conflicting receipt");
        }
        e.receipt = Some(receipt);
        self.commit(next)
    }
    fn own_offer(&self, friend: PeerId) -> Result<device::AccountBundle> {
        let bundle = self
            .data
            .own_offers
            .get(&friend.to_string())
            .or_else(|| self.data.bundles.get(&friend.to_string()).map(|b| &b.own))
            .context("No explicitly approved root friend offer")?;
        let local = device::link_device_key(&self.dir)?.0.public().to_peer_id();
        let grant = bundle
            .grants()?
            .into_iter()
            .find(|g| g.device().ok() == Some(local))
            .context("Local device not in offer")?;
        grant.current_local(&self.dir)?;
        Ok(bundle.clone())
    }
    fn friend_offer(&self, friend: PeerId) -> Result<FriendOffer> {
        let bundle = self.own_offer(friend)?;
        // A descriptor may mention historical or unrelated authorized
        // senders. Share only if its ENTIRE ACL belongs to this friend.
        let allowed = self
            .data
            .registries
            .get(&friend.to_string())
            .and_then(|r| device::registry_active_devices(friend, r).ok())
            .unwrap_or_default();
        let mailbox = self
            .data
            .local_mailbox
            .as_ref()
            .filter(|c| {
                c.sender_ids()
                    .is_ok_and(|ids| ids.iter().all(|d| allowed.contains(d)))
            })
            .map(serde_json::to_string)
            .transpose()?;
        Ok(FriendOffer { bundle, mailbox })
    }
    fn accept_friend_offer(
        &mut self,
        source: PeerId,
        offer: &FriendOffer,
        scope: &LabScope,
    ) -> Result<FriendOffer> {
        let friend = offer.bundle.account()?;
        let target = friend.to_string();
        ensure!(
            !self.data.sync_denied.contains(&target),
            "Friend configuration removed"
        );
        let own = self.own_offer(friend)?;
        let grant = offer
            .bundle
            .grants()?
            .into_iter()
            .find(|g| g.device().ok() == Some(source))
            .context("Authenticated device not in remote offer")?;
        ensure!(
            grant.friend()? == own.account()? && own.friend()? == friend,
            "Nonreciprocal offer"
        );
        let mut next = self.data.clone();
        let pair = BundlePair {
            own: own.clone(),
            remote: offer.bundle.clone(),
        };
        configure_bundle_data(self, &mut next, &pair, scope, false)?;
        if let Some(raw) = &offer.mailbox {
            ensure!(
                raw.len() <= offline_crypto::MAX_CONTACT,
                "Oversized mailbox"
            );
            let c: Contact = serde_json::from_str(raw)?;
            let local = device::link_device_key(&self.dir)?.0.public().to_peer_id();
            if let Ok(v) = c.verify(source, scope, now_ms()?) {
                if v.senders.contains(&local) {
                    let p = next
                        .peers
                        .get_mut(&source.to_string())
                        .context("Remote peer not configured")?;
                    if p.mailbox
                        .as_ref()
                        .is_none_or(|old| c.issued() > old.issued())
                    {
                        p.mailbox = Some(c);
                    }
                }
            }
        }
        if serde_json::to_vec(&next)? != serde_json::to_vec(&self.data)? {
            self.commit(next)?;
        }
        self.friend_offer(friend)
    }
    fn install_offer(
        &self,
        next: &mut Data,
        bundle: &device::AccountBundle,
        manual: bool,
    ) -> Result<String> {
        let (key, account) = device::link_device_key(&self.dir)?;
        let friend = bundle.friend()?;
        let target = friend.to_string();
        ensure!(
            bundle.account()? == account && friend != account,
            "Offer is not from this account"
        );
        ensure!(
            manual || !next.sync_denied.contains(&target),
            "Friend configuration was explicitly removed"
        );
        let local = bundle
            .grants()?
            .into_iter()
            .find(|g| g.device().ok() == Some(key.public().to_peer_id()))
            .context("Local device not in offer")?;
        local.current_local(&self.dir)?;
        if let Some(old) = next.own_offers.get(&target) {
            ensure!(
                device::registry_sequence(account, bundle.registry())?
                    >= device::registry_sequence(account, old.registry())?,
                "Stale own friend offer"
            );
        }
        next.own_offers.insert(target.clone(), bundle.clone());
        if manual {
            next.sync_denied.remove(&target);
        }
        Ok(target)
    }
    fn sync_page(&self, peer: PeerId, request: SyncRequest) -> Result<SyncResponse> {
        device::verify_sibling(&self.dir, peer, &request.registry)?;
        let registry = device::sibling_registry(&self.dir)?;
        let rows = self
            .data
            .entries
            .iter()
            .map(|(k, e)| (k.clone(), SyncedRow::from_local(e)))
            .collect::<BTreeMap<_, _>>();
        // A stable revision covers the entire bounded snapshot. A mutation
        // during pagination resets the pass instead of skipping a record.
        let bundles = self
            .data
            .bundles
            .values()
            .filter(|b| b.own.grants().is_ok() && b.remote.grants().is_ok())
            .cloned()
            .collect::<Vec<_>>();
        let contacts = self
            .data
            .peers
            .values()
            .filter_map(|p| p.mailbox.as_ref())
            .map(serde_json::to_string)
            .collect::<Result<Vec<_>, _>>()?;
        let offers = self
            .data
            .own_offers
            .values()
            .filter(|b| b.grants().is_ok())
            .cloned()
            .collect::<Vec<_>>();
        let revision = digest(&(
            &registry,
            &rows,
            &bundles,
            &contacts,
            &self.data.registries,
            &offers,
            &self.data.legacy,
        ))?;
        if request.complete && request.revision == revision {
            return Ok(SyncResponse::Unchanged);
        }
        let after = if request.revision == revision && !request.complete {
            request.after.as_deref()
        } else {
            None
        };
        let selected = rows
            .iter()
            .filter(|(k, _)| after.is_none_or(|a| k.as_str() > a))
            .take(SYNC_PAGE + 1)
            .collect::<Vec<_>>();
        let done = selected.len() <= SYNC_PAGE;
        let page = selected
            .iter()
            .take(SYNC_PAGE)
            .map(|(_, r)| (*r).clone())
            .collect::<Vec<_>>();
        let next = if done {
            None
        } else {
            selected.get(SYNC_PAGE - 1).map(|(k, _)| (*k).clone())
        };
        let first = after.is_none();
        Ok(SyncResponse::Page(Box::new(SyncPage {
            registry,
            revision,
            rows: page,
            next,
            done,
            bundles: if first { bundles } else { vec![] },
            contacts: if first { contacts } else { vec![] },
            history_registries: self.data.registries.clone(),
            offers: if first { offers } else { vec![] },
            legacy: if first {
                self.data.legacy.clone()
            } else {
                None
            },
        })))
    }
    fn import_sync(
        &mut self,
        source: PeerId,
        request: &SyncRequest,
        page: SyncPage,
        scope: &LabScope,
    ) -> Result<()> {
        device::verify_sibling(&self.dir, source, &page.registry)?;
        let (_, account) = device::link_device_key(&self.dir)?;
        ensure!(
            page.revision.len() == 64
                && page.revision.bytes().all(|c| c.is_ascii_hexdigit())
                && page.rows.len() <= SYNC_PAGE
                && page.bundles.len() <= 16
                && page.contacts.len() <= 16
                && page.history_registries.len() <= MAX_ACCOUNTS,
            "Invalid synchronization page"
        );
        let previous = if request.revision == page.revision && !request.complete {
            request.after.as_deref()
        } else {
            None
        };
        let mut last = previous.map(str::to_owned);
        // A page from a sibling is a trusted historical attestation, not
        // authority to bypass current transport permissions.
        let mut next = self.data.clone();
        ensure!(page.offers.len() <= 16, "Too many friend offers");
        if let Some(legacy) = page.legacy {
            legacy.verify(account)?;
            if next.legacy.is_none() {
                next.legacy = Some(legacy);
            }
        }
        for offer in page.offers {
            let mut trial = next.clone();
            if self.install_offer(&mut trial, &offer, false).is_ok() {
                next = trial;
            }
        }
        for (name, raw) in &page.history_registries {
            let remote: PeerId = name.parse()?;
            ensure!(remote != account, "Invalid remote history registry");
            device::registry_sequence(remote, raw)?;
        }
        for row in page.rows {
            let b = &row.message.body;
            let remote = if row.outgoing {
                &b.to_account
            } else {
                &b.from_account
            };
            let supplied = page
                .history_registries
                .get(remote)
                .context("Missing historical account registry")?;
            let remote_registry = match next.registries.get(remote) {
                Some(current)
                    if device::registry_sequence(remote.parse()?, current)?
                        >= device::registry_sequence(remote.parse()?, supplied)? =>
                {
                    current
                }
                _ => supplied,
            };
            row.verify(account, source, &page.registry, remote_registry)?;
            let index = Self::key_for(&row.message);
            ensure!(
                last.as_ref().is_none_or(|x| index > *x),
                "Unordered or duplicate history page"
            );
            last = Some(index.clone());
            if let Some(old) = next.synced.get_mut(&index) {
                ensure!(
                    digest(&old.message)? == digest(&row.message)? && old.outgoing == row.outgoing,
                    "Conflicting synchronized history"
                );
                if old.receipt.is_none() {
                    old.receipt = row.receipt;
                }
                old.reported_delivery |= row.reported_delivery;
            } else if !next.entries.contains_key(&index) {
                next.synced.insert(index, row);
            }
        }
        ensure!(
            page.done == page.next.is_none() && (page.done || page.next == last),
            "Invalid sync continuation"
        );
        // Apply complete root-signed account bundles, not arbitrary peer
        // settings from a sibling. An explicitly forgotten account stays
        // forgotten until the user imports a fresh bundle themselves.
        for pair in page.bundles {
            let target = pair.remote.account()?.to_string();
            if next.sync_denied.contains(&target) {
                continue;
            }
            if let Some(prior) = next.bundles.get(&target) {
                let before =
                    device::registry_sequence(prior.remote.account()?, prior.remote.registry())?;
                let after =
                    device::registry_sequence(pair.remote.account()?, pair.remote.registry())?;
                let before_own = device::registry_sequence(account, prior.own.registry())?;
                let after_own = device::registry_sequence(account, pair.own.registry())?;
                if after < before
                    || after_own < before_own
                    || after == before && after_own == before_own
                {
                    continue;
                }
            }
            // A stale/expired bundle must never override the local floor.
            // Validate into a temporary clone; leave known-good data intact
            // on an invalid or incomplete configuration.
            let mut trial = next.clone();
            if configure_bundle_data(self, &mut trial, &pair, scope, false).is_ok() {
                next = trial;
            }
        }
        let local = device::link_device_key(&self.dir)?.0.public().to_peer_id();
        for raw in page.contacts {
            if raw.len() > offline_crypto::MAX_CONTACT {
                continue;
            }
            let Ok(contact) = serde_json::from_str::<Contact>(&raw) else {
                continue;
            };
            let Ok(target) = contact.owner() else {
                continue;
            };
            let Some(p) = next.peers.get_mut(&target.to_string()) else {
                continue;
            };
            let Ok(verified) = contact.verify(target, scope, now_ms()?) else {
                continue;
            };
            if !verified.senders.contains(&local) {
                continue;
            }
            if p.mailbox
                .as_ref()
                .is_some_and(|old| contact.issued() <= old.issued())
            {
                continue;
            }
            p.mailbox = Some(contact);
        }
        next.cursors.insert(
            source.to_string(),
            SyncCursor {
                revision: page.revision,
                after: page.next,
                complete: page.done,
            },
        );
        self.commit(next)
    }
    fn prepare_offline(
        &mut self,
        index: &str,
        key: &Keypair,
        scope: &LabScope,
    ) -> Result<Option<Packet>> {
        let entry = self
            .data
            .entries
            .get(index)
            .context("Unknown offline operation")?;
        if entry.delivered() {
            return Ok(None);
        }
        let peer = self
            .data
            .peers
            .get(&entry.message.body.to_device)
            .context("Unknown recipient")?;
        peer.check(self)?;
        let now = now_ms()?;
        entry.message.verify(&peer.local, &peer.remote, now)?;
        if let Some(record) = &entry.offline {
            if record
                .packet
                .verify_now(peer.remote.device()?, scope)
                .is_ok()
            {
                return Ok(Some(record.packet.clone()));
            }
            return Ok(None);
        }
        let Some(contact) = peer.mailbox.clone() else {
            return Ok(None);
        };
        let Ok(verified) = contact.verify(peer.remote.device()?, scope, now) else {
            return Ok(None);
        };
        if !verified.senders.contains(&key.public().to_peer_id()) {
            return Ok(None);
        }
        let payload = serde_json::to_string(&entry.message)?;
        // Existing mailbox v1 limits the whole signed message envelope to
        // 4096 UTF-8 bytes. Large direct-only text is never falsely stored.
        if payload.len() > crate::protocol::MAX_TEXT_BYTES {
            return Ok(None);
        }
        let until = entry
            .message
            .body
            .expires
            .min(peer.local.expires())
            .min(peer.remote.expires())
            .min(contact.expires());
        let Some(ttl) = until.checked_sub(now).filter(|n| *n > 0) else {
            return Ok(None);
        };
        let Ok(packet) = Packet::create(
            key,
            contact,
            peer.remote.device()?,
            scope,
            &payload,
            now,
            ttl,
        ) else {
            return Ok(None);
        };
        let mut next = self.data.clone();
        next.entries
            .get_mut(index)
            .context("Unknown offline operation")?
            .offline = Some(OfflineRecord {
            packet: packet.clone(),
            stored: vec![],
            proof: None,
        });
        self.commit(next)?;
        Ok(Some(packet))
    }
    fn accept_mailbox_result(
        &mut self,
        index: &str,
        packet: &Packet,
        stored: Vec<String>,
        proof: Option<delivery_receipt::Receipt>,
        scope: &LabScope,
    ) -> Result<()> {
        let entry = self
            .data
            .entries
            .get(index)
            .context("Unknown mailbox operation")?;
        let p = self
            .data
            .peers
            .get(&entry.message.body.to_device)
            .context("Unknown mailbox recipient")?;
        if p.check(self).is_err() {
            return Ok(());
        }
        let record = entry
            .offline
            .as_ref()
            .context("Missing stable mailbox packet")?;
        ensure!(
            record.packet.bytes()? == packet.bytes()?,
            "Mailbox response packet mismatch"
        );
        let verified = packet.verify_now(p.remote.device()?, scope)?;
        let permitted = verified
            .mailboxes
            .iter()
            .map(offline_crypto::peer)
            .collect::<Result<Vec<_>>>()?;
        ensure!(
            stored
                .iter()
                .all(|s| s.parse::<PeerId>().is_ok_and(|v| permitted.contains(&v))),
            "Unrecognized mailbox acknowledgement"
        );
        if let Some(proof) = &proof {
            proof.verify(packet)?;
        }
        if proof.is_none() && stored.iter().all(|m| record.stored.contains(m)) {
            return Ok(());
        }
        let mut next = self.data.clone();
        let rec = next
            .entries
            .get_mut(index)
            .and_then(|e| e.offline.as_mut())
            .context("Missing mailbox packet")?;
        for mailbox in stored {
            if !rec.stored.contains(&mailbox) {
                rec.stored.push(mailbox);
            }
        }
        if proof.is_some() {
            rec.proof = proof;
        }
        self.commit(next)
    }
    fn receive_mailbox(
        &mut self,
        key: &Keypair,
        scope: &LabScope,
        packet: &Packet,
    ) -> Result<Option<delivery_receipt::Receipt>> {
        let owner = key.public().to_peer_id();
        let now = now_ms()?;
        let header = packet.header();
        let Some(p) = self.data.peers.get(&header.sender).cloned() else {
            return Ok(None);
        };
        if p.check(self).is_err() || header.recipient != owner.to_string() {
            return Ok(None);
        }
        let Some(contact) = &self.data.local_mailbox else {
            return Ok(None);
        };
        let Ok(verified) = contact.verify(owner, scope, now) else {
            return Ok(None);
        };
        if !verified.senders.contains(&p.remote.device()?) {
            return Ok(None);
        }
        let secret = offline_crypto::load_secret(&self.dir.join("encryption.key"))?;
        let Ok(payload) = packet.open(key, &secret, scope, now) else {
            return Ok(None);
        };
        let Ok(m) = serde_json::from_str::<Message>(&payload) else {
            return Ok(None);
        };
        if m.verify(&p.remote, &p.local, now).is_err()
            || m.body.from_device != header.sender
            || m.body.to_device != header.recipient
        {
            return Ok(None);
        }
        let index = Self::key_for(&m);
        if let Some(old) = self.data.entries.get(&index) {
            if old.outgoing || digest(&old.message)? != digest(&m)? {
                return Ok(None);
            }
        }
        // A direct arrival and a mailbox arrival commit the same signed
        // Message and use the same logical deduplication index.
        self.receive(key, &p.local, m)?;
        Ok(Some(delivery_receipt::Receipt::create(key, packet)?))
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteBody {
    version: u8,
    account: String,
    device: String,
    friend: String,
    grant_digest: String,
    address: String,
    issued: u64,
    expires: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Route {
    body: RouteBody,
    public: String,
    signature: String,
}
impl Route {
    fn create(
        key: &Keypair,
        grant: &DirectGrant,
        address: Multiaddr,
        scope: &LabScope,
    ) -> Result<Self> {
        let now = now_ms()?;
        let body = RouteBody {
            version: 1,
            account: grant.account()?.to_string(),
            device: grant.device()?.to_string(),
            friend: grant.friend()?.to_string(),
            grant_digest: digest(grant)?,
            address: address.to_string(),
            issued: now,
            expires: now
                .checked_add(ROUTE_TTL)
                .context("Time overflow")?
                .min(grant.expires()),
        };
        let r = Self {
            public: public(key),
            signature: signature(key, b"p2pchat/direct-route/v1\0", &body)?,
            body,
        };
        r.verify(grant, scope)?;
        Ok(r)
    }
    fn verify(&self, grant: &DirectGrant, scope: &LabScope) -> Result<Multiaddr> {
        grant.verify(now_ms()?)?;
        let b = &self.body;
        let now = now_ms()?;
        ensure!(
            b.version == 1
                && b.account == grant.account()?.to_string()
                && b.device == grant.device()?.to_string()
                && b.friend == grant.friend()?.to_string()
                && b.grant_digest == digest(grant)?
                && b.issued <= now.saturating_add(120_000)
                && now < b.expires
                && b.expires
                    == b.issued
                        .checked_add(ROUTE_TTL)
                        .context("Time overflow")?
                        .min(grant.expires()),
            "Invalid direct route"
        );
        let address: Multiaddr = b.address.parse()?;
        ensure!(
            scope.permits(&address, false)
                && matches!(address.iter().last(),Some(Protocol::P2p(p)) if p==grant.device()?),
            "Direct route outside approved scope or wrong identity"
        );
        verify(
            grant.device()?,
            &self.public,
            &self.signature,
            b"p2pchat/direct-route/v1\0",
            b,
        )?;
        Ok(address)
    }
}
fn scope(ips: &[String]) -> Result<LabScope> {
    LabScope::new(
        ips.iter()
            .map(|x| x.parse::<Ipv4Addr>())
            .collect::<Result<Vec<_>, _>>()?,
    )
}
pub(crate) fn read_grant(path: &Path) -> Result<DirectGrant> {
    DirectGrant::parse(&String::from_utf8(social::read_bounded(
        path,
        device::MAX_DIRECT_GRANT,
    )?)?)
}
struct ContextPair {
    key: Keypair,
    local: DirectGrant,
    remote: DirectGrant,
    store: Store,
}
impl ContextPair {
    fn open(dir: &Path, local: DirectGrant, remote: DirectGrant) -> Result<Self> {
        local.check_local(dir)?;
        remote.verify(now_ms()?)?;
        ensure!(
            local.friend()? == remote.account()?
                && remote.friend()? == local.account()?
                && remote.device()? != local.device()?,
            "Reciprocal root-authorized friendship required"
        );
        let (key, _) = device::link_device_key(dir)?;
        let mut store = Store::open(dir)?;
        store.observe(remote.account()?, remote.registry(), false)?;
        let p = Self {
            key,
            local,
            remote,
            store,
        };
        p.check()?;
        Ok(p)
    }
    fn check(&self) -> Result<()> {
        let now = now_ms()?;
        self.local.current_local(&self.store.dir)?;
        self.remote.verify(now)?;
        self.store.check_floor(&self.remote)?;
        Ok(())
    }
}
#[derive(Debug, Serialize, Deserialize)]
enum Response {
    Committed(Receipt),
    Rejected,
}
mod behaviour {
    #![allow(unreachable_code, reason = "libp2p derive for Infallible behaviours")]
    use super::*;
    #[derive(NetworkBehaviour)]
    pub(super) struct Behaviour {
        pub(super) access: allow_block_list::Behaviour<allow_block_list::AllowedPeers>,
        pub(super) limits: connection_limits::Behaviour,
        pub(super) direct: request_response::cbor::Behaviour<Message, Response>,
        pub(super) sync: request_response::cbor::Behaviour<SyncRequest, SyncResponse>,
        pub(super) friend_config:
            request_response::cbor::Behaviour<FriendOffer, FriendConfigResponse>,
    }
}
use behaviour::{Behaviour, BehaviourEvent};
fn swarm(pair: &ContextPair, scope: &LabScope, server: bool) -> Result<Swarm<Behaviour>> {
    build_swarm(
        &pair.key,
        pair.local.device()?,
        scope,
        &[pair.remote.device()?],
        if server {
            request_response::ProtocolSupport::Inbound
        } else {
            request_response::ProtocolSupport::Outbound
        },
    )
}
fn build_swarm(
    key: &Keypair,
    owner: PeerId,
    scope: &LabScope,
    peers: &[PeerId],
    support: request_response::ProtocolSupport,
) -> Result<Swarm<Behaviour>> {
    ensure!(
        peers.len() <= 48 && !peers.contains(&owner),
        "Invalid peer allowlist"
    );
    let mut access = allow_block_list::Behaviour::<allow_block_list::AllowedPeers>::default();
    for peer in peers {
        access.allow_peer(*peer);
    }
    let transport = LabTransport(
        tcp::tokio::Transport::new(tcp::Config::default().nodelay(true)),
        scope.clone(),
    )
    .upgrade(upgrade::Version::V1Lazy)
    .authenticate(noise::Config::new(key)?)
    .multiplex(yamux::Config::default())
    .boxed();
    let codec = request_response::cbor::codec::Codec::<Message, Response>::default()
        .set_request_size_maximum(32 * 1024)
        .set_response_size_maximum(4096);
    let direct = request_response::Behaviour::with_codec(
        codec,
        [(StreamProtocol::new(PROTOCOL), support.clone())],
        request_response::Config::default()
            .with_request_timeout(Duration::from_secs(8))
            .with_max_concurrent_streams(8),
    );
    let sync = request_response::Behaviour::with_codec(
        request_response::cbor::codec::Codec::<SyncRequest, SyncResponse>::default()
            .set_request_size_maximum(48 * 1024)
            .set_response_size_maximum(6 * 1024 * 1024),
        [(StreamProtocol::new(SYNC_PROTOCOL), support)],
        request_response::Config::default()
            .with_request_timeout(Duration::from_secs(12))
            .with_max_concurrent_streams(4),
    );
    let friend_config = request_response::Behaviour::with_codec(
        request_response::cbor::codec::Codec::<FriendOffer, FriendConfigResponse>::default()
            .set_request_size_maximum(80 * 1024)
            .set_response_size_maximum(80 * 1024),
        [(
            StreamProtocol::new("/p2pchat/friend-config/1.0.0"),
            request_response::ProtocolSupport::Full,
        )],
        request_response::Config::default()
            .with_request_timeout(Duration::from_secs(10))
            .with_max_concurrent_streams(4),
    );
    let limits = connection_limits::Behaviour::new(
        connection_limits::ConnectionLimits::default()
            .with_max_pending_incoming(Some(16))
            .with_max_pending_outgoing(Some(8))
            .with_max_established(Some(16))
            .with_max_established_per_peer(Some(2)),
    );
    Ok(Swarm::new(
        transport,
        Behaviour {
            access,
            limits,
            direct,
            sync,
            friend_config,
        },
        owner,
        libp2p::swarm::Config::with_tokio_executor()
            .with_idle_connection_timeout(Duration::from_secs(15)),
    ))
}
pub(crate) async fn serve(
    dir: &Path,
    local: DirectGrant,
    remote: DirectGrant,
    ips: Vec<String>,
    listen: Multiaddr,
    output: &Path,
    seconds: u64,
) -> Result<()> {
    ensure!(
        (1..=14400).contains(&seconds),
        "Invalid direct listener duration"
    );
    let mut pair = ContextPair::open(dir, local, remote)?;
    let scope = scope(&ips)?;
    ensure!(scope.permits(&listen, true), "Listen outside private scope");
    let mut swarm = swarm(&pair, &scope, true)?;
    swarm.listen_on(listen)?;
    let duration = tokio::time::sleep(Duration::from_secs(seconds));
    tokio::pin!(duration);
    let startup = tokio::time::sleep(Duration::from_secs(10));
    tokio::pin!(startup);
    let mut ready = false;
    let mut count = 0u32;
    let mut window = std::time::Instant::now();
    loop {
        tokio::select! {
            _=&mut duration=>return Ok(()),
            _=&mut startup,if !ready=>bail!("Direct listener startup timed out"),
            _=tokio::signal::ctrl_c()=>return Ok(()),
            event=swarm.select_next_some()=>match event{
                SwarmEvent::NewListenAddr{address,..}if !ready=>{
                    let route=Route::create(&pair.key,&pair.local,address.with(Protocol::P2p(pair.local.device()?)),&scope)?;
                    let record=serde_json::to_string(&route)?;ensure!(record.len()<=MAX_ROUTE,"Route too large");
                    device::write_record(output,&record)?;ready=true;println!("DIRECT_READY {}",route.body.address);
                }
                SwarmEvent::ListenerError{error,..}=>bail!("Direct listener: {error}"),
                SwarmEvent::ListenerClosed{..}=>bail!("Direct listener closed"),
                SwarmEvent::Behaviour(BehaviourEvent::Direct(request_response::Event::Message{peer,message:request_response::Message::Request{request,channel,..},..}))=>{
                    if window.elapsed()>=Duration::from_secs(60){window=std::time::Instant::now();count=0;}
                    count=count.saturating_add(1);
                    let verified=count<=60&&peer==pair.remote.device()?&&pair.check().is_ok()&&request.verify(&pair.remote,&pair.local,now_ms()?).is_ok();
                    let response=if verified{
                        // If an authenticated write fails, stop rather than risk
                        // acknowledging a divergent in-memory state after I/O error.
                        let receipt=pair.store.receive(&pair.key,&pair.local,request)?;
                        println!("DIRECT_COMMITTED {}",receipt.body.id);
                        Response::Committed(receipt)
                    }else{Response::Rejected};
                    let _=swarm.behaviour_mut().direct.send_response(channel,response);
                }
                _=>{}
            }
        }
    }
}
pub(crate) async fn send(
    dir: &Path,
    local: DirectGrant,
    remote: DirectGrant,
    ips: Vec<String>,
    route: &Path,
    text: Option<String>,
    retry: Option<Uuid>,
) -> Result<Uuid> {
    let mut pair = ContextPair::open(dir, local, remote)?;
    let message = match (text, retry) {
        (Some(text), None) => {
            let m = Message::create(&pair.key, &pair.local, &pair.remote, text)?;
            pair.store.queue(m.clone())?;
            m
        }
        (None, Some(id)) => pair
            .store
            .outgoing(pair.local.device()?, id, pair.remote.device()?)?,
        _ => bail!("Supply exactly one new text or retry ID"),
    };
    message.verify(&pair.local, &pair.remote, now_ms()?)?;
    println!("DIRECT_OPERATION {}", message.body.id);
    let scope = scope(&ips)?;
    let route: Route = serde_json::from_slice(&social::read_bounded(route, MAX_ROUTE)?)?;
    let address = route.verify(&pair.remote, &scope)?;
    let target = pair.remote.device()?;
    let mut swarm = swarm(&pair, &scope, false)?;
    swarm.dial(address)?;
    let receipt = tokio::time::timeout(Duration::from_secs(20), async {
        let mut sent = None;
        loop {
            match swarm.select_next_some().await {
                SwarmEvent::ConnectionEstablished { peer_id, .. }
                    if peer_id == target && sent.is_none() =>
                {
                    pair.check()?;
                    sent = Some(
                        swarm
                            .behaviour_mut()
                            .direct
                            .send_request(&target, message.clone()),
                    );
                }
                SwarmEvent::OutgoingConnectionError { error, .. } => {
                    bail!("Direct connection failed: {error}")
                }
                SwarmEvent::Behaviour(BehaviourEvent::Direct(
                    request_response::Event::Message {
                        peer,
                        message:
                            request_response::Message::Response {
                                request_id,
                                response,
                            },
                        ..
                    },
                )) if peer == target && sent == Some(request_id) => match response {
                    Response::Committed(r) => return Ok(r),
                    Response::Rejected => bail!("Remote device rejected message"),
                },
                SwarmEvent::Behaviour(BehaviourEvent::Direct(
                    request_response::Event::OutboundFailure {
                        peer,
                        request_id,
                        error,
                        ..
                    },
                )) if peer == target && sent == Some(request_id) => {
                    bail!("Direct request failed: {error}")
                }
                _ => {}
            }
        }
    })
    .await
    .context("Direct send deadline; retry same operation ID")??;
    pair.check()?;
    receipt.verify(&pair.remote, &message)?;
    pair.store.acknowledge(&message, receipt)?;
    println!("DIRECT_DELIVERED {}", message.body.id);
    Ok(message.body.id)
}
#[derive(Clone, Debug, Serialize)]
pub struct HistoryEntry {
    pub id: Uuid,
    pub account: String,
    pub device: String,
    pub outgoing: bool,
    pub text: String,
    pub issued: u64,
    pub state: String,
}
pub(crate) fn history(dir: &Path, friend: PeerId) -> Result<Vec<HistoryEntry>> {
    ensure!(
        device::status(dir)?.state == "authorized",
        "Current local authorization required"
    );
    let store = Store::open(dir)?;
    history_rows(&store, Some(friend))
}
fn history_rows(store: &Store, friend: Option<PeerId>) -> Result<Vec<HistoryEntry>> {
    let now = now_ms()?;
    let mut rows = Vec::new();
    for e in store.data.entries.values() {
        let b = &e.message.body;
        let (account, device) = if e.outgoing {
            (&b.to_account, &b.to_device)
        } else {
            (&b.from_account, &b.from_device)
        };
        if friend.is_some_and(|p| account != &p.to_string()) {
            continue;
        }
        rows.push(HistoryEntry {
            id: b.id,
            account: account.clone(),
            device: device.clone(),
            outgoing: e.outgoing,
            text: b.text.clone(),
            issued: b.issued,
            state: e.state(now).into(),
        });
    }
    rows.sort_by_key(|r| (r.issued, r.id));
    Ok(rows)
}
pub(crate) fn update_remote(dir: &Path, account: PeerId, registry: &str) -> Result<()> {
    let mut store = Store::open(dir)?;
    store.observe(account, registry, true)
}

// Persistent, multi-peer full-duplex workspace. The legacy single-operation
// commands remain compatible on the wire and share this encrypted store.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedPeer {
    local: DirectGrant,
    remote: DirectGrant,
    route: Option<Route>,
    #[serde(default)]
    mailbox: Option<Contact>,
}
impl SavedPeer {
    fn check(&self, store: &Store) -> Result<()> {
        self.local.current_local(&store.dir)?;
        self.remote.verify(now_ms()?)?;
        ensure!(
            self.local.friend()? == self.remote.account()?
                && self.remote.friend()? == self.local.account()?
                && self.local.device()? != self.remote.device()?,
            "Invalid reciprocal authorization"
        );
        store.check_floor(&self.remote)
    }
}
#[derive(Clone, Debug, Serialize)]
pub struct PeerView {
    pub account: String,
    pub device: String,
    pub state: String,
    pub route: Option<String>,
    pub expires: u64,
    pub mailbox: bool,
}
#[derive(Clone, Debug, Serialize)]
pub struct WorkspaceView {
    pub account: String,
    pub device: String,
    pub address: Option<String>,
    pub peers: Vec<PeerView>,
    pub messages: Vec<HistoryEntry>,
    pub account_targets: BTreeMap<String, Vec<String>>,
    pub account_messages: Vec<AccountMessageView>,
    pub local_mailbox: bool,
    pub synchronized_rows: usize,
    pub synced_devices: usize,
    pub legacy_contacts: BTreeMap<String, String>,
    pub pending_offers: Vec<String>,
}
#[derive(Clone, Debug, Serialize)]
pub struct AccountMessageView {
    pub id: Uuid,
    pub account: String,
    pub sender_device: String,
    pub outgoing: bool,
    pub text: String,
    pub issued: u64,
    pub state: String,
    pub delivered: usize,
    pub total: usize,
    pub stored: usize,
    pub synchronized: bool,
    pub reported_delivered: usize,
    pub legacy: bool,
    pub devices: Vec<DeliveryView>,
}
#[derive(Clone, Debug, Serialize)]
pub struct DeliveryView {
    pub device: String,
    pub state: String,
}
fn account_history(store: &Store) -> Result<Vec<AccountMessageView>> {
    let now = now_ms()?;
    let mut groups: BTreeMap<(String, Uuid, String, bool), AccountMessageView> = BTreeMap::new();
    for e in store.data.entries.values() {
        let b = &e.message.body;
        let (account, device) = if e.outgoing {
            (&b.to_account, &b.to_device)
        } else {
            (&b.from_account, &b.from_device)
        };
        let index = (b.from_device.clone(), b.id, account.clone(), e.outgoing);
        let m = groups.entry(index).or_insert_with(|| AccountMessageView {
            id: b.id,
            account: account.clone(),
            sender_device: b.from_device.clone(),
            outgoing: e.outgoing,
            text: b.text.clone(),
            issued: b.issued,
            state: String::new(),
            delivered: 0,
            total: 0,
            stored: 0,
            synchronized: false,
            reported_delivered: 0,
            legacy: false,
            devices: vec![],
        });
        ensure!(
            m.text == b.text && m.issued == b.issued,
            "Conflicting logical message content"
        );
        let state = e.state(now);
        m.total += 1;
        if e.delivered() {
            m.delivered += 1;
        }
        if e.stored(now) {
            m.stored += 1;
        }
        m.devices.push(DeliveryView {
            device: device.clone(),
            state: state.into(),
        });
    }
    for (index, e) in &store.data.synced {
        if store.data.entries.contains_key(index) {
            continue;
        }
        let b = &e.message.body;
        let (account, device) = if e.outgoing {
            (&b.to_account, &b.to_device)
        } else {
            (&b.from_account, &b.from_device)
        };
        let index = (b.from_device.clone(), b.id, account.clone(), e.outgoing);
        let m = groups.entry(index).or_insert_with(|| AccountMessageView {
            id: b.id,
            account: account.clone(),
            sender_device: b.from_device.clone(),
            outgoing: e.outgoing,
            text: b.text.clone(),
            issued: b.issued,
            state: String::new(),
            delivered: 0,
            total: 0,
            stored: 0,
            synchronized: true,
            reported_delivered: 0,
            legacy: false,
            devices: vec![],
        });
        ensure!(
            m.text == b.text && m.issued == b.issued,
            "Conflicting logical history"
        );
        // Multiple receiving siblings hold copies of one incoming logical
        // message. Do not inflate the existing local recipient count.
        if !e.outgoing && m.total > 0 {
            continue;
        }
        m.synchronized = true;
        m.total += 1;
        if e.receipt.is_some() {
            m.delivered += 1;
        } else if e.reported_delivery {
            m.reported_delivered += 1;
        }
        m.devices.push(DeliveryView {
            device: device.clone(),
            state: if !e.outgoing {
                "received"
            } else if e.receipt.is_some() {
                "delivered"
            } else if e.reported_delivery {
                "reported_delivered"
            } else {
                "synced_pending"
            }
            .into(),
        });
    }
    let mut rows = groups.into_values().collect::<Vec<_>>();
    for m in &mut rows {
        m.state = if !m.outgoing {
            "received"
        } else if m.delivered == m.total {
            "delivered_all"
        } else if m.synchronized {
            if m.delivered + m.reported_delivered == m.total {
                "synced_reported_delivered"
            } else {
                "synced_history"
            }
        } else if m
            .devices
            .iter()
            .all(|d| d.state == "expired" || d.state == "delivered")
        {
            "expired"
        } else if m.delivered > 0 {
            "delivered_partial"
        } else if m.stored == m.total {
            "stored_all"
        } else if m.stored > 0 {
            "stored_partial"
        } else if m.devices.iter().any(|d| d.state == "pending_direct_only") {
            "pending_direct_only"
        } else {
            "pending"
        }
        .into();
    }
    if let Some(archive) = &store.data.legacy {
        for row in &archive.body.messages {
            rows.push(AccountMessageView {
                id: row.id,
                account: row.peer.clone(),
                sender_device: archive.body.account.clone(),
                outgoing: row.outgoing,
                text: row.text.clone(),
                issued: row.issued,
                state: "legacy_archive".into(),
                delivered: 0,
                total: 0,
                stored: 0,
                synchronized: true,
                reported_delivered: 0,
                legacy: true,
                devices: vec![],
            });
        }
    }
    rows.sort_by_key(|m| (m.issued, m.id));
    Ok(rows)
}
impl WorkspaceView {
    pub fn json(&self) -> Result<String> {
        Ok(serde_json::to_string(self)?)
    }
}
fn view(
    store: &Store,
    key: &Keypair,
    account: PeerId,
    listen: Option<&Multiaddr>,
    scope: &LabScope,
    connected: impl Fn(PeerId) -> bool,
    discovery: bool,
) -> Result<WorkspaceView> {
    ensure!(
        device::status(&store.dir)?.state == "authorized",
        "Local device authorization expired or revoked"
    );
    let mut peers = Vec::new();
    for p in store.data.peers.values() {
        let target = p.remote.device()?;
        let valid = p.check(store).is_ok();
        let route = if valid {
            listen
                .map(|addr| {
                    Route::create(
                        key,
                        &p.local,
                        addr.clone().with(Protocol::P2p(key.public().to_peer_id())),
                        scope,
                    )
                    .and_then(|r| Ok(serde_json::to_string(&r)?))
                })
                .transpose()?
        } else {
            None
        };
        peers.push(PeerView {
            account: p.remote.account()?.to_string(),
            device: target.to_string(),
            state: if !valid {
                "authorization_required"
            } else if connected(target) {
                "connected"
            } else if p
                .route
                .as_ref()
                .is_some_and(|r| r.verify(&p.remote, scope).is_ok())
            {
                "available"
            } else {
                if discovery {
                    "discovering"
                } else {
                    "route_required"
                }
            }
            .into(),
            route,
            expires: p.local.expires().min(p.remote.expires()),
            mailbox: valid
                && p.mailbox.as_ref().is_some_and(|c| {
                    c.verify(target, scope, now_ms().unwrap_or(u64::MAX))
                        .is_ok()
                }),
        });
    }
    Ok(WorkspaceView {
        account: account.to_string(),
        device: key.public().to_peer_id().to_string(),
        address: listen.map(ToString::to_string),
        peers,
        messages: history_rows(store, None)?,
        account_targets: store.data.account_targets.clone(),
        account_messages: account_history(store)?,
        legacy_contacts: store
            .data
            .legacy
            .as_ref()
            .map(|a| {
                a.body
                    .contacts
                    .iter()
                    .map(|c| {
                        (
                            c.peer.clone(),
                            c.display_name
                                .clone()
                                .or(c.username.clone())
                                .unwrap_or_else(|| c.peer.clone()),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default(),
        pending_offers: store
            .data
            .own_offers
            .keys()
            .filter(|a| !store.data.account_targets.contains_key(*a))
            .cloned()
            .collect(),
        synchronized_rows: store.data.synced.len(),
        synced_devices: store.data.cursors.values().filter(|c| c.complete).count(),
        local_mailbox: store.data.local_mailbox.as_ref().is_some_and(|c| {
            c.verify(
                key.public().to_peer_id(),
                scope,
                now_ms().unwrap_or(u64::MAX),
            )
            .is_ok()
        }),
    })
}
pub fn issue_grant(root: &Path, device: &str, friend: &str, ips: Vec<String>) -> Result<String> {
    device::issue_direct_grant(root, device.parse()?, friend.parse()?, ips)?.text()
}
pub fn write_grant(path: &Path, record: &str) -> Result<()> {
    DirectGrant::parse(record)?.verify(now_ms()?)?;
    device::write_direct_record(path, record)
}
pub fn configure(
    dir: &Path,
    local_path: &Path,
    remote_path: &Path,
    route_path: Option<&Path>,
    ips: Vec<String>,
) -> Result<String> {
    let _lock = crate::registration::lock_profile(dir)?;
    let local = read_grant(local_path)?;
    let remote = read_grant(remote_path)?;
    let scope = scope(&ips)?;
    remote.verify(now_ms()?)?;
    ensure!(
        local.friend()? == remote.account()?
            && remote.friend()? == local.account()?
            && local.device()? != remote.device()?,
        "Reciprocal root-authorized friendship required"
    );
    let route = route_path
        .map(|path| -> Result<Route> {
            let r: Route = serde_json::from_slice(&social::read_bounded(path, MAX_ROUTE)?)?;
            r.verify(&remote, &scope)?;
            Ok(r)
        })
        .transpose()?;
    local.check_local(dir)?;
    let mut store = Store::open(dir)?;
    let target = remote.device()?.to_string();
    let name = remote.account()?.to_string();
    let registry = device::advance_remote_registry(
        remote.account()?,
        store.data.registries.get(&name).map(String::as_str),
        remote.registry(),
    )?;
    let mut next = store.data.clone();
    next.registries.insert(name.clone(), registry);
    let route = route.or_else(|| {
        next.peers
            .get(&target)
            .and_then(|p| p.route.clone())
            .filter(|r| r.verify(&remote, &scope).is_ok())
    });
    next.account_targets.remove(&name);
    next.bundles.remove(&name);
    next.own_offers.remove(&name);
    next.sync_denied.insert(name.clone());
    if let Some(old) = next.peers.get(&target) {
        ensure!(
            old.remote.account()? == remote.account()?,
            "Device already belongs to another configured account"
        );
    }
    let mailbox = next.peers.get(&target).and_then(|p| p.mailbox.clone());
    next.peers.insert(
        target.clone(),
        SavedPeer {
            local,
            remote,
            route,
            mailbox,
        },
    );
    store.commit(next)?;
    Ok(target)
}
fn read_bundle(path: &Path) -> Result<device::AccountBundle> {
    device::AccountBundle::parse(&String::from_utf8(social::read_bounded(
        path,
        device::MAX_ACCOUNT_BUNDLE,
    )?)?)
}
fn configure_bundle_data(
    store: &Store,
    next: &mut Data,
    pair: &BundlePair,
    scope: &LabScope,
    manual: bool,
) -> Result<String> {
    let (key, account) = device::link_device_key(&store.dir)?;
    let local_device = key.public().to_peer_id();
    let own = &pair.own;
    let remote = &pair.remote;
    let friend = remote.account()?;
    ensure!(
        own.account()? == account && own.friend()? == friend && remote.friend()? == account,
        "Reciprocal account bundles required"
    );
    let local = own
        .grants()?
        .into_iter()
        .find(|g| g.device().ok() == Some(local_device))
        .context("This device not included in local bundle")?;
    let remote_grants = remote.grants()?;
    let target = friend.to_string();
    let registry = device::advance_remote_registry(
        friend,
        next.registries.get(&target).map(String::as_str),
        remote.registry(),
    )?;
    if !manual {
        local.current_local(&store.dir)?;
    }
    let old = next.peers.clone();
    next.peers
        .retain(|_, p| p.remote.account().ok() != Some(friend));
    let mut targets = Vec::new();
    for grant in remote_grants {
        let peer = grant.device()?.to_string();
        ensure!(
            grant.device()? != local_device && !next.peers.contains_key(&peer),
            "Device already belongs to another configured account"
        );
        let route = old
            .get(&peer)
            .and_then(|p| p.route.clone())
            .filter(|r| r.verify(&grant, scope).is_ok());
        targets.push(peer.clone());
        next.peers.insert(
            peer.clone(),
            SavedPeer {
                local: local.clone(),
                remote: grant,
                route,
                mailbox: old.get(&peer).and_then(|p| p.mailbox.clone()),
            },
        );
    }
    targets.sort();
    ensure!(
        next.peers.len() <= 16,
        "Workspace supports at most 16 configured friend devices"
    );
    if manual {
        local.check_local(&store.dir)?;
    }
    next.registries.insert(target.clone(), registry);
    next.account_targets.insert(target.clone(), targets);
    next.bundles.insert(target.clone(), pair.clone());
    next.own_offers.insert(target.clone(), pair.own.clone());
    if manual {
        next.sync_denied.remove(&target);
    }
    Ok(target)
}
pub fn configure_account(
    dir: &Path,
    own_path: &Path,
    remote_path: &Path,
    ips: Vec<String>,
) -> Result<String> {
    let _lock = crate::registration::lock_profile(dir)?;
    let pair = BundlePair {
        own: read_bundle(own_path)?,
        remote: read_bundle(remote_path)?,
    };
    let mut store = Store::open(dir)?;
    let mut next = store.data.clone();
    let target = configure_bundle_data(&store, &mut next, &pair, &scope(&ips)?, true)?;
    store.commit(next)?;
    Ok(target)
}
// Only already-pinned accounts may be refreshed by directory data.
fn apply_discovered_registry(store: &mut Store, account: PeerId, raw: &str) -> Result<bool> {
    let meta = device::registry_meta(raw)?;
    ensure!(meta.account == account, "Directory account mismatch");
    let (_, own) = device::link_device_key(&store.dir)?;
    if account == own {
        let status = device::status(&store.dir)?;
        if meta.sequence < status.sequence {
            return Ok(false);
        }
        let info = device::import_registry(&store.dir, &meta.canonical)?;
        return Ok(info.sequence > status.sequence);
    }
    if let Some(prior) = store.data.registries.get(&account.to_string()) {
        let previous = device::registry_sequence(account, prior)?;
        if meta.sequence < previous {
            return Ok(false);
        }
        store.observe(account, &meta.canonical, true)?;
        Ok(meta.sequence > previous)
    } else {
        store.own_offer(account)?;
        store.observe(account, &meta.canonical, false)?;
        Ok(true)
    }
}
pub async fn sync_registry(
    dir: &Path,
    target: Option<String>,
    ips: Vec<String>,
    bootstrap: Vec<String>,
) -> Result<bool> {
    let _lock = crate::registration::lock_profile(dir)?;
    let (key, own) = device::link_device_key(dir)?;
    let account = target.map(|s| s.parse()).transpose()?.unwrap_or(own);
    let mut store = Store::open(dir)?;
    ensure!(
        account == own
            || store.data.registries.contains_key(&account.to_string())
            || store.data.own_offers.contains_key(&account.to_string()),
        "Remote account not pinned"
    );
    let seeds = bootstrap
        .iter()
        .map(|s| s.parse())
        .collect::<Result<Vec<Multiaddr>, _>>()?;
    let ips = ips
        .iter()
        .map(|s| s.parse())
        .collect::<Result<Vec<Ipv4Addr>, _>>()?;
    let raw = crate::discovery::lookup_registry(key, account, seeds, ips).await?;
    apply_discovered_registry(&mut store, account, &raw)
}
pub fn export_mailbox(dir: &Path, ips: Vec<String>, addresses: Vec<String>) -> Result<String> {
    let _lock = crate::registration::lock_profile(dir)?;
    let (key, _) = device::link_device_key(dir)?;
    let status = device::status(dir)?;
    ensure!(
        status.state == "authorized",
        "Current authorization required"
    );
    let mut store = Store::open(dir)?;
    let mut senders = Vec::new();
    for p in store.data.peers.values() {
        if p.check(&store).is_ok() {
            senders.push(p.remote.device()?);
        }
    }
    ensure!(
        !senders.is_empty(),
        "Configure an authorized friend device first"
    );
    let now = now_ms()?;
    let ttl = status
        .expires_ms
        .checked_sub(now)
        .context("Authorization expired")?;
    let scope = scope(&ips)?;
    let secret = offline_crypto::load_secret(&dir.join("encryption.key"))?;
    let contact = Contact::create(
        &key,
        &secret,
        addresses
            .iter()
            .map(|s| s.parse())
            .collect::<Result<Vec<_>, _>>()?,
        senders,
        &scope,
        now,
        ttl,
    )?;
    let mut next = store.data.clone();
    next.local_mailbox = Some(contact.clone());
    store.commit(next)?;
    Ok(serde_json::to_string(&contact)?)
}
pub fn write_mailbox(path: &Path, record: &str) -> Result<()> {
    ensure!(
        record.len() <= offline_crypto::MAX_CONTACT,
        "Mailbox descriptor too large"
    );
    device::write_record(path, record)
}
pub fn import_mailbox(dir: &Path, path: &Path, ips: Vec<String>) -> Result<String> {
    let _lock = crate::registration::lock_profile(dir)?;
    let (key, _) = device::link_device_key(dir)?;
    let mut store = Store::open(dir)?;
    let contact: Contact =
        serde_json::from_slice(&social::read_bounded(path, offline_crypto::MAX_CONTACT)?)?;
    let peer = contact.owner()?;
    let verified = contact.verify(peer, &scope(&ips)?, now_ms()?)?;
    ensure!(
        verified.senders.contains(&key.public().to_peer_id()),
        "Recipient mailbox does not authorize this device"
    );
    let mut next = store.data.clone();
    let p = next
        .peers
        .get_mut(&peer.to_string())
        .context("Configure reciprocal device grants first")?;
    p.check(&store)?;
    if let Some(old) = &p.mailbox {
        ensure!(
            contact.issued() > old.issued()
                || (contact.issued() == old.issued()
                    && serde_json::to_vec(&contact)? == serde_json::to_vec(old)?),
            "Stale or conflicting mailbox descriptor"
        );
    }
    p.mailbox = Some(contact);
    store.commit(next)?;
    Ok(peer.to_string())
}
pub fn import_own_offer(dir: &Path, path: &Path, ips: Vec<String>) -> Result<String> {
    let _lock = crate::registration::lock_profile(dir)?;
    let bundle = read_bundle(path)?;
    let mut store = Store::open(dir)?;
    let mut next = store.data.clone();
    let target = store.install_offer(&mut next, &bundle, true)?;
    if let Some(old) = next.bundles.get(&target).cloned() {
        let pair = BundlePair {
            own: bundle.clone(),
            remote: old.remote,
        };
        let mut trial = next.clone();
        if configure_bundle_data(&store, &mut trial, &pair, &scope(&ips)?, false).is_ok() {
            next = trial;
        }
    }
    store.commit(next)?;
    Ok(target)
}
#[derive(Serialize)]
pub struct MigrationResult {
    pub account: String,
    pub device: String,
    pub contacts: usize,
    pub archived_messages: usize,
    pub offers: usize,
}
pub fn migrate_root(
    root: &Path,
    dir: &Path,
    label: &str,
    password: &str,
    ips: Vec<String>,
    history: bool,
) -> Result<MigrationResult> {
    let _lock = crate::registration::lock_profile(root)?;
    let key = device::link_root_key(root)?;
    let account = key.public().to_peer_id();
    let client = crate::client::Client::open(root.to_owned(), ips.clone())?;
    let archive = history
        .then(|| LegacyArchive::create(root, &key, ips.clone()))
        .transpose()?;
    let contacts = client.conversations()?;
    let req = device::create_request(dir, &account.to_string(), label, password)?;
    let info = device::inspect_request(&req, &account.to_string())?;
    let registry = device::authorize(root, &req, &info.fingerprint)?;
    device::import_registry(dir, &registry)?;
    let mut store = Store::open(dir)?;
    let mut next = store.data.clone();
    next.legacy = archive;
    for contact in contacts.iter().filter(|c| c.can_send).take(16) {
        if let Ok(bundle) = device::issue_account_bundle(root, contact.peer.parse()?, ips.clone()) {
            store.install_offer(&mut next, &bundle, true)?;
        }
    }
    let result = MigrationResult {
        account: account.to_string(),
        device: info.device,
        contacts: contacts.len(),
        archived_messages: next.legacy.as_ref().map_or(0, |a| a.body.messages.len()),
        offers: next.own_offers.len(),
    };
    store.commit(next)?;
    vault::lock(dir)?;
    Ok(result)
}
pub fn account_messages(dir: &Path, friend: &str) -> Result<Vec<AccountMessageView>> {
    let _lock = crate::registration::lock_profile(dir)?;
    ensure!(
        device::status(dir)?.state == "authorized",
        "Current local authorization required"
    );
    let friend: PeerId = friend.parse()?;
    Ok(account_history(&Store::open(dir)?)?
        .into_iter()
        .filter(|m| m.account == friend.to_string())
        .collect())
}
fn apply_route(store: &mut Store, path: &Path, scope: &LabScope) -> Result<String> {
    let route: Route = serde_json::from_slice(&social::read_bounded(path, MAX_ROUTE)?)?;
    let target = route.body.device.clone();
    let mut next = store.data.clone();
    let p = next
        .peers
        .get_mut(&target)
        .context("Import reciprocal grants first")?;
    p.check(store)?;
    route.verify(&p.remote, scope)?;
    if let Some(old) = &p.route {
        ensure!(route.body.issued >= old.body.issued, "Route time rollback");
    }
    p.route = Some(route);
    store.commit(next)?;
    Ok(target)
}
pub fn configure_route(dir: &Path, path: &Path, ips: Vec<String>) -> Result<String> {
    let _lock = crate::registration::lock_profile(dir)?;
    apply_route(&mut Store::open(dir)?, path, &scope(&ips)?)
}
pub fn workspace(dir: &Path, ips: Vec<String>) -> Result<WorkspaceView> {
    let _lock = crate::registration::lock_profile(dir)?;
    let (key, account) = device::link_device_key(dir)?;
    view(
        &Store::open(dir)?,
        &key,
        account,
        None,
        &scope(&ips)?,
        |_| false,
        false,
    )
}
pub fn forget_peer(dir: &Path, target: &str) -> Result<()> {
    let _lock = crate::registration::lock_profile(dir)?;
    let mut store = Store::open(dir)?;
    let mut next = store.data.clone();
    let old = next
        .peers
        .remove(&target.parse::<PeerId>()?.to_string())
        .context("Unknown configured peer")?;
    next.account_targets
        .remove(&old.remote.account()?.to_string());
    // Preserve registry floors, immutable messages and receipts, not its route.
    store.commit(next)
}
enum Action {
    Queue {
        target: String,
        text: String,
        account: bool,
        reply: tokio::sync::oneshot::Sender<Result<Uuid>>,
    },
    View(tokio::sync::oneshot::Sender<Result<WorkspaceView>>),
    Route {
        path: PathBuf,
        reply: tokio::sync::oneshot::Sender<Result<String>>,
    },
    Stop,
}
pub struct WorkspaceRuntime {
    commands: tokio::sync::mpsc::Sender<Action>,
    worker: Option<tokio::task::JoinHandle<Result<()>>>,
}
impl WorkspaceRuntime {
    pub fn start(
        dir: PathBuf,
        ips: Vec<String>,
        listen: &str,
        bootstrap: Vec<String>,
        registry_discovery: bool,
    ) -> Result<Self> {
        Self::start_with_sync(dir, ips, listen, bootstrap, registry_discovery, false)
    }
    pub fn start_with_sync(
        dir: PathBuf,
        ips: Vec<String>,
        listen: &str,
        bootstrap: Vec<String>,
        registry_discovery: bool,
        account_sync: bool,
    ) -> Result<Self> {
        let lock = crate::registration::lock_profile(&dir)?;
        let (key, account) = device::link_device_key(&dir)?;
        ensure!(
            device::status(&dir)?.state == "authorized",
            "Import a current signed authorization first"
        );
        let store = Store::open(&dir)?;
        ensure!(
            account_sync || !store.data.peers.is_empty(),
            "Configure a friend device first or enable account synchronization"
        );
        let mut peers = store
            .data
            .peers
            .values()
            .map(|p| p.remote.device())
            .collect::<Result<Vec<_>>>()?;
        if account_sync {
            peers.extend(device::sibling_devices(&dir)?);
            peers.sort();
            peers.dedup();
        }
        let scope = scope(&ips)?;
        let seeds = bootstrap
            .into_iter()
            .map(|s| s.parse::<Multiaddr>())
            .collect::<Result<Vec<_>, _>>()?;
        if !seeds.is_empty() {
            crate::discovery::validate_bootstraps(&scope, key.public().to_peer_id(), &seeds)?;
        }
        ensure!(
            !(registry_discovery || account_sync) || !seeds.is_empty(),
            "Registry/account synchronization requires bootstrap nodes"
        );
        let network = DiscoveryOptions {
            seeds,
            registry_discovery: registry_discovery || account_sync,
            account_sync,
            ips: ips
                .iter()
                .map(|s| s.parse::<Ipv4Addr>())
                .collect::<Result<Vec<_>, _>>()?,
        };
        let address: Multiaddr = listen.parse()?;
        ensure!(
            scope.permits(&address, true),
            "Listen outside approved private scope"
        );
        let mut swarm = build_swarm(
            &key,
            key.public().to_peer_id(),
            &scope,
            &peers,
            request_response::ProtocolSupport::Full,
        )?;
        swarm.listen_on(address)?;
        let (commands, rx) = tokio::sync::mpsc::channel(32);
        let worker = tokio::spawn(async move {
            let _lock = lock;
            let outcome = workspace_loop(store, key, account, scope, swarm, rx, network).await;
            let _ = vault::lock(&dir);
            outcome
        });
        Ok(Self {
            commands,
            worker: Some(worker),
        })
    }
    pub fn finished(&self) -> bool {
        self.worker.as_ref().is_none_or(|t| t.is_finished())
    }
    pub async fn snapshot(&self) -> Result<WorkspaceView> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::time::timeout(Duration::from_secs(10), async {
            self.commands
                .send(Action::View(tx))
                .await
                .context("Device workspace stopped")?;
            rx.await.context("Device workspace stopped")?
        })
        .await
        .context("Workspace view deadline")?
    }
    pub async fn queue(&self, target: String, text: String) -> Result<Uuid> {
        self.queue_target(target, text, false).await
    }
    pub async fn queue_account(&self, target: String, text: String) -> Result<Uuid> {
        self.queue_target(target, text, true).await
    }
    async fn queue_target(&self, target: String, text: String, account: bool) -> Result<Uuid> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::time::timeout(Duration::from_secs(10), async {
            self.commands
                .send(Action::Queue {
                    target,
                    text,
                    account,
                    reply: tx,
                })
                .await
                .context("Device workspace stopped")?;
            rx.await.context("Device workspace stopped")?
        })
        .await
        .context("Queue result uncertain; inspect local history before retrying")?
    }
    pub async fn update_route(&self, path: PathBuf) -> Result<String> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::time::timeout(Duration::from_secs(10), async {
            self.commands
                .send(Action::Route { path, reply: tx })
                .await
                .context("Device workspace stopped")?;
            rx.await.context("Device workspace stopped")?
        })
        .await
        .context("Route update deadline")?
    }
    pub async fn request_stop(&self) -> Result<()> {
        tokio::time::timeout(Duration::from_secs(10), async {
            let _ = self.commands.send(Action::Stop).await;
            while !self.finished() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .context("Device workspace stop deadline")?;
        Ok(())
    }
    pub async fn stop(mut self) -> Result<()> {
        let _ = self.commands.send(Action::Stop).await;
        if let Some(task) = self.worker.take() {
            task.await.context("Workspace worker terminated")??;
        }
        Ok(())
    }
}
impl Drop for WorkspaceRuntime {
    fn drop(&mut self) {
        if let Some(task) = self.worker.take() {
            task.abort();
        }
    }
}
struct DiscoveryOptions {
    seeds: Vec<Multiaddr>,
    registry_discovery: bool,
    account_sync: bool,
    ips: Vec<Ipv4Addr>,
}
enum LookupResult {
    Published,
    Found(PeerId, Option<Multiaddr>),
    Registry(PeerId, Option<String>),
}
enum MailResult {
    Push {
        index: String,
        packet: Box<Packet>,
        result: Result<(Vec<String>, Option<delivery_receipt::Receipt>)>,
    },
    Fetch {
        address: Multiaddr,
        result: Result<Vec<Packet>>,
    },
    Ack,
}
async fn workspace_loop(
    mut store: Store,
    key: Keypair,
    account: PeerId,
    scope: LabScope,
    mut swarm: Swarm<Behaviour>,
    mut rx: tokio::sync::mpsc::Receiver<Action>,
    network: DiscoveryOptions,
) -> Result<()> {
    let mut bound = None;
    let mut tick = tokio::time::interval(Duration::from_secs(3));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let startup = tokio::time::sleep(Duration::from_secs(10));
    tokio::pin!(startup);
    let mut inflight: HashMap<PeerId, (request_response::OutboundRequestId, Message)> =
        HashMap::new();
    let mut rates: HashMap<PeerId, (std::time::Instant, u32)> = HashMap::new();
    let mut lookups = tokio::task::JoinSet::new();
    let mut hints: HashMap<PeerId, (Multiaddr, std::time::Instant)> = HashMap::new();
    let mut lookup_after: HashMap<PeerId, std::time::Instant> = HashMap::new();
    let mut looking = std::collections::HashSet::new();
    let mut publish_after = std::time::Instant::now();
    let mut publishing = false;
    let mut registry_polling = false;
    let mut registry_after = std::time::Instant::now();
    let mut registry_index = 0usize;
    let mut mail_tasks = tokio::task::JoinSet::new();
    let mut mail_push = false;
    let mut mail_fetch = false;
    let mut mail_index = 0usize;
    let mut mail_due: HashMap<String, std::time::Instant> = HashMap::new();
    let mut allowed = store
        .data
        .peers
        .keys()
        .map(|p| p.parse::<PeerId>())
        .collect::<Result<std::collections::HashSet<_>, _>>()?;
    if network.account_sync {
        allowed.extend(device::sibling_devices(&store.dir)?);
    }
    let mut sync_inflight: HashMap<PeerId, (request_response::OutboundRequestId, SyncRequest)> =
        HashMap::new();
    let mut sync_due: HashMap<PeerId, std::time::Instant> = HashMap::new();
    let mut sync_rate: HashMap<PeerId, (std::time::Instant, u32)> = HashMap::new();
    let mut config_inflight: HashMap<PeerId, request_response::OutboundRequestId> = HashMap::new();
    let mut config_due: HashMap<PeerId, std::time::Instant> = HashMap::new();
    let mut config_rate: HashMap<PeerId, (std::time::Instant, u32)> = HashMap::new();

    loop {
        tokio::select! {
            _=&mut startup,if bound.is_none()=>bail!("Workspace listener startup timed out"),
            cmd=rx.recv()=>match cmd{
                None|Some(Action::Stop)=>return Ok(()),
                Some(Action::View(reply))=>{let _=reply.send(view(&store,&key,account,bound.as_ref(),&scope,|p|swarm.is_connected(&p),!network.seeds.is_empty()));},
                Some(Action::Route{path,reply})=>{
                    let result=apply_route(&mut store,&path,&scope);
                    if result.is_err(){store=Store::open(&store.dir)?;}
                    let _=reply.send(result);
                },

                Some(Action::Queue{target,text,account:fanout,reply})=>{
                    let prepared=(||->Result<Vec<Message>>{
                        let targets=if fanout{store.data.account_targets.get(&target).context("Import reciprocal account bundles first")?.clone()}else{vec![target.clone()]};
                        ensure!(!targets.is_empty()&&store.data.entries.len()+targets.len()<=MAX_ROWS,"Message store quota exceeded");
                        let id=Uuid::new_v4();let now=now_ms()?;
                        let mut messages=Vec::new();
                        for device in targets{
                            let p=store.data.peers.get(&device).context("Configured recipient missing")?;
                            p.check(&store)?;
                            ensure!(!fanout||p.remote.account()?.to_string()==target,"Account target mismatch");
                            messages.push(Message::create_for(&key,&p.local,&p.remote,text.clone(),id,now)?);
                        }
                        Ok(messages)
                    })();
                    match prepared{
                        Ok(messages)=>{
                            let id=messages[0].body.id;
                            if let Err(e)=store.queue_many(messages){let _=reply.send(Err(anyhow::anyhow!("Queue commit uncertain: {e}")));return Err(e);}
                            let _=reply.send(Ok(id));
                        }
                        Err(e)=>{let _=reply.send(Err(e));}
                    }
                }
            },
            completed=mail_tasks.join_next(),if !mail_tasks.is_empty()=>{
                match completed{
                    Some(Ok(MailResult::Push{index,packet,result}))=>{
                        mail_push=false;
                        if let Ok((stored,proof))=result{
                            if !stored.is_empty()||proof.is_some(){
                                // Expired envelopes cannot establish new delivery claims.
                                if packet.header().expires>now_ms()?{store.accept_mailbox_result(&index,&packet,stored,proof,&scope)?;}
                            }
                        }
                    }
                    Some(Ok(MailResult::Fetch{address,result}))=>{
                        mail_fetch=false;
                        let mut receipts=Vec::new();
                        if let Ok(packets)=result{
                            for packet in packets{
                                if let Some(proof)=store.receive_mailbox(&key,&scope,&packet)?{
                                    receipts.push((packet,proof));
                                }
                            }
                        }
                        if !receipts.is_empty(){
                            mail_fetch=true;
                            let key=key.clone();let scope=scope.clone();
                            mail_tasks.spawn(async move{
                                let _=tokio::time::timeout(Duration::from_secs(30),offline_net::device_mailbox_ack(key,scope,address,receipts)).await;
                                MailResult::Ack
                            });
                        }
                    }
                    Some(Ok(MailResult::Ack))=>mail_fetch=false,
                    Some(Err(_))=>bail!("Mailbox worker ended unexpectedly"),
                    None=>{}
                }
            },
            completed=lookups.join_next(),if !lookups.is_empty()=>{
                match completed{
                    Some(Ok(LookupResult::Published))=>publishing=false,
                    Some(Ok(LookupResult::Found(peer,address)))=>{
                        looking.remove(&peer);
                        if let Some(address)=address{hints.insert(peer,(address,std::time::Instant::now()+Duration::from_secs(5)));}
                    }
                    Some(Ok(LookupResult::Registry(target,raw)))=>{
                        registry_polling=false;
                        if let Some(raw)=raw{
                            // A verified higher sequence is authoritative. Any conflict
                            // or uncertain disk commit stops the workspace, fail closed.
                            apply_discovered_registry(&mut store,target,&raw)?;
                        }
                    }
                    Some(Err(_))=>bail!("Device discovery worker terminated unexpectedly"),
                    None=>{}
                }
            },
            _=tick.tick()=>{
                if device::status(&store.dir)?.state!="authorized"{bail!("Local device authorization expired or revoked");}
                let Some(listen)=bound.as_ref()else{continue;};
                let instant=std::time::Instant::now();
                hints.retain(|_,(_,until)|*until>instant);
                if network.registry_discovery&&!registry_polling&&instant>=registry_after{
                    let mut accounts=vec![account];
                    accounts.extend(store.data.registries.keys().chain(store.data.own_offers.keys()).map(|s|s.parse::<PeerId>()).collect::<Result<Vec<_>,_>>()?.into_iter().filter(|p|*p!=account));
                    accounts.sort();accounts.dedup();
                    let target=accounts[registry_index%accounts.len()];
                    registry_index=registry_index.wrapping_add(1);
                    registry_polling=true;registry_after=instant+Duration::from_secs(3);
                    let key=key.clone();let seeds=network.seeds.clone();let ips=network.ips.clone();
                    lookups.spawn(async move{let raw=crate::discovery::lookup_registry(key,target,seeds,ips).await.ok();LookupResult::Registry(target,raw)});
                }

                if !network.seeds.is_empty()&&!publishing&&instant>=publish_after{
                    publishing=true;publish_after=instant+Duration::from_secs(10);
                    let key=key.clone();let scope=scope.clone();let seeds=network.seeds.clone();
                    let routes=crate::route_record::RouteSet{direct:Some(listen.clone().with(Protocol::P2p(key.public().to_peer_id()))),relays:vec![]};
                    lookups.spawn(async move{let _=crate::discovery::publish_once(&key,&scope,&seeds,&routes).await;LookupResult::Published});
                }
                if network.account_sync{
                    let siblings=device::sibling_devices(&store.dir)?;
                    let mut desired=store.data.peers.keys().map(|s|s.parse::<PeerId>()).collect::<Result<std::collections::HashSet<_>,_>>()?;
                    desired.extend(siblings.iter().copied());
                    let mut offered=BTreeMap::<PeerId,PeerId>::new();
                    for friend in store.data.own_offers.keys(){
                        let f:PeerId=friend.parse()?;
                        if store.own_offer(f).is_err(){continue;}
                        if let Some(raw)=store.data.registries.get(friend){
                            if let Ok(devices)=device::registry_active_devices(f,raw){
                                for p in devices{
                                    if offered.len()<16&&p!=key.public().to_peer_id(){offered.insert(p,f);}
                                }
                            }
                        }
                    }
                    desired.extend(offered.keys().copied());
                    for p in desired.difference(&allowed){swarm.behaviour_mut().access.allow_peer(*p);}
                    for p in allowed.difference(&desired){swarm.behaviour_mut().access.disallow_peer(*p);}
                    allowed=desired;
                    for peer in siblings{
                        if sync_inflight.contains_key(&peer)||sync_inflight.len()>=2||sync_due.get(&peer).is_some_and(|x|instant<*x){continue;}
                        if !swarm.is_connected(&peer)&&!hints.contains_key(&peer){
                            if !looking.contains(&peer)&&looking.len()<2&&lookup_after.get(&peer).is_none_or(|at|instant>=*at){
                                looking.insert(peer);lookup_after.insert(peer,instant+Duration::from_secs(10));
                                let key=key.clone();let seeds=network.seeds.clone();let ips=network.ips.clone();
                                lookups.spawn(async move{let address=crate::discovery::lookup_routes(key,peer,seeds,ips).await.ok().and_then(|r|r.direct);LookupResult::Found(peer,address)});
                            }
                            continue;
                        }
                        let addresses=hints.remove(&peer).map(|(a,_)|vec![a]).unwrap_or_default();
                        let cursor=store.data.cursors.get(&peer.to_string()).cloned().unwrap_or_default();
                        let req=SyncRequest{registry:device::sibling_registry(&store.dir)?,revision:cursor.revision,after:cursor.after,complete:cursor.complete};
                        let id=swarm.behaviour_mut().sync.send_request_with_addresses(&peer,req.clone(),addresses);
                        sync_inflight.insert(peer,(id,req));sync_due.insert(peer,instant+Duration::from_secs(6));
                    }
                    for (peer,friend) in offered{
                        if config_inflight.contains_key(&peer)||config_inflight.len()>=2||config_due.get(&peer).is_some_and(|x|instant<*x){continue;}
                        if !swarm.is_connected(&peer)&&!hints.contains_key(&peer){
                            if !looking.contains(&peer)&&looking.len()<2&&lookup_after.get(&peer).is_none_or(|at|instant>=*at){
                                looking.insert(peer);lookup_after.insert(peer,instant+Duration::from_secs(10));
                                let key=key.clone();let seeds=network.seeds.clone();let ips=network.ips.clone();
                                lookups.spawn(async move{let a=crate::discovery::lookup_routes(key,peer,seeds,ips).await.ok().and_then(|r|r.direct);LookupResult::Found(peer,a)});
                            }
                            continue;
                        }
                        let Ok(offer)=store.friend_offer(friend)else{continue;};
                        let addresses=hints.remove(&peer).map(|(a,_)|vec![a]).unwrap_or_default();
                        let id=swarm.behaviour_mut().friend_config.send_request_with_addresses(&peer,offer,addresses);
                        config_inflight.insert(peer,id);config_due.insert(peer,instant+Duration::from_secs(15));
                    }
                }
                // Optional independent-device mailboxes use the existing
                // opaque HPKE store-and-forward protocol. Fetch and send
                // have separate bounded workers; all disk writes stay here.
                if !mail_fetch{
                    if let Some(contact)=store.data.local_mailbox.clone(){
                        if let Ok(c)=contact.verify(key.public().to_peer_id(),&scope,now_ms()?){
                            let address=c.mailboxes[mail_index%c.mailboxes.len()].clone();
                            mail_index=mail_index.wrapping_add(1);
                            let key=key.clone();let scope=scope.clone();
                            mail_fetch=true;
                            mail_tasks.spawn(async move{
                                let result=offline_net::device_mailbox_fetch(key,scope,contact,address.clone()).await;
                                MailResult::Fetch{address,result}
                            });
                        }
                    }
                }
                if !mail_push{
                    let now=now_ms()?;
                    let candidates=store.data.entries.iter().filter(|(index,e)|e.outgoing&&!e.delivered()&&e.message.body.expires>now&&mail_due.get(*index).is_none_or(|due|instant>=*due)&&store.data.peers.get(&e.message.body.to_device).is_some_and(|p|p.check(&store).is_ok()&&p.mailbox.is_some())).map(|(index,_)|index.clone()).collect::<Vec<_>>();
                    for index in candidates{
                        mail_due.insert(index.clone(),instant+Duration::from_secs(10));
                        if let Some(packet)=store.prepare_offline(&index,&key,&scope)?{
                            let key=key.clone();let scope=scope.clone();
                            mail_push=true;
                            mail_tasks.spawn(async move{
                                let result=offline_net::device_mailbox_round(key,scope,packet.clone()).await;
                                MailResult::Push{index,packet:Box::new(packet),result}
                            });
                            break;
                        }
                    }
                }
                // One in-flight request per peer. Retry the original durable
                // message ID, never generate a replacement message.
                let now=now_ms()?;
                for (target,p) in &store.data.peers{
                    let peer:PeerId=target.parse()?;
                    if inflight.contains_key(&peer)||p.check(&store).is_err(){continue;}
                    let pending=store.data.entries.values().filter(|e|e.outgoing&&!e.delivered()&&e.message.body.to_device==*target&&e.message.body.expires>now).min_by_key(|e|(e.message.body.issued,e.message.body.id));
                    let Some(entry)=pending else{continue;};
                    let message=entry.message.clone();
                    if message.verify(&p.local,&p.remote,now).is_err(){continue;}
                    let connected=swarm.is_connected(&peer);
                    if !connected&&!network.seeds.is_empty()&&!looking.contains(&peer)&&looking.len()<2&&lookup_after.get(&peer).is_none_or(|at|instant>=*at){
                        looking.insert(peer);lookup_after.insert(peer,instant+Duration::from_secs(10));
                        let key=key.clone();let seeds=network.seeds.clone();let ips=network.ips.clone();
                        lookups.spawn(async move{
                            let result=crate::discovery::lookup_routes(key,peer,seeds,ips).await.ok().and_then(|r|r.direct);
                            LookupResult::Found(peer,result)
                        });
                    }
                    let mut addresses=Vec::new();
                    if !connected{
                        if let Some((address,_))=hints.remove(&peer){addresses.push(address);}
                        if let Some(a)=p.route.as_ref().and_then(|r|r.verify(&p.remote,&scope).ok()){if !addresses.contains(&a){addresses.push(a);}}
                        if addresses.is_empty(){continue;}
                    }
                    let id=swarm.behaviour_mut().direct.send_request_with_addresses(&peer,message.clone(),addresses);
                    inflight.insert(peer,(id,message));
                }
            },
            event=swarm.select_next_some()=>match event{
                SwarmEvent::NewListenAddr{address,..}=>bound=Some(address),
                SwarmEvent::ListenerError{error,..}=>bail!("Workspace listener: {error}"),
                SwarmEvent::ListenerClosed{..}=>bail!("Workspace listener closed"),
                SwarmEvent::Behaviour(BehaviourEvent::FriendConfig(request_response::Event::Message{peer,message:request_response::Message::Request{request,channel,..},..}))=>{
                    let response=if network.account_sync{
                        let rate=config_rate.entry(peer).or_insert((std::time::Instant::now(),0));
                        if rate.0.elapsed()>=Duration::from_secs(60){*rate=(std::time::Instant::now(),0);}
                        rate.1+=1;
                        if rate.1<=8{
                            match store.accept_friend_offer(peer,&request,&scope){
                                Ok(offer)=>FriendConfigResponse::Offer(Box::new(offer)),
                                Err(_)=>{store=Store::open(&store.dir)?;FriendConfigResponse::Rejected}
                            }
                        }else{FriendConfigResponse::Rejected}
                    }else{FriendConfigResponse::Rejected};
                    let _=swarm.behaviour_mut().friend_config.send_response(channel,response);
                }
                SwarmEvent::Behaviour(BehaviourEvent::FriendConfig(request_response::Event::Message{peer,message:request_response::Message::Response{request_id,response},..}))=>{
                    if config_inflight.get(&peer)==Some(&request_id){
                        config_inflight.remove(&peer);
                        if let FriendConfigResponse::Offer(offer)=response{
                            if store.accept_friend_offer(peer,&offer,&scope).is_err(){store=Store::open(&store.dir)?;}
                        }
                    }
                }
                SwarmEvent::Behaviour(BehaviourEvent::FriendConfig(request_response::Event::OutboundFailure{peer,request_id,..})) if config_inflight.get(&peer)==Some(&request_id)=>{config_inflight.remove(&peer);}
                SwarmEvent::Behaviour(BehaviourEvent::Sync(request_response::Event::Message{peer,message:request_response::Message::Request{request,channel,..},..}))=>{
                    let response=if network.account_sync{
                        let rate=sync_rate.entry(peer).or_insert((std::time::Instant::now(),0));
                        if rate.0.elapsed()>=Duration::from_secs(60){*rate=(std::time::Instant::now(),0);}
                        rate.1+=1;
                        if rate.1<=16{store.sync_page(peer,request).unwrap_or(SyncResponse::Rejected)}else{SyncResponse::Rejected}
                    }else{SyncResponse::Rejected};
                    let _=swarm.behaviour_mut().sync.send_response(channel,response);
                }
                SwarmEvent::Behaviour(BehaviourEvent::Sync(request_response::Event::Message{peer,message:request_response::Message::Response{request_id,response},..}))=>{
                    if sync_inflight.get(&peer).is_some_and(|(id,_)|*id==request_id){
                        let (_,request)=sync_inflight.remove(&peer).expect("matched sync");
                        if let SyncResponse::Page(page)=response{
                            if let Err(e)=store.import_sync(peer,&request,*page,&scope){
                                // Reload on uncertain disk commit, never serve stale memory.
                                store=Store::open(&store.dir)?;
                                diag_eprintln!("ACCOUNT_SYNC_REJECTED {}",e.to_string().escape_debug());
                            }
                        }
                    }
                }
                SwarmEvent::Behaviour(BehaviourEvent::Sync(request_response::Event::OutboundFailure{peer,request_id,..})) if sync_inflight.get(&peer).is_some_and(|(id,_)|*id==request_id)=>{
                    sync_inflight.remove(&peer);
                }
                SwarmEvent::Behaviour(BehaviourEvent::Direct(request_response::Event::Message{peer,message:request_response::Message::Request{request,channel,..},..}))=>{
                    let rate=rates.entry(peer).or_insert((std::time::Instant::now(),0));
                    if rate.0.elapsed()>=Duration::from_secs(60){*rate=(std::time::Instant::now(),0);}
                    rate.1=rate.1.saturating_add(1);
                    let response=if let Some(p)=store.data.peers.get(&peer.to_string()).cloned(){
                        if rate.1<=60&&p.check(&store).is_ok()&&request.verify(&p.remote,&p.local,now_ms()?).is_ok(){
                            let index=Store::key_for(&request);
                            let conflict=store.data.entries.get(&index).is_some_and(|e|e.outgoing||digest(&e.message).ok()!=digest(&request).ok());
                            if conflict{Response::Rejected}else{Response::Committed(store.receive(&key,&p.local,request)?)}
                        }else{Response::Rejected}
                    }else{Response::Rejected};
                    let _=swarm.behaviour_mut().direct.send_response(channel,response);
                }
                SwarmEvent::Behaviour(BehaviourEvent::Direct(request_response::Event::Message{peer,message:request_response::Message::Response{request_id,response},..}))=>{
                    if inflight.get(&peer).is_some_and(|(id,_)|*id==request_id){
                        let (_,message)=inflight.remove(&peer).expect("matched request");
                        if let Response::Committed(receipt)=response{
                            if let Some(p)=store.data.peers.get(&peer.to_string()){
                                if p.check(&store).is_ok()&&receipt.verify(&p.remote,&message).is_ok(){store.acknowledge(&message,receipt)?;}
                            }
                        }
                    }
                }
                SwarmEvent::Behaviour(BehaviourEvent::Direct(request_response::Event::OutboundFailure{peer,request_id,..})) if inflight.get(&peer).is_some_and(|(id,_)|*id==request_id)=>{
                    inflight.remove(&peer);
                }
                _=>{}
            }
        }
    }
}
