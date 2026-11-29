//! Root-authorized device identities. This module is deliberately separate
//! from the legacy PeerID-addressed chat protocol until transport migration.
use crate::{identity, route_record::now_ms, social, vault};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use libp2p::{
    identity::{Keypair, PublicKey},
    PeerId,
};
use rand_core::{OsRng, RngCore};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::{
    collections::HashSet,
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};
use uuid::Uuid;

const MAX_REQUEST: usize = 2048;
pub(crate) const MAX_MANIFEST: usize = 32768;
const MAX_DEVICES: usize = 32;
const REQUEST_TTL: u64 = 10 * 60 * 1000;
const STATE_TTL: u64 = 24 * 60 * 60 * 1000;
const SKEW: u64 = 120_000;
const CHALLENGE_TTL: u64 = 120_000;
const REQUEST_FILE: &str = "device-request-v1.json";
const REGISTRY_FILE: &str = "device-registry-v1.db";

fn sign_bytes<T: Serialize>(domain: &[u8], body: &T) -> Result<Vec<u8>> {
    let mut v = domain.to_vec();
    v.extend(serde_json::to_vec(body)?);
    Ok(v)
}
fn hash<T: Serialize>(v: &T) -> Result<String> {
    Ok(format!("{:x}", Sha256::digest(serde_json::to_vec(v)?)))
}
fn public(key: &Keypair) -> String {
    B64.encode(key.public().encode_protobuf())
}
fn verify<T: Serialize>(
    owner: PeerId,
    encoded: &str,
    sig: &str,
    domain: &[u8],
    body: &T,
) -> Result<()> {
    let key = PublicKey::try_decode_protobuf(&B64.decode(encoded)?)?;
    ensure!(
        key.to_peer_id() == owner && key.verify(&sign_bytes(domain, body)?, &B64.decode(sig)?),
        "Invalid device/account signature"
    );
    Ok(())
}
fn fresh(issued: u64, expires: u64, now: u64, ttl: u64) -> Result<()> {
    ensure!(
        expires == issued.checked_add(ttl).context("Time overflow")?
            && issued <= now.saturating_add(SKEW)
            && now < expires,
        "Expired or invalid authorization time"
    );
    Ok(())
}
fn decode<T: for<'a> Deserialize<'a>>(text: &str, max: usize) -> Result<T> {
    ensure!(text.len() <= max, "Device record exceeds size limit");
    Ok(serde_json::from_str(text)?)
}
fn encode<T: Serialize>(v: &T, max: usize) -> Result<String> {
    let text = serde_json::to_string(v)?;
    ensure!(text.len() <= max, "Device record exceeds size limit");
    Ok(text)
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestBody {
    version: u8,
    account: PeerIdText,
    device: PeerIdText,
    label: String,
    nonce: Uuid,
    issued: u64,
    expires: u64,
}
type PeerIdText = String;
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PairRequest {
    body: RequestBody,
    public: String,
    signature: String,
}
impl PairRequest {
    fn create(key: &Keypair, account: PeerId, label: &str, now: u64) -> Result<Self> {
        social::validate_display_name(label)?;
        let device = key.public().to_peer_id();
        ensure!(device != account, "Device must have a separate key");
        let body = RequestBody {
            version: 1,
            account: account.to_string(),
            device: device.to_string(),
            label: label.to_owned(),
            nonce: Uuid::new_v4(),
            issued: now,
            expires: now.checked_add(REQUEST_TTL).context("Time overflow")?,
        };
        Ok(Self {
            public: public(key),
            signature: B64.encode(key.sign(&sign_bytes(b"p2pchat/device-request/v1\0", &body)?)?),
            body,
        })
    }
    fn verify(&self, account: PeerId, now: Option<u64>) -> Result<()> {
        ensure!(
            self.body.version == 1
                && self.body.account == account.to_string()
                && self.body.nonce.get_version_num() == 4,
            "Pairing account or version mismatch"
        );
        let device: PeerId = self.body.device.parse()?;
        ensure!(device != account, "Device must be distinct from root");
        social::validate_display_name(&self.body.label)?;
        ensure!(
            self.body.expires
                == self
                    .body
                    .issued
                    .checked_add(REQUEST_TTL)
                    .context("Time overflow")?,
            "Invalid request lifetime"
        );
        if let Some(now) = now {
            fresh(self.body.issued, self.body.expires, now, REQUEST_TTL)?;
        }
        verify(
            device,
            &self.public,
            &self.signature,
            b"p2pchat/device-request/v1\0",
            &self.body,
        )
    }
    fn parse(text: &str) -> Result<Self> {
        decode(text, MAX_REQUEST)
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    request: PairRequest,
    approved: u64,
    revoked: Option<u64>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistryBody {
    version: u8,
    account: PeerIdText,
    sequence: u64,
    issued: u64,
    expires: u64,
    devices: Vec<Grant>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Registry {
    body: RegistryBody,
    public: String,
    signature: String,
}
impl Registry {
    fn sign(key: &Keypair, sequence: u64, devices: Vec<Grant>, now: u64) -> Result<Self> {
        let body = RegistryBody {
            version: 1,
            account: key.public().to_peer_id().to_string(),
            sequence,
            issued: now,
            expires: now.checked_add(STATE_TTL).context("Time overflow")?,
            devices,
        };
        let r = Self {
            public: public(key),
            signature: B64.encode(key.sign(&sign_bytes(b"p2pchat/device-registry/v1\0", &body)?)?),
            body,
        };
        r.verify(key.public().to_peer_id(), Some(now))?;
        r.text()?;
        Ok(r)
    }
    fn verify(&self, account: PeerId, now: Option<u64>) -> Result<()> {
        let b = &self.body;
        ensure!(
            b.version == 1
                && b.account == account.to_string()
                && b.sequence > 0
                && b.devices.len() <= MAX_DEVICES,
            "Invalid account registry"
        );
        ensure!(
            b.expires == b.issued.checked_add(STATE_TTL).context("Time overflow")?,
            "Invalid registry lifetime"
        );
        if let Some(now) = now {
            fresh(b.issued, b.expires, now, STATE_TTL)?;
        }
        verify(
            account,
            &self.public,
            &self.signature,
            b"p2pchat/device-registry/v1\0",
            b,
        )?;
        let mut peers = HashSet::new();
        let mut nonces = HashSet::new();
        for g in &b.devices {
            g.request.verify(account, None)?;
            ensure!(
                peers.insert(&g.request.body.device) && nonces.insert(g.request.body.nonce),
                "Duplicate device or request"
            );
            ensure!(
                g.approved.saturating_add(SKEW) >= g.request.body.issued
                    && g.approved < g.request.body.expires
                    && g.approved <= b.issued,
                "Invalid approval time"
            );
            ensure!(
                g.revoked.is_none_or(|r| r >= g.approved && r <= b.issued),
                "Invalid revocation time"
            );
        }
        Ok(())
    }
    fn text(&self) -> Result<String> {
        encode(self, MAX_MANIFEST)
    }
    fn parse(text: &str) -> Result<Self> {
        decode(text, MAX_MANIFEST)
    }
    fn grant(&self, device: PeerId) -> Result<&Grant> {
        self.body
            .devices
            .iter()
            .find(|g| g.request.body.device == device.to_string())
            .context("Device not authorized")
    }
    fn active(&self, account: PeerId, device: PeerId, now: u64) -> Result<&Grant> {
        self.verify(account, Some(now))?;
        let g = self.grant(device)?;
        ensure!(g.revoked.is_none(), "Device revoked");
        Ok(g)
    }
}
fn read(path: &Path, max: usize) -> Result<String> {
    Ok(String::from_utf8(social::read_bounded(path, max)?)?)
}
fn write_new(path: &Path, text: &str) -> Result<()> {
    let mut opt = fs::OpenOptions::new();
    opt.write(true).create_new(true);
    #[cfg(unix)]
    opt.mode(0o600);
    let mut f = opt.open(path)?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    Ok(())
}
fn open_db(root: &Path, account: PeerId, role: &str) -> Result<Connection> {
    let path = root.join(REGISTRY_FILE);
    if let Ok(m) = fs::symlink_metadata(&path) {
        ensure!(
            m.is_file() && !m.file_type().is_symlink(),
            "Invalid registry file"
        );
    }
    let mut opt = fs::OpenOptions::new();
    opt.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    opt.mode(0o600);
    let f = opt.open(&path)?;
    #[cfg(unix)]
    ensure!(
        f.metadata()?.permissions().mode() & 0o077 == 0,
        "Registry must be private"
    );
    drop(f);
    let mut db = Connection::open(path)?;
    db.busy_timeout(Duration::from_secs(3))?;
    db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;")?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch("CREATE TABLE IF NOT EXISTS registry(singleton INTEGER PRIMARY KEY CHECK(singleton=1),account TEXT NOT NULL,role TEXT NOT NULL,record TEXT);")?;
    tx.execute(
        "INSERT OR IGNORE INTO registry(singleton,account,role) VALUES(1,?1,?2)",
        params![account.to_string(), role],
    )?;
    let bound: (String, String) = tx.query_row(
        "SELECT account,role FROM registry WHERE singleton=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    ensure!(
        bound == (account.to_string(), role.to_owned()),
        "Registry belongs to another account or role"
    );
    tx.commit()?;
    Ok(db)
}
fn current(db: &Connection, account: PeerId) -> Result<Option<Registry>> {
    let raw: Option<String> = db
        .query_row("SELECT record FROM registry WHERE singleton=1", [], |r| {
            r.get(0)
        })
        .optional()?
        .flatten();
    raw.map(|v| {
        let r = Registry::parse(&v)?;
        r.verify(account, None)?;
        Ok(r)
    })
    .transpose()
}
fn store(db: &Connection, r: &Registry) -> Result<()> {
    db.execute(
        "UPDATE registry SET record=?1 WHERE singleton=1",
        [r.text()?],
    )?;
    Ok(())
}
// Also used by independent peers retaining a remote account's monotonic
// registry floor. This comparison does not trust a peer-supplied identity.
fn verify_successor(
    account: PeerId,
    old: Option<&Registry>,
    next: &Registry,
    now: u64,
) -> Result<()> {
    next.verify(account, Some(now))?;
    if let Some(old) = old {
        old.verify(account, None)?;
        ensure!(
            next.body.sequence >= old.body.sequence,
            "Registry rollback rejected"
        );
        if next.body.sequence == old.body.sequence {
            ensure!(hash(next)? == hash(old)?, "Conflicting registry sequence");
        } else {
            for before in &old.body.devices {
                let after = next.grant(before.request.body.device.parse()?)?;
                ensure!(
                    hash(&before.request)? == hash(&after.request)?
                        && before.approved == after.approved
                        && before.revoked.is_none_or(|t| after.revoked == Some(t)),
                    "Registry removed or rewrote device authorization"
                );
            }
            ensure!(
                next.body.issued >= old.body.issued,
                "Registry time rollback"
            );
        }
    }
    Ok(())
}
fn accept(db: &Connection, account: PeerId, next: &Registry, now: u64) -> Result<()> {
    verify_successor(account, current(db, account)?.as_ref(), next, now)?;
    store(db, next)
}
pub(crate) fn advance_remote_registry(
    account: PeerId,
    old: Option<&str>,
    next: &str,
) -> Result<String> {
    let old = old.map(Registry::parse).transpose()?;
    let next = Registry::parse(next)?;
    verify_successor(account, old.as_ref(), &next, now_ms()?)?;
    next.text()
}
pub(crate) fn registry_sequence(account: PeerId, text: &str) -> Result<u64> {
    let r = Registry::parse(text)?;
    r.verify(account, None)?;
    Ok(r.body.sequence)
}
pub(crate) struct RegistryMeta {
    pub account: PeerId,
    pub sequence: u64,
    pub expires: u64,
    pub canonical: String,
}
pub(crate) fn registry_meta(text: &str) -> Result<RegistryMeta> {
    let registry = Registry::parse(text)?;
    let account: PeerId = registry.body.account.parse()?;
    registry.verify(account, Some(now_ms()?))?;
    Ok(RegistryMeta {
        account,
        sequence: registry.body.sequence,
        expires: registry.body.expires,
        canonical: registry.text()?,
    })
}
pub async fn publish_registry(
    root: &Path,
    ips: Vec<String>,
    bootstrap: Vec<String>,
) -> Result<u64> {
    let key = root_key(root)?;
    let account = key.public().to_peer_id();
    let raw = export_registry(root)?;
    let meta = registry_meta(&raw)?;
    let addresses = bootstrap
        .iter()
        .map(|x| x.parse())
        .collect::<Result<Vec<libp2p::Multiaddr>, _>>()?;
    let ips = ips
        .iter()
        .map(|x| x.parse())
        .collect::<Result<Vec<std::net::Ipv4Addr>, _>>()?;
    crate::discovery::publish_registry(&key, &raw, &addresses, ips.clone()).await?;
    // Read back the actual signed registry, not just a Kademlia PUT ack.
    let found = crate::discovery::lookup_registry(key, account, addresses, ips).await?;
    ensure!(
        found == meta.canonical,
        "Published registry was not verified on readback"
    );
    Ok(meta.sequence)
}
fn unlocked_key(root: &Path) -> Result<Keypair> {
    let v = vault::info(root)?;
    ensure!(
        v.state == "unlocked" && !v.plaintext_remaining,
        "Unlock a protected account with completed key migration first"
    );
    identity::load_or_create(&root.join("identity.key"))
}
fn root_key(root: &Path) -> Result<Keypair> {
    ensure!(
        !is_device_profile(root),
        "A paired device cannot authorize other devices"
    );
    ensure!(!root.join(RECOVERY_FENCE).exists(),"Restored root requires a current independently obtained registry before signing device grants");
    unlocked_key(root)
}
pub(crate) fn is_device_profile(root: &Path) -> bool {
    // Any marker (including a malformed or interrupted enrollment) is fail closed.
    fs::symlink_metadata(root.join(REQUEST_FILE)).is_ok()
}
#[derive(Clone, Debug, Serialize)]
pub struct RequestInfo {
    pub account: String,
    pub device: String,
    pub label: String,
    pub fingerprint: String,
    pub expires_ms: u64,
}
fn info(r: &PairRequest) -> Result<RequestInfo> {
    Ok(RequestInfo {
        account: r.body.account.clone(),
        device: r.body.device.clone(),
        label: r.body.label.clone(),
        fingerprint: hash(r)?,
        expires_ms: r.body.expires,
    })
}
pub fn inspect_request(text: &str, expected_account: &str) -> Result<RequestInfo> {
    let r = PairRequest::parse(text)?;
    r.verify(expected_account.parse()?, Some(now_ms()?))?;
    info(&r)
}
/// Creates a separate password-protected device directory. The existing
/// account root is never loaded or copied on the new device.
pub fn create_request(dir: &Path, account: &str, label: &str, password: &str) -> Result<String> {
    let account: PeerId = account.parse()?;
    social::validate_display_name(label)?;
    ensure!(
        (12..=512).contains(&password.len()),
        "Invalid local password length"
    );
    let mut b = fs::DirBuilder::new();
    #[cfg(unix)]
    b.mode(0o700);
    b.create(dir)
        .context("Device directory must not already exist")?;
    // Write a fail-closed marker before enrolling. A failed attempt is not a
    // legacy account and cannot accidentally open the messaging UI.
    let marker = dir.join(REQUEST_FILE);
    write_new(&marker, "pending")?;
    vault::enroll(dir, &vault::new_id(), password, None)?;
    let key = unlocked_key(dir)?;
    let r = PairRequest::create(&key, account, label, now_ms()?)?;
    let text = encode(&r, MAX_REQUEST)?;
    social::atomic_private(&marker, text.as_bytes())?;
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    Ok(text)
}
fn device_request(dir: &Path) -> Result<(PairRequest, Keypair, PeerId)> {
    let r = PairRequest::parse(&read(&dir.join(REQUEST_FILE), MAX_REQUEST)?)?;
    let key = unlocked_key(dir)?;
    let account: PeerId = r.body.account.parse()?;
    r.verify(account, None)?;
    ensure!(
        r.body.device == key.public().to_peer_id().to_string(),
        "Pairing key mismatch"
    );
    Ok((r, key, account))
}
pub fn request_info(dir: &Path) -> Result<RequestInfo> {
    let (request, _, _) = device_request(dir)?;
    info(&request)
}
pub fn renew_request(dir: &Path) -> Result<String> {
    let (old, key, account) = device_request(dir)?;
    ensure!(
        now_ms()? >= old.body.expires,
        "Request is still valid; export the existing request"
    );
    let mut db = open_db(dir, account, "device")?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    ensure!(
        hash(&device_request(dir)?.0)? == hash(&old)?,
        "Request changed; retry"
    );
    ensure!(
        current(&tx, account)?.is_none(),
        "Device already has authorization state"
    );
    let r = PairRequest::create(&key, account, &old.body.label, now_ms()?)?;
    let text = encode(&r, MAX_REQUEST)?;
    social::atomic_private(&dir.join(REQUEST_FILE), text.as_bytes())?;
    tx.commit()?;
    Ok(text)
}
fn update(
    root: &Path,
    change: impl FnOnce(PeerId, u64, &mut Vec<Grant>) -> Result<()>,
) -> Result<String> {
    let key = root_key(root)?;
    let account = key.public().to_peer_id();
    let now = now_ms()?;
    let mut db = open_db(root, account, "root")?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let old = current(&tx, account)?;
    ensure!(
        old.as_ref().is_none_or(|r| r.body.issued <= now),
        "Local clock moved backwards"
    );
    let seq = old
        .as_ref()
        .map_or(0, |r| r.body.sequence)
        .checked_add(1)
        .context("Registry sequence exhausted")?;
    let mut devices = old.map_or_else(Vec::new, |r| r.body.devices);
    change(account, now, &mut devices)?;
    let next = Registry::sign(&key, seq, devices, now)?;
    store(&tx, &next)?;
    tx.commit()?;
    next.text()
}
pub fn authorize(root: &Path, request: &str, confirmed_fingerprint: &str) -> Result<String> {
    let request = PairRequest::parse(request)?;
    ensure!(
        hash(&request)? == confirmed_fingerprint,
        "Pairing fingerprint was not confirmed"
    );
    update(root, move |account, now, devices| {
        request.verify(account, Some(now))?;
        ensure!(
            devices.len() < MAX_DEVICES,
            "Device registry full (revocation tombstones retained)"
        );
        ensure!(
            !devices
                .iter()
                .any(|g| g.request.body.device == request.body.device
                    || g.request.body.nonce == request.body.nonce),
            "Device already authorized or revoked; use a new device identity"
        );
        devices.push(Grant {
            request,
            approved: now,
            revoked: None,
        });
        Ok(())
    })
}
pub fn revoke(root: &Path, device: &str) -> Result<String> {
    let peer: PeerId = device.parse()?;
    update(root, move |_, now, devices| {
        let g = devices
            .iter_mut()
            .find(|g| g.request.body.device == peer.to_string())
            .context("Device not found")?;
        ensure!(g.revoked.is_none(), "Device already revoked");
        g.revoked = Some(now);
        Ok(())
    })
}
pub fn refresh(root: &Path) -> Result<String> {
    update(root, |_, _, _| Ok(()))
}
pub fn export_registry(root: &Path) -> Result<String> {
    let key = root_key(root)?;
    let account = key.public().to_peer_id();
    current(&open_db(root, account, "root")?, account)?
        .context("No registry; refresh first")?
        .text()
}
#[derive(Clone, Debug, Serialize)]
pub struct DeviceInfo {
    pub account: String,
    pub device: String,
    pub label: String,
    pub state: String,
    pub sequence: u64,
    pub expires_ms: u64,
}
fn describe(r: &Registry, g: &Grant, now: u64) -> DeviceInfo {
    DeviceInfo {
        account: r.body.account.clone(),
        device: g.request.body.device.clone(),
        label: g.request.body.label.clone(),
        state: if g.revoked.is_some() {
            "revoked"
        } else if now >= r.body.expires {
            "expired"
        } else {
            "authorized"
        }
        .into(),
        sequence: r.body.sequence,
        expires_ms: r.body.expires,
    }
}
pub fn list(root: &Path) -> Result<Vec<DeviceInfo>> {
    let key = root_key(root)?;
    let account = key.public().to_peer_id();
    let now = now_ms()?;
    Ok(
        current(&open_db(root, account, "root")?, account)?.map_or_else(Vec::new, |r| {
            r.body
                .devices
                .iter()
                .map(|g| describe(&r, g, now))
                .collect()
        }),
    )
}
pub fn import_registry(dir: &Path, text: &str) -> Result<DeviceInfo> {
    let (req, key, account) = device_request(dir)?;
    let next = Registry::parse(text)?;
    next.verify(account, Some(now_ms()?))?;
    let grant = next.grant(key.public().to_peer_id())?;
    ensure!(
        hash(&grant.request)? == hash(&req)?,
        "Authorization does not match this device's pairing request"
    );
    let mut db = open_db(dir, account, "device")?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    ensure!(
        hash(&device_request(dir)?.0)? == hash(&req)?,
        "Pairing request changed; retry"
    );
    accept(&tx, account, &next, now_ms()?)?;
    tx.commit()?;
    Ok(describe(&next, grant, now_ms()?))
}
pub fn status(dir: &Path) -> Result<DeviceInfo> {
    let (req, key, account) = device_request(dir)?;
    let db = open_db(dir, account, "device")?;
    match current(&db, account)? {
        Some(r) => {
            let grant = r.grant(key.public().to_peer_id())?;
            ensure!(
                hash(&grant.request)? == hash(&req)?,
                "Stored grant does not match local pairing request"
            );
            Ok(describe(&r, grant, now_ms()?))
        }
        None => Ok(DeviceInfo {
            account: account.to_string(),
            device: req.body.device,
            label: req.body.label,
            state: if now_ms()? < req.body.expires {
                "pending"
            } else {
                "request_expired"
            }
            .into(),
            sequence: 0,
            expires_ms: req.body.expires,
        }),
    }
}
// Future transport must issue the challenge itself and consume it once,
// then check the authenticated Noise peer matches the device. A certificate
// alone is never sufficient to establish a device session.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Challenge {
    version: u8,
    account: String,
    device: String,
    verifier: String,
    nonce: String,
    issued: u64,
    expires: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    challenge: Challenge,
    registry: Registry,
    signature: String,
}
impl Challenge {
    pub fn new(account: &str, device: &str, verifier: &str) -> Result<Self> {
        let _: PeerId = account.parse()?;
        let _: PeerId = device.parse()?;
        let _: PeerId = verifier.parse()?;
        let now = now_ms()?;
        let mut nonce = [0; 32];
        OsRng.fill_bytes(&mut nonce);
        Ok(Self {
            version: 1,
            account: account.into(),
            device: device.into(),
            verifier: verifier.into(),
            nonce: B64.encode(nonce),
            issued: now,
            expires: now.checked_add(CHALLENGE_TTL).context("Time overflow")?,
        })
    }
    fn validate(&self, now: u64) -> Result<()> {
        ensure!(
            self.version == 1 && B64.decode(&self.nonce)?.len() == 32,
            "Invalid device challenge"
        );
        let _: PeerId = self.verifier.parse()?;
        fresh(self.issued, self.expires, now, CHALLENGE_TTL)
    }
}
pub fn prove(dir: &Path, challenge: &Challenge) -> Result<Proof> {
    let (req, key, account) = device_request(dir)?;
    let now = now_ms()?;
    challenge.validate(now)?;
    let device = key.public().to_peer_id();
    ensure!(
        challenge.account == account.to_string() && challenge.device == device.to_string(),
        "Challenge target mismatch"
    );
    let registry = current(&open_db(dir, account, "device")?, account)?
        .context("No imported device authorization")?;
    let grant = registry.active(account, device, now)?;
    ensure!(
        hash(&grant.request)? == hash(&req)?,
        "Stored grant does not match local pairing request"
    );
    let signature = B64.encode(key.sign(&sign_bytes(
        b"p2pchat/device-proof/v1\0",
        &(challenge, hash(&registry)?),
    )?)?);
    Ok(Proof {
        challenge: challenge.clone(),
        registry,
        signature,
    })
}
/// Verifies possession against a caller-generated fresh, single-use challenge
/// and transport-authenticated peer. The verifier must maintain a durable
/// registry floor; this primitive does not consume or track network nonces.
/// Verifier-owned, single-use challenge. The caller must supply its
/// independently trusted current registry, not the registry sent by a peer.
pub struct ChallengeSession(Challenge);
impl ChallengeSession {
    pub fn new(account: &str, device: &str, verifier: &str) -> Result<Self> {
        Ok(Self(Challenge::new(account, device, verifier)?))
    }
    pub fn challenge(&self) -> &Challenge {
        &self.0
    }
    pub fn verify(
        self,
        proof: &Proof,
        authenticated_peer: &str,
        trusted_registry: &str,
    ) -> Result<u64> {
        let current = Registry::parse(trusted_registry)?;
        let account: PeerId = self.0.account.parse()?;
        current.verify(account, Some(now_ms()?))?;
        ensure!(
            hash(&current)? == hash(&proof.registry)?,
            "Proof uses stale or conflicting registry"
        );
        verify_proof(proof, &self.0, authenticated_peer, current.body.sequence)
    }
}
fn verify_proof(
    proof: &Proof,
    expected: &Challenge,
    authenticated_peer: &str,
    minimum_sequence: u64,
) -> Result<u64> {
    let now = now_ms()?;
    expected.validate(now)?;
    ensure!(
        hash(expected)? == hash(&proof.challenge)?,
        "Challenge mismatch"
    );
    let account: PeerId = expected.account.parse()?;
    let device: PeerId = authenticated_peer.parse()?;
    ensure!(
        device.to_string() == expected.device && proof.registry.body.sequence >= minimum_sequence,
        "Device peer or registry floor mismatch"
    );
    let g = proof.registry.active(account, device, now)?;
    verify(
        device,
        &g.request.public,
        &proof.signature,
        b"p2pchat/device-proof/v1\0",
        &(expected, hash(&proof.registry)?),
    )?;
    Ok(proof.registry.body.sequence)
}
// Network-facing adapters retain the account registry as the single source
// of truth. Noise authenticates the connection peer before these are used.
pub(crate) fn verify_link_challenge(c: &Challenge, account: PeerId, peer: PeerId) -> Result<()> {
    c.validate(now_ms()?)?;
    ensure!(
        c.account == account.to_string()
            && c.verifier == account.to_string()
            && c.device == peer.to_string(),
        "Challenge is not from the pinned account root"
    );
    Ok(())
}
// Same-account transports authenticate the actual Noise PeerID and compare
// both sides against the retained root-signed authorization floor.
pub(crate) fn sibling_registry(dir: &Path) -> Result<String> {
    let (req, key, account) = device_request(dir)?;
    let r = current(&open_db(dir, account, "device")?, account)?.context("No device registry")?;
    let g = r.active(account, key.public().to_peer_id(), now_ms()?)?;
    ensure!(hash(&g.request)? == hash(&req)?, "Local pairing mismatch");
    r.text()
}
pub(crate) fn sibling_devices(dir: &Path) -> Result<Vec<PeerId>> {
    let (key, account) = link_device_key(dir)?;
    let r = Registry::parse(&sibling_registry(dir)?)?;
    r.verify(account, Some(now_ms()?))?;
    r.body
        .devices
        .iter()
        .filter(|g| {
            g.revoked.is_none() && g.request.body.device != key.public().to_peer_id().to_string()
        })
        .map(|g| Ok(g.request.body.device.parse()?))
        .collect()
}
pub(crate) fn verify_sibling(dir: &Path, peer: PeerId, record: &str) -> Result<()> {
    let (key, account) = link_device_key(dir)?;
    ensure!(peer != key.public().to_peer_id(), "Cannot sync self");
    let own = Registry::parse(&sibling_registry(dir)?)?;
    let next = Registry::parse(record)?;
    verify_successor(account, Some(&own), &next, now_ms()?)?;
    // Never grant a new peer access merely on its assertion. A separately
    // imported/polled root registry must already authorize both endpoints.
    ensure!(
        hash(&own)? == hash(&next)?,
        "Different registry; synchronize authorization first"
    );
    own.active(account, peer, now_ms()?)?;
    Ok(())
}
pub(crate) fn registry_active_devices(account: PeerId, raw: &str) -> Result<Vec<PeerId>> {
    let r = Registry::parse(raw)?;
    r.verify(account, Some(now_ms()?))?;
    r.body
        .devices
        .iter()
        .filter(|g| g.revoked.is_none())
        .map(|g| Ok(g.request.body.device.parse()?))
        .collect()
}
pub(crate) fn verify_historical_member(
    account: PeerId,
    record: &str,
    peer: PeerId,
    issued: u64,
) -> Result<()> {
    let r = Registry::parse(record)?;
    r.verify(account, None)?;
    let g = r.grant(peer)?;
    ensure!(
        g.approved <= issued.saturating_add(SKEW) && g.revoked.is_none_or(|t| issued < t),
        "Historical device not authorized at message time"
    );
    Ok(())
}
// Recovery imports an independently obtained signed registry before the
// recovered identity can be used for authorization or secondary messaging.
pub(crate) fn backup_registry(root: &Path) -> Result<Option<String>> {
    let key = unlocked_key(root)?;
    let role = if is_device_profile(root) {
        "device"
    } else {
        "root"
    };
    let account = if role == "device" {
        device_request(root)?.2
    } else {
        key.public().to_peer_id()
    };
    if !root.join(REGISTRY_FILE).exists() {
        return Ok(None);
    }
    current(&open_db(root, account, role)?, account)?
        .map(|r| r.text())
        .transpose()
}
pub(crate) fn recover_registry(root: &Path, latest: &str) -> Result<()> {
    if is_device_profile(root) {
        import_registry(root, latest)?;
        return Ok(());
    }
    let account = unlocked_key(root)?.public().to_peer_id();
    let next = Registry::parse(latest)?;
    let mut db = open_db(root, account, "root")?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    accept(&tx, account, &next, now_ms()?)?;
    tx.commit()?;
    Ok(())
}
pub const ROOT_AUTHORITY_ONLY: &str = "root-authority-only";
pub fn root_authority_only(root: &Path) -> bool {
    root.join(ROOT_AUTHORITY_ONLY).exists()
}
pub fn set_root_authority_only(root: &Path, enabled: bool) -> Result<()> {
    let key = root_key(root)?;
    let path = root.join(ROOT_AUTHORITY_ONLY);
    if enabled {
        let account = key.public().to_peer_id();
        let r = current(&open_db(root, account, "root")?, account)?
            .context("Create an independent device first")?;
        r.verify(account, Some(now_ms()?))?;
        ensure!(
            r.body.devices.iter().any(|g| g.revoked.is_none()),
            "No active independent device"
        );
        social::atomic_private(&path, b"authority-only")?;
    } else if path.exists() {
        fs::remove_file(path)?;
    }
    #[cfg(unix)]
    fs::File::open(root)?.sync_all()?;
    Ok(())
}
pub fn fence_key_only_recovery(root: &Path) -> Result<()> {
    social::atomic_private(
        &root.join(RECOVERY_FENCE),
        b"current signed registry required",
    )
}
pub(crate) const RECOVERY_FENCE: &str = "registry-recovery-required";
pub fn recover_root_registry(root: &Path, latest: &str) -> Result<()> {
    ensure!(
        !is_device_profile(root) && root.join(RECOVERY_FENCE).is_file(),
        "No pending root registry recovery"
    );
    recover_registry(root, latest)?;
    fs::remove_file(root.join(RECOVERY_FENCE))?;
    #[cfg(unix)]
    fs::File::open(root)?.sync_all()?;
    Ok(())
}
pub(crate) fn link_root_key(root: &Path) -> Result<Keypair> {
    root_key(root)
}
pub(crate) fn link_device_key(dir: &Path) -> Result<(Keypair, PeerId)> {
    let (_, key, account) = device_request(dir)?;
    Ok((key, account))
}
pub(crate) fn link_known_devices(root: &Path) -> Result<HashSet<PeerId>> {
    let account = root_key(root)?.public().to_peer_id();
    let registry =
        current(&open_db(root, account, "root")?, account)?.context("Authorize a device first")?;
    registry.verify(account, Some(now_ms()?))?;
    registry
        .body
        .devices
        .iter()
        .map(|g| Ok(g.request.body.device.parse()?))
        .collect()
}
pub(crate) fn link_registry(root: &Path, peer: PeerId, active: bool) -> Result<String> {
    let account = root_key(root)?.public().to_peer_id();
    let registry =
        current(&open_db(root, account, "root")?, account)?.context("No device registry")?;
    registry.verify(account, Some(now_ms()?))?;
    let grant = registry.grant(peer)?;
    if active {
        ensure!(grant.revoked.is_none(), "Device revoked");
    }
    registry.text()
}
pub(crate) fn link_verified<T>(
    root: &Path,
    peer: PeerId,
    session: ChallengeSession,
    proof: &Proof,
    read: impl FnOnce(u64) -> Result<T>,
) -> Result<T> {
    let account = root_key(root)?.public().to_peer_id();
    let mut db = open_db(root, account, "root")?;
    // Serialize authorization/read against registry revocation commits.
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let registry = current(&tx, account)?.context("No device registry")?;
    let seq = session.verify(proof, &peer.to_string(), &registry.text()?)?;
    let value = read(seq)?;
    tx.commit()?;
    Ok(value)
}
// Explicit root authorization for an independent device to exchange text
// with one already verified friend account. The registry snapshot is
// included and bound by digest. No root secret is part of this record.
pub(crate) const MAX_DIRECT_GRANT: usize = 40 * 1024;
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DirectGrantBody {
    version: u8,
    account: String,
    device: String,
    friend: String,
    registry_digest: String,
    issued: u64,
    expires: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DirectGrant {
    body: DirectGrantBody,
    registry: String,
    public: String,
    signature: String,
}
impl DirectGrant {
    pub(crate) fn parse(text: &str) -> Result<Self> {
        decode(text, MAX_DIRECT_GRANT)
    }
    pub(crate) fn text(&self) -> Result<String> {
        encode(self, MAX_DIRECT_GRANT)
    }
    pub(crate) fn account(&self) -> Result<PeerId> {
        Ok(self.body.account.parse()?)
    }
    pub(crate) fn device(&self) -> Result<PeerId> {
        Ok(self.body.device.parse()?)
    }
    pub(crate) fn friend(&self) -> Result<PeerId> {
        Ok(self.body.friend.parse()?)
    }
    pub(crate) fn expires(&self) -> u64 {
        self.body.expires
    }
    pub(crate) fn registry(&self) -> &str {
        &self.registry
    }
    pub(crate) fn verify(&self, now: u64) -> Result<()> {
        self.text()?;
        let account = self.account()?;
        let device = self.device()?;
        ensure!(
            self.body.version == 1
                && self.friend()? != account
                && self.body.issued <= now.saturating_add(SKEW)
                && now < self.body.expires,
            "Invalid or expired independent friendship grant"
        );
        let registry = Registry::parse(&self.registry)?;
        registry.active(account, device, now)?;
        ensure!(
            hash(&registry)? == self.body.registry_digest
                && self.body.issued >= registry.body.issued
                && self.body.expires == registry.body.expires
                && self.body.issued < self.body.expires,
            "Grant registry or lifetime mismatch"
        );
        verify(
            account,
            &self.public,
            &self.signature,
            b"p2pchat/direct-friend-grant/v1\0",
            &self.body,
        )
    }
    /// Recheck the exact locally retained registry before each independent
    /// network operation; newer imported revocations cannot be ignored.
    pub(crate) fn current_local(&self, dir: &Path) -> Result<()> {
        self.verify(now_ms()?)?;
        let (req, key, account) = device_request(dir)?;
        let device = key.public().to_peer_id();
        ensure!(
            self.account()? == account && self.device()? == device,
            "Grant belongs to another device"
        );
        let current = current(&open_db(dir, account, "device")?, account)?
            .context("No local authorization")?;
        let grant = current.active(account, device, now_ms()?)?;
        ensure!(
            hash(&current)? == self.body.registry_digest && hash(&grant.request)? == hash(&req)?,
            "Local registry changed; import a fresh independent grant"
        );
        Ok(())
    }
    pub(crate) fn check_local(&self, dir: &Path) -> Result<()> {
        self.verify(now_ms()?)?;
        let (key, account) = link_device_key(dir)?;
        ensure!(
            self.account()? == account && self.device()? == key.public().to_peer_id(),
            "Grant belongs to another device"
        );
        let status = import_registry(dir, &self.registry)?;
        ensure!(status.state == "authorized", "Local device not authorized");
        Ok(())
    }
}
pub(crate) fn issue_direct_grant(
    root: &Path,
    device: PeerId,
    friend: PeerId,
    ips: Vec<String>,
) -> Result<DirectGrant> {
    let key = root_key(root)?;
    let account = key.public().to_peer_id();
    let client = crate::client::Client::open(root.to_owned(), ips)?;
    client.check_direct_friend(friend)?;
    let now = now_ms()?;
    let registry =
        current(&open_db(root, account, "root")?, account)?.context("Authorize device first")?;
    registry.active(account, device, now)?;
    let body = DirectGrantBody {
        version: 1,
        account: account.to_string(),
        device: device.to_string(),
        friend: friend.to_string(),
        registry_digest: hash(&registry)?,
        issued: now,
        expires: registry.body.expires,
    };
    let grant = DirectGrant {
        public: public(&key),
        signature: B64.encode(key.sign(&sign_bytes(b"p2pchat/direct-friend-grant/v1\0", &body)?)?),
        registry: registry.text()?,
        body,
    };
    grant.verify(now)?;
    Ok(grant)
}
// Compact account-wide friendship bundle. The registry is included once;
// each device grant has the existing v1 signature. An outer signature binds
// the complete roster, preventing truncation or substitution of recipients.
pub(crate) const MAX_ACCOUNT_BUNDLE: usize = 64 * 1024;
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CompactGrant {
    body: DirectGrantBody,
    signature: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BundleBody {
    version: u8,
    account: String,
    friend: String,
    registry: String,
    grants: Vec<CompactGrant>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccountBundle {
    body: BundleBody,
    public: String,
    signature: String,
}
impl AccountBundle {
    pub(crate) fn parse(text: &str) -> Result<Self> {
        decode(text, MAX_ACCOUNT_BUNDLE)
    }
    pub(crate) fn text(&self) -> Result<String> {
        encode(self, MAX_ACCOUNT_BUNDLE)
    }
    pub(crate) fn account(&self) -> Result<PeerId> {
        Ok(self.body.account.parse()?)
    }
    pub(crate) fn friend(&self) -> Result<PeerId> {
        Ok(self.body.friend.parse()?)
    }
    pub(crate) fn registry(&self) -> &str {
        &self.body.registry
    }
    pub(crate) fn grants(&self) -> Result<Vec<DirectGrant>> {
        let now = now_ms()?;
        self.text()?;
        let account = self.account()?;
        let friend = self.friend()?;
        ensure!(
            self.body.version == 1 && account != friend,
            "Invalid account bundle"
        );
        let registry = Registry::parse(self.registry())?;
        registry.verify(account, Some(now))?;
        verify(
            account,
            &self.public,
            &self.signature,
            b"p2pchat/account-friend-bundle/v1\0",
            &self.body,
        )?;
        let active = registry
            .body
            .devices
            .iter()
            .filter(|g| g.revoked.is_none())
            .map(|g| g.request.body.device.clone())
            .collect::<HashSet<_>>();
        ensure!(
            !active.is_empty() && active.len() <= 16 && self.body.grants.len() == active.len(),
            "Bundle must cover all active devices (1..=16)"
        );
        let mut seen = HashSet::new();
        let mut grants = Vec::new();
        for compact in &self.body.grants {
            let grant = DirectGrant {
                body: compact.body.clone(),
                registry: self.body.registry.clone(),
                public: self.public.clone(),
                signature: compact.signature.clone(),
            };
            grant.verify(now)?;
            ensure!(
                grant.account()? == account
                    && grant.friend()? == friend
                    && active.contains(&compact.body.device)
                    && seen.insert(compact.body.device.clone()),
                "Bundle grant set mismatch"
            );
            grants.push(grant);
        }
        ensure!(seen == active, "Bundle device roster incomplete");
        Ok(grants)
    }
}
pub(crate) fn issue_account_bundle(
    root: &Path,
    friend: PeerId,
    ips: Vec<String>,
) -> Result<AccountBundle> {
    let key = root_key(root)?;
    let account = key.public().to_peer_id();
    let client = crate::client::Client::open(root.to_owned(), ips)?;
    client.check_direct_friend(friend)?;
    let now = now_ms()?;
    let registry =
        current(&open_db(root, account, "root")?, account)?.context("Authorize devices first")?;
    registry.verify(account, Some(now))?;
    let active = registry
        .body
        .devices
        .iter()
        .filter(|g| g.revoked.is_none())
        .collect::<Vec<_>>();
    ensure!(
        !active.is_empty() && active.len() <= 16,
        "Account bundle requires 1..=16 active devices"
    );
    let digest = hash(&registry)?;
    let mut grants = Vec::new();
    for g in active {
        let body = DirectGrantBody {
            version: 1,
            account: account.to_string(),
            device: g.request.body.device.clone(),
            friend: friend.to_string(),
            registry_digest: digest.clone(),
            issued: now,
            expires: registry.body.expires,
        };
        let signature =
            B64.encode(key.sign(&sign_bytes(b"p2pchat/direct-friend-grant/v1\0", &body)?)?);
        grants.push(CompactGrant { body, signature });
    }
    let body = BundleBody {
        version: 1,
        account: account.to_string(),
        friend: friend.to_string(),
        registry: registry.text()?,
        grants,
    };
    let bundle = AccountBundle {
        public: public(&key),
        signature: B64
            .encode(key.sign(&sign_bytes(b"p2pchat/account-friend-bundle/v1\0", &body)?)?),
        body,
    };
    bundle.grants()?;
    Ok(bundle)
}
pub fn account_bundle(root: &Path, friend: &str, ips: Vec<String>) -> Result<String> {
    issue_account_bundle(root, friend.parse()?, ips)?.text()
}
pub fn write_account_bundle(path: &Path, text: &str) -> Result<()> {
    AccountBundle::parse(text)?.grants()?;
    write_new(path, text)
}
pub(crate) fn write_direct_record(path: &Path, text: &str) -> Result<()> {
    ensure!(
        text.len() <= MAX_DIRECT_GRANT,
        "Independent grant too large"
    );
    write_new(path, text)
}
pub fn write_record(path: &Path, text: &str) -> Result<()> {
    ensure!(text.len() <= MAX_MANIFEST, "Record too large");
    write_new(path, text)
}
pub fn read_record(path: &Path) -> Result<String> {
    read(path, MAX_MANIFEST)
}
pub fn request_path(dir: &Path) -> PathBuf {
    dir.join(REQUEST_FILE)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_device_pairing_revocation_and_replay() {
        let base = std::env::temp_dir().join(format!("p2pchat-devices-{}", Uuid::new_v4()));
        fs::create_dir(&base).unwrap();
        let root = base.join("root");
        let device = base.join("device");
        let pass = "test-only-device-password";
        let account = vault::enroll(&root, &vault::new_id(), pass, None).unwrap();
        let before = fs::read(root.join("vault.json")).unwrap();
        let req = create_request(&device, &account, "Linux test", pass).unwrap();
        let i = inspect_request(&req, &account).unwrap();
        assert_ne!(i.device, account);
        assert!(crate::client::Client::open(device.clone(), vec![]).is_err());
        assert!(authorize(&root, &req, "wrong").is_err());
        let signed = authorize(&root, &req, &i.fingerprint).unwrap();
        assert!(authorize(&root, &req, &i.fingerprint).is_err());
        assert_eq!(
            import_registry(&device, &signed).unwrap().state,
            "authorized"
        );
        let session = ChallengeSession::new(&account, &i.device, &account).unwrap();
        let proof = prove(&device, session.challenge()).unwrap();
        assert_eq!(session.verify(&proof, &i.device, &signed).unwrap(), 1);
        let challenge = Challenge::new(&account, &i.device, &account).unwrap();
        let proof = prove(&device, &challenge).unwrap();
        assert_eq!(verify_proof(&proof, &challenge, &i.device, 1).unwrap(), 1);
        assert!(verify_proof(&proof, &challenge, &account, 1).is_err());
        assert!(verify_proof(
            &proof,
            &Challenge::new(&account, &i.device, &account).unwrap(),
            &i.device,
            1
        )
        .is_err());
        assert!(refresh(&device).is_err());
        vault::lock(&device).unwrap();
        assert!(status(&device).is_err());
        vault::unlock(&device, Some(pass), None).unwrap();
        assert_eq!(status(&device).unwrap().state, "authorized");
        let session = ChallengeSession::new(&account, &i.device, &account).unwrap();
        let new_proof = prove(&device, session.challenge()).unwrap();
        let revoked = revoke(&root, &i.device).unwrap();
        assert!(session.verify(&new_proof, &i.device, &revoked).is_err());
        assert_eq!(import_registry(&device, &revoked).unwrap().state, "revoked");
        assert!(import_registry(&device, &signed).is_err());
        assert!(prove(&device, &challenge).is_err());
        assert!(verify_proof(&proof, &challenge, &i.device, 2).is_err());
        assert_eq!(list(&root).unwrap()[0].state, "revoked");
        assert_eq!(fs::read(root.join("vault.json")).unwrap(), before);
        vault::lock(&device).unwrap();
        vault::lock(&root).unwrap();
        fs::remove_dir_all(base).unwrap();
    }
    #[test]
    fn signed_records_expire_and_tampering_fails() {
        let root = Keypair::generate_ed25519();
        let account = root.public().to_peer_id();
        let d = Keypair::generate_ed25519();
        let now = 10_000_000;
        let mut req = PairRequest::create(&d, account, "Phone", now).unwrap();
        assert!(req.verify(account, Some(now + REQUEST_TTL)).is_err());
        req.body.label = "Other".into();
        assert!(req.verify(account, None).is_err());
        let req = PairRequest::create(&d, account, "Phone", now).unwrap();
        let mut reg = Registry::sign(
            &root,
            1,
            vec![Grant {
                request: req,
                approved: now,
                revoked: None,
            }],
            now,
        )
        .unwrap();
        assert!(reg
            .active(account, d.public().to_peer_id(), now + STATE_TTL)
            .is_err());
        reg.body.sequence = 2;
        assert!(reg.verify(account, None).is_err());
    }
}
