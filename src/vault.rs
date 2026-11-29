//! Versioned local key vault. Password slots use Argon2id; optional OS-backed
//! slot uses a random 256-bit wrapping key obtained from native secure storage.
//! No account server. Legacy profile migration is explicitly initiated by user.
use anyhow::{anyhow, ensure, Context, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use libp2p::identity::Keypair;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::{
    collections::HashMap,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
};
use uuid::Uuid;
use zeroize::Zeroizing;

const FILE: &str = "vault.json";
const NAMES: [&str; 4] = [
    "identity.key",
    "encryption.key",
    "preview.key",
    "social.key",
];
const MAX_VAULT: usize = 8192;
const VERSION: u8 = 1;
const MEM_KIB: u32 = 65536;
const ITER: u32 = 3;
const LANES: u32 = 1;
type SecretBytes = Zeroizing<Vec<u8>>;
struct Keys([SecretBytes; 4]);
struct Cached {
    keys: Keys,
    fingerprint: [u8; 32],
}
fn fingerprint(v: &Vault) -> Result<[u8; 32]> {
    Ok(Sha256::digest(serde_json::to_vec(v)?).into())
}
fn cache() -> &'static Mutex<HashMap<PathBuf, Cached>> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, Cached>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}
static SETUP: Mutex<()> = Mutex::new(());
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sealed {
    nonce: String,
    ciphertext: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Vault {
    version: u8,
    id: Uuid,
    peer: String,
    salt: String,
    password: Sealed,
    native: Option<Sealed>,
    keys: Sealed,
}
#[derive(Clone, Debug)]
pub struct VaultInfo {
    pub state: String,
    pub id: Option<String>,
    pub peer: Option<String>,
    pub native: bool,
    pub plaintext_remaining: bool,
}
fn private_root(root: &Path, create: bool) -> Result<PathBuf> {
    if create {
        let mut b = fs::DirBuilder::new();
        b.recursive(true);
        #[cfg(unix)]
        b.mode(0o700);
        b.create(root)?;
    }
    let meta = fs::symlink_metadata(root)?;
    ensure!(
        meta.is_dir() && !meta.file_type().is_symlink(),
        "Profile must be a real directory"
    );
    #[cfg(unix)]
    ensure!(
        meta.permissions().mode() & 0o077 == 0,
        "Profile directory must be private (0700)"
    );
    Ok(fs::canonicalize(root)?)
}
fn exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(m) => {
            ensure!(
                m.is_file() && !m.file_type().is_symlink(),
                "Expected regular private file"
            );
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}
fn read_private(path: &Path, max: usize) -> Result<SecretBytes> {
    ensure!(exists(path)?, "Private file not found");
    let f = fs::File::open(path)?;
    let meta = f.metadata()?;
    #[cfg(unix)]
    ensure!(
        meta.permissions().mode() & 0o077 == 0,
        "Private file must have permissions 0600"
    );
    let mut bytes = Zeroizing::new(Vec::new());
    f.take((max + 1) as u64).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= max, "Private file exceeds limit");
    Ok(bytes)
}
fn parse_vault(bytes: &[u8]) -> Result<Vault> {
    let v: Vault = serde_json::from_slice(bytes).map_err(|_| anyhow!("Invalid vault file"))?;
    ensure!(
        v.version == VERSION
            && v.id.get_version_num() == 4
            && v.peer.parse::<libp2p::PeerId>().is_ok(),
        "Unsupported or invalid vault"
    );
    ensure!(B64.decode(&v.salt)?.len() == 16, "Invalid vault salt");
    Ok(v)
}
fn read_vault(root: &Path) -> Result<Vault> {
    parse_vault(&read_private(&root.join(FILE), MAX_VAULT)?)
}
fn random<const N: usize>() -> [u8; N] {
    let mut v = [0; N];
    OsRng.fill_bytes(&mut v);
    v
}
fn password_key(password: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    ensure!(
        (12..=512).contains(&password.len()),
        "Password or recovery code must contain 12–512 UTF-8 bytes"
    );
    let params = Params::new(MEM_KIB, ITER, LANES, Some(32))
        .map_err(|_| anyhow!("Invalid KDF parameters"))?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, &mut *key)
        .map_err(|_| anyhow!("Key derivation failed"))?;
    Ok(key)
}
fn aad(v: &Vault, domain: &str) -> Vec<u8> {
    format!("p2pchat/local-vault/v1\0{domain}\0{}\0{}", v.id, v.peer).into_bytes()
}
fn seal(key: &[u8], plain: &[u8], aad: &[u8]) -> Result<Sealed> {
    let nonce = random::<24>();
    let cipher =
        XChaCha20Poly1305::new_from_slice(key).map_err(|_| anyhow!("Invalid wrapping key"))?;
    let bytes = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plain, aad })
        .map_err(|_| anyhow!("Vault encryption failed"))?;
    Ok(Sealed {
        nonce: B64.encode(nonce),
        ciphertext: B64.encode(bytes),
    })
}
fn open(key: &[u8], sealed: &Sealed, aad: &[u8]) -> Result<SecretBytes> {
    let nonce = B64.decode(&sealed.nonce)?;
    ensure!(nonce.len() == 24, "Invalid vault nonce");
    let bytes = B64.decode(&sealed.ciphertext)?;
    let cipher =
        XChaCha20Poly1305::new_from_slice(key).map_err(|_| anyhow!("Invalid wrapping key"))?;
    Ok(Zeroizing::new(
        cipher
            .decrypt(XNonce::from_slice(&nonce), Payload { msg: &bytes, aad })
            .map_err(|_| anyhow!("Incorrect unlock credential or damaged vault"))?,
    ))
}
impl Keys {
    fn encode(&self) -> Result<SecretBytes> {
        ensure!(
            self.0[0].len() <= 256 && self.0[1..].iter().all(|b| b.len() == 32),
            "Invalid vault keys"
        );
        let mut bytes = Zeroizing::new(Vec::new());
        bytes.extend_from_slice(&(self.0[0].len() as u16).to_be_bytes());
        for b in &self.0 {
            bytes.extend_from_slice(b);
        }
        Ok(bytes)
    }
    fn decode(bytes: &[u8], peer: &str) -> Result<Self> {
        ensure!(bytes.len() >= 2, "Invalid key bundle");
        let n = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
        ensure!(
            n <= 256 && bytes.len() == 2 + n + 96,
            "Invalid key bundle length"
        );
        let id = Keypair::from_protobuf_encoding(&bytes[2..2 + n])
            .map_err(|_| anyhow!("Invalid vault identity"))?;
        ensure!(
            id.public().to_peer_id().to_string() == peer,
            "Vault identity mismatch"
        );
        Ok(Self([
            Zeroizing::new(bytes[2..2 + n].to_vec()),
            Zeroizing::new(bytes[2 + n..34 + n].to_vec()),
            Zeroizing::new(bytes[34 + n..66 + n].to_vec()),
            Zeroizing::new(bytes[66 + n..98 + n].to_vec()),
        ]))
    }
}
fn existing_keys(root: &Path) -> Result<Keys> {
    let id = if exists(&root.join(NAMES[0]))? {
        read_private(&root.join(NAMES[0]), 256)?
    } else {
        ensure!(
            !["inbox.db", "outbox.db", "self.contact"]
                .iter()
                .any(|f| root.join(f).exists()),
            "Existing account identity is missing; refusing to generate a replacement"
        );
        Zeroizing::new(Keypair::generate_ed25519().to_protobuf_encoding()?)
    };
    let mut keys = Keys([
        id,
        Zeroizing::new(vec![]),
        Zeroizing::new(vec![]),
        Zeroizing::new(vec![]),
    ]);
    for (i, name) in NAMES.iter().enumerate().skip(1) {
        let path = root.join(name);
        keys.0[i] = if exists(&path)? {
            read_private(&path, 32)?
        } else {
            if i == 1 {
                ensure!(
                    !root.join("self.contact").exists(),
                    "Existing recipient encryption key missing"
                );
            }
            if i == 2 && root.join("outbox.db").exists() {
                let db = rusqlite::Connection::open_with_flags(
                    root.join("outbox.db"),
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
                )?;
                let table:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='outbox_previews')",[],|r|r.get(0))?;
                if table {
                    let n: i64 =
                        db.query_row("SELECT count(*) FROM outbox_previews", [], |r| r.get(0))?;
                    ensure!(n == 0, "Existing sender preview key missing");
                }
            }
            if i == 3 && root.join("social-queue").exists() {
                ensure!(
                    fs::read_dir(root.join("social-queue"))?.next().is_none(),
                    "Existing social encryption key missing"
                );
            }
            Zeroizing::new(random::<32>().to_vec())
        };
        ensure!(keys.0[i].len() == 32, "Invalid existing X25519 key");
    }
    Ok(keys)
}
pub fn info(root: &Path) -> Result<VaultInfo> {
    if !root.exists() {
        return Ok(VaultInfo {
            state: "new".into(),
            id: None,
            peer: None,
            native: false,
            plaintext_remaining: false,
        });
    }
    let root = private_root(root, false)?;
    let mut remaining = false;
    for name in NAMES {
        remaining |= exists(&root.join(name))?;
    }
    if exists(&root.join(FILE))? {
        let v = read_vault(&root)?;
        let fingerprint = fingerprint(&v)?;
        let unlocked = cache()
            .lock()
            .map_err(|_| anyhow!("Vault lock poisoned"))?
            .get(&root)
            .is_some_and(|entry| entry.fingerprint == fingerprint);
        Ok(VaultInfo {
            state: if unlocked { "unlocked" } else { "locked" }.into(),
            id: Some(v.id.to_string()),
            peer: Some(v.peer),
            native: v.native.is_some(),
            plaintext_remaining: remaining,
        })
    } else {
        let identity = exists(&root.join(NAMES[0]))?;
        ensure!(
            identity
                || !["inbox.db", "outbox.db", "self.contact"]
                    .iter()
                    .any(|f| root.join(f).exists()),
            "Existing identity missing"
        );
        Ok(VaultInfo {
            state: if identity { "legacy" } else { "new" }.into(),
            id: None,
            peer: None,
            native: false,
            plaintext_remaining: remaining,
        })
    }
}
pub fn new_id() -> String {
    Uuid::new_v4().to_string()
}
pub fn recovery_code() -> String {
    B64.encode(random::<32>())
}
fn publish(root: &Path, v: &Vault) -> Result<()> {
    let path = root.join(FILE);
    let temp = root.join(format!("vault-{}.tmp", Uuid::new_v4()));
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    o.mode(0o600);
    let result = (|| -> Result<()> {
        let mut f = o.open(&temp)?;
        f.write_all(&serde_json::to_vec(v)?)?;
        f.sync_all()?;
        // No-clobber commit even when another process wins a setup race.
        fs::hard_link(&temp, &path).context("Vault already exists or could not be committed")?;
        #[cfg(unix)]
        fs::File::open(root)?.sync_all()?;
        ensure!(
            fingerprint(&read_vault(root)?)? == fingerprint(v)?,
            "Committed vault readback mismatch"
        );
        Ok(())
    })();
    let _ = fs::remove_file(&temp);
    result
}
pub fn enroll(root: &Path, id: &str, password: &str, native: Option<&[u8]>) -> Result<String> {
    let _setup = SETUP
        .lock()
        .map_err(|_| anyhow!("Vault setup lock poisoned"))?;
    let root = private_root(root, true)?;
    ensure!(!exists(&root.join(FILE))?, "Vault already exists");
    let id: Uuid = id.parse()?;
    ensure!(id.get_version_num() == 4, "Invalid vault ID");
    if let Some(key) = native {
        ensure!(key.len() == 32, "Invalid system credential");
    }
    let keys = existing_keys(&root)?;
    let identity = Keypair::from_protobuf_encoding(&keys.0[0])
        .map_err(|_| anyhow!("Invalid existing identity"))?;
    let peer = identity.public().to_peer_id().to_string();
    let salt = random::<16>();
    let master = Zeroizing::new(random::<32>());
    let password_key = password_key(password, &salt)?;
    let blank = Sealed {
        nonce: String::new(),
        ciphertext: String::new(),
    };
    let mut v = Vault {
        version: VERSION,
        id,
        peer: peer.clone(),
        salt: B64.encode(salt),
        password: blank.clone(),
        native: None,
        keys: blank,
    };
    v.password = seal(&*password_key, &*master, &aad(&v, "password"))?;
    v.native = native
        .map(|n| seal(n, &*master, &aad(&v, "system")))
        .transpose()?;
    v.keys = seal(&*master, &keys.encode()?, &aad(&v, "keys"))?;
    // Verify both wrapping slots and the key bundle before publishing.
    for (slot, k, domain) in std::iter::once((&v.password, password_key.as_slice(), "password"))
        .chain(v.native.as_ref().zip(native).map(|(s, k)| (s, k, "system")))
    {
        let master2 = open(k, slot, &aad(&v, domain))?;
        let verified = Keys::decode(&open(&master2, &v.keys, &aad(&v, "keys"))?, &peer)?;
        ensure!(
            verified
                .0
                .iter()
                .zip(&keys.0)
                .all(|(a, b)| a.as_slice() == b.as_slice()),
            "Vault verification failed"
        );
    }
    publish(&root, &v)?;
    cache()
        .lock()
        .map_err(|_| anyhow!("Vault lock poisoned"))?
        .insert(
            root,
            Cached {
                keys,
                fingerprint: fingerprint(&v)?,
            },
        );
    Ok(peer)
}
pub fn unlock(root: &Path, password: Option<&str>, native: Option<&[u8]>) -> Result<String> {
    let root = private_root(root, false)?;
    let v = read_vault(&root)?;
    ensure!(
        password.is_some() != native.is_some(),
        "Provide exactly one unlock credential"
    );
    let master = if let Some(password) = password {
        let key = password_key(password, &B64.decode(&v.salt)?)?;
        open(&*key, &v.password, &aad(&v, "password"))?
    } else {
        let key = native.context("Missing system credential")?;
        open(
            key,
            v.native.as_ref().context("No system unlock slot")?,
            &aad(&v, "system"),
        )?
    };
    ensure!(master.len() == 32, "Invalid vault master key");
    let keys = Keys::decode(&open(&master, &v.keys, &aad(&v, "keys"))?, &v.peer)?;
    cache()
        .lock()
        .map_err(|_| anyhow!("Vault lock poisoned"))?
        .insert(
            root,
            Cached {
                keys,
                fingerprint: fingerprint(&v)?,
            },
        );
    Ok(v.peer)
}
/// Copy the encrypted key vault only. No unlocked key material or message history.
pub fn export(root: &Path, output: &Path) -> Result<()> {
    let root = private_root(root, false)?;
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    ensure!(
        !fs::canonicalize(parent)?.starts_with(&root),
        "Backup outside the active profile directory"
    );
    let bytes = read_private(&root.join(FILE), MAX_VAULT)?;
    let _ = read_vault(&root)?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut f = options.open(output)?;
    f.write_all(&bytes)?;
    f.sync_all()?;
    Ok(())
}
/// Restore an encrypted backup into a new empty account only. This
/// deliberately restores the existing peer identity, not a new device
/// certificate. Never operate the original and recovered identity together.
pub fn restore(root: &Path, backup: &Path, password: &str) -> Result<String> {
    let _setup = SETUP
        .lock()
        .map_err(|_| anyhow!("Vault setup lock poisoned"))?;
    let root = private_root(root, true)?;
    ensure!(
        info(&root)?.state == "new",
        "Restore requires a fresh profile; no overwrite"
    );
    ensure!(
        !NAMES.iter().any(|n| root.join(n).exists()),
        "Existing key material; refusing restore"
    );
    ensure!(exists(backup)?, "Encrypted vault backup not found");
    let mut data = Zeroizing::new(Vec::new());
    fs::File::open(backup)?
        .take((MAX_VAULT + 1) as u64)
        .read_to_end(&mut data)?;
    ensure!(data.len() <= MAX_VAULT, "Backup too large");
    let mut v = parse_vault(&data)?;
    let key = password_key(password, &B64.decode(&v.salt)?)?;
    let master = open(&*key, &v.password, &aad(&v, "password"))?;
    let keys = Keys::decode(&open(&master, &v.keys, &aad(&v, "keys"))?, &v.peer)?;
    // A device-local Keychain item is not portable. Do not retain a stale
    // native slot on recovery; the password/recovery slot is still valid.
    v.native = None;
    publish(&root, &v)?;
    cache()
        .lock()
        .map_err(|_| anyhow!("Vault lock poisoned"))?
        .insert(
            root,
            Cached {
                keys,
                fingerprint: fingerprint(&v)?,
            },
        );
    Ok(v.peer)
}
pub(crate) fn archive_seal(root: &Path, password: &str, plain: &[u8]) -> Result<Vec<u8>> {
    let v = read_vault(root)?;
    let key = password_key(password, &B64.decode(&v.salt)?)?;
    let master = open(&*key, &v.password, &aad(&v, "password"))?;
    Keys::decode(&open(&master, &v.keys, &aad(&v, "keys"))?, &v.peer)?;
    let salt = random::<16>();
    let nonce = random::<24>();
    let k = password_key(password, &salt)?;
    let mut header = b"P2PCHAT-PROFILE-V1\0".to_vec();
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    let bytes = XChaCha20Poly1305::new((&*k).into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plain,
                aad: &header,
            },
        )
        .map_err(|_| anyhow!("Profile encryption failed"))?;
    header.extend_from_slice(&bytes);
    Ok(header)
}
pub(crate) fn archive_open(password: &str, bytes: &[u8]) -> Result<SecretBytes> {
    let magic = b"P2PCHAT-PROFILE-V1\0";
    let n = magic.len();
    ensure!(
        bytes.starts_with(magic) && bytes.len() >= n + 16 + 24 + 16,
        "Invalid profile archive"
    );
    let k = password_key(password, &bytes[n..n + 16])?;
    Ok(Zeroizing::new(
        XChaCha20Poly1305::new((&*k).into())
            .decrypt(
                XNonce::from_slice(&bytes[n + 16..n + 40]),
                Payload {
                    msg: &bytes[n + 40..],
                    aad: &bytes[..n + 40],
                },
            )
            .map_err(|_| anyhow!("Incorrect password or damaged profile archive"))?,
    ))
}
pub fn lock(root: &Path) -> Result<()> {
    let root = private_root(root, false)?;
    cache()
        .lock()
        .map_err(|_| anyhow!("Vault lock poisoned"))?
        .remove(&root);
    Ok(())
}
// Call only after explicit user authorization and verified unlock. If a prior
// migration was interrupted, allow retry, but never delete mismatched files.
pub fn remove_legacy_keys(root: &Path) -> Result<usize> {
    let _setup = SETUP
        .lock()
        .map_err(|_| anyhow!("Vault setup lock poisoned"))?;
    let root = private_root(root, false)?;
    let committed = read_vault(&root)?;
    #[cfg(unix)]
    fs::File::open(&root)?.sync_all()?;
    let cache = cache().lock().map_err(|_| anyhow!("Vault lock poisoned"))?;
    let entry = cache.get(&root).context("Unlock vault before cleanup")?;
    ensure!(
        entry.fingerprint == fingerprint(&committed)?,
        "Vault changed after unlock; refusing legacy key cleanup"
    );
    let keys = &entry.keys;
    let mut paths = Vec::new();
    for (i, name) in NAMES.iter().enumerate() {
        let p = root.join(name);
        if exists(&p)? {
            ensure!(
                read_private(&p, 256)?.as_slice() == keys.0[i].as_slice(),
                "Legacy key differs from vault; refusing removal"
            );
            paths.push(p);
        }
    }
    for p in &paths {
        fs::remove_file(p)?;
    }
    #[cfg(unix)]
    fs::File::open(&root)?.sync_all()?;
    Ok(paths.len())
}
pub(crate) fn key_for(path: &Path) -> Result<Option<SecretBytes>> {
    let Some(index) = path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| NAMES.iter().position(|x| *x == n))
    else {
        return Ok(None);
    };
    let root = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if !exists(&root.join(FILE))? {
        return Ok(None);
    }
    let root = private_root(root, false)?;
    let cache = cache().lock().map_err(|_| anyhow!("Vault lock poisoned"))?;
    let entry = cache
        .get(&root)
        .context("Profile is locked; unlock the local key vault")?;
    ensure!(
        entry.fingerprint == fingerprint(&read_vault(&root)?)?,
        "Vault changed after unlock; restart and unlock"
    );
    Ok(Some(Zeroizing::new(entry.keys.0[index].to_vec())))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn new_vault_and_backup_recovery_without_plaintext_keys() {
        let base = std::env::temp_dir().join(format!("p2pchat-vault-backup-{}", Uuid::new_v4()));
        let root = base.join("original");
        let restored = base.join("restored");
        let password = recovery_code();
        let peer = enroll(&root, &new_id(), &password, None).unwrap();
        assert_eq!(info(&root).unwrap().state, "unlocked");
        assert_eq!(remove_legacy_keys(&root).unwrap(), 0);
        let client = crate::client::Client::open(root.clone(), vec![]).unwrap();
        assert_eq!(client.peer_id(), peer);
        for n in NAMES {
            assert!(!root.join(n).exists());
        }
        let backup = base.join("backup.json");
        export(&root, &backup).unwrap();
        assert!(export(&root, &backup).is_err());
        drop(client);
        lock(&root).unwrap();
        assert!(restore(&restored, &backup, "wrong-only-password").is_err());
        assert!(!restored.join(FILE).exists());
        assert_eq!(restore(&restored, &backup, &password).unwrap(), peer);
        assert!(restore(&restored, &backup, &password).is_err());
        lock(&restored).unwrap();
        assert_eq!(info(&restored).unwrap().state, "locked");
        assert_eq!(unlock(&restored, Some(&password), None).unwrap(), peer);
        assert_eq!(
            crate::client::Client::open(restored.clone(), vec![])
                .unwrap()
                .peer_id(),
            peer
        );
        lock(&restored).unwrap();
        fs::remove_dir_all(base).unwrap();
    }
    #[test]
    fn migration_preserves_existing_encrypted_message_preview() {
        let base = std::env::temp_dir().join(format!("p2pchat-vault-history-{}", Uuid::new_v4()));
        let a = crate::client::Client::open(base.join("alice"), vec![]).unwrap();
        let b = crate::client::Client::open(base.join("bob"), vec![]).unwrap();
        let fake = Keypair::generate_ed25519().public().to_peer_id();
        let descriptor = b
            .create_contact(
                vec![format!("/ip4/127.0.0.1/tcp/2345/p2p/{fake}")],
                vec![a.peer_id()],
            )
            .unwrap();
        a.import_contact(&b.peer_id(), &descriptor).unwrap();
        let id = a
            .prepare(&b.peer_id(), "vault encrypted history fixture")
            .unwrap();
        let owner = a.peer_id();
        let remote = b.peer_id();
        drop(a);
        let root = base.join("alice");
        let password = recovery_code();
        assert_eq!(enroll(&root, &new_id(), &password, None).unwrap(), owner);
        assert_eq!(remove_legacy_keys(&root).unwrap(), 2);
        lock(&root).unwrap();
        unlock(&root, Some(&password), None).unwrap();
        let a = crate::client::Client::open(root.clone(), vec![]).unwrap();
        let history = a.history(&remote).unwrap();
        assert_eq!(history[0].id, id);
        assert_eq!(
            history[0].text.as_deref(),
            Some("vault encrypted history fixture")
        );
        assert_eq!(a.conversations().unwrap()[0].peer, remote);
        drop(a);
        lock(&root).unwrap();
        fs::remove_dir_all(base).unwrap();
    }
    #[test]
    fn migration_unlock_and_native_slot_preserve_identity() {
        let root = std::env::temp_dir().join(format!("p2pchat-vault-{}", Uuid::new_v4()));
        let client = crate::client::Client::open(root.clone(), vec![]).unwrap();
        let peer = client.peer_id();
        client.set_username("vault-test").unwrap();
        let secret =
            crate::offline_crypto::create_or_load_secret(&root.join("encryption.key")).unwrap();
        use hpke::Serializable;
        let original = secret.to_bytes();
        drop(client);
        let pass = "test-only-long-recovery";
        let native = random::<32>();
        assert_eq!(enroll(&root, &new_id(), pass, Some(&native)).unwrap(), peer);
        assert!(info(&root).unwrap().plaintext_remaining);
        lock(&root).unwrap();
        assert!(crate::client::Client::open(root.clone(), vec![]).is_err());
        assert!(unlock(&root, Some("incorrect-password"), None).is_err());
        assert!(unlock(&root, None, Some(&[0; 32])).is_err());
        assert_eq!(unlock(&root, None, Some(&native)).unwrap(), peer);
        assert_eq!(remove_legacy_keys(&root).unwrap(), 2);
        assert!(!info(&root).unwrap().plaintext_remaining);
        lock(&root).unwrap();
        assert!(crate::identity::load_or_create(&root.join("identity.key")).is_err());
        assert_eq!(unlock(&root, Some(pass), None).unwrap(), peer);
        let client = crate::client::Client::open(root.clone(), vec![]).unwrap();
        assert_eq!(client.peer_id(), peer);
        assert_eq!(client.username().unwrap(), "vault-test");
        assert_eq!(
            crate::offline_crypto::load_secret(&root.join("encryption.key"))
                .unwrap()
                .to_bytes(),
            original
        );
        assert!(!root.join("identity.key").exists());
        assert!(!root.join("encryption.key").exists());
        lock(&root).unwrap();
        fs::remove_dir_all(root).unwrap();
    }
}
