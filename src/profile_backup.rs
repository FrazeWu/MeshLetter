//! Whole-profile encrypted archive. Explicit allowlist, no arbitrary archive
//! extraction, no raw keys, no overwrites. Restore into a new private directory.
use crate::{device, social, vault};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    path::Path,
};
use uuid::Uuid;
use zeroize::Zeroizing;

const MAX_BYTES: usize = 32 * 1024 * 1024;
const MAX_ENCODED: usize = 48 * 1024 * 1024;
const MAX_FILES: usize = 2048;
const ROOT_FILES: &[&str] = &[
    "vault.json",
    "username",
    "display-name",
    "registration-v1.json",
    "self.contact",
    "inbox.db",
    "outbox.db",
    "device-request-v1.json",
    "device-registry-v1.db",
    "device-cache-v1.sealed",
    "direct-device-v1.sealed",
    "legacy-history-v1.sealed",
    "settings.json",
    "direct-settings.json",
    "registry-recovery-required",
    "root-authority-only",
];
const SUBDIRS: &[&str] = &[
    "contacts",
    "friend-cards",
    "friend-requests",
    "friend-policy",
    "revoked-contacts",
    "social-queue",
    "files",
];
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Archive {
    version: u8,
    peer: String,
    account: String,
    role: String,
    registry: Option<String>,
    files: BTreeMap<String, String>,
}
fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name != "."
        && name != ".."
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
fn transfer_dir(name: &str) -> bool {
    safe_name(name)
        && name.len() > 37
        && name.as_bytes().get(name.len() - 37) == Some(&b'-')
        && name[..name.len() - 37].parse::<libp2p::PeerId>().is_ok()
        && Uuid::parse_str(&name[name.len() - 36..]).is_ok()
}
fn allowed(name: &str) -> bool {
    let parts = name.split('/').collect::<Vec<_>>();
    if !parts.iter().all(|p| safe_name(p)) {
        return false;
    }
    match parts.as_slice() {
        [n] => ROOT_FILES.contains(n),
        [d, f] => SUBDIRS.contains(d) && *d != "files" && f.ends_with(".json"),
        ["files", id, f] => {
            transfer_dir(id)
                && (*f == "meta.json"
                    || f.strip_suffix(".bin")
                        .is_some_and(|i| i.parse::<usize>().is_ok()))
        }
        _ => false,
    }
}
fn private_file(path: &Path) -> Result<fs::File> {
    let m = fs::symlink_metadata(path)?;
    ensure!(
        m.is_file() && !m.file_type().is_symlink(),
        "Backup refuses nonregular file"
    );
    #[cfg(unix)]
    ensure!(
        m.permissions().mode() & 0o022 == 0,
        "Backup refuses group/world writable file"
    );
    Ok(fs::File::open(path)?)
}
fn read_file(path: &Path, max: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut data = Zeroizing::new(Vec::new());
    private_file(path)?
        .take((max + 1) as u64)
        .read_to_end(&mut data)?;
    ensure!(data.len() <= max, "Profile backup size exceeded");
    Ok(data)
}
fn put(
    root: &Path,
    rel: &str,
    files: &mut BTreeMap<String, String>,
    used: &mut usize,
) -> Result<()> {
    ensure!(allowed(rel), "Unsupported profile file");
    let bytes = read_file(&root.join(rel), MAX_BYTES.saturating_sub(*used))?;
    *used += bytes.len();
    ensure!(
        files.len() < MAX_FILES,
        "Profile backup file quota exceeded"
    );
    files.insert(rel.into(), B64.encode(bytes.as_slice()));
    Ok(())
}
fn collect(root: &Path) -> Result<BTreeMap<String, String>> {
    let mut files = BTreeMap::new();
    let mut used = 0;
    for name in ROOT_FILES {
        let path = root.join(name);
        if path.exists() {
            put(root, name, &mut files, &mut used)?;
        }
        // A live SQLite journal would make a filesystem copy ambiguous.
        if name.ends_with(".db") {
            for suffix in ["-journal", "-wal", "-shm"] {
                ensure!(
                    !root.join(format!("{name}{suffix}")).exists(),
                    "Stop all profile writers before backup"
                );
            }
        }
    }
    for sub in SUBDIRS {
        let path = root.join(sub);
        if !path.exists() {
            continue;
        }
        let m = fs::symlink_metadata(&path)?;
        ensure!(
            m.is_dir() && !m.file_type().is_symlink(),
            "Invalid profile folder"
        );
        for e in fs::read_dir(&path)? {
            let e = e?;
            let name = e
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("Invalid profile filename"))?;
            if *sub == "files" {
                ensure!(
                    e.file_type()?.is_dir() && transfer_dir(&name),
                    "Unexpected transfer folder"
                );
                for part in fs::read_dir(e.path())? {
                    let part = part?;
                    let f = part
                        .file_name()
                        .into_string()
                        .map_err(|_| anyhow::anyhow!("Invalid transfer filename"))?;
                    put(root, &format!("{sub}/{name}/{f}"), &mut files, &mut used)?;
                }
            } else {
                put(root, &format!("{sub}/{name}"), &mut files, &mut used)?;
            }
        }
    }
    ensure!(files.contains_key("vault.json"), "Missing vault");
    Ok(files)
}
fn make_private_dir(path: &Path) -> Result<()> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    b.mode(0o700);
    b.create(path)?;
    Ok(())
}
fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut opt = fs::OpenOptions::new();
    opt.create_new(true).write(true);
    #[cfg(unix)]
    opt.mode(0o600);
    let mut f = opt.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}
fn read_archive(path: &Path) -> Result<Vec<u8>> {
    let m = fs::symlink_metadata(path)?;
    ensure!(
        m.is_file() && !m.file_type().is_symlink() && m.len() <= MAX_ENCODED as u64,
        "Invalid profile archive file"
    );
    let mut data = Vec::new();
    fs::File::open(path)?
        .take((MAX_ENCODED + 1) as u64)
        .read_to_end(&mut data)?;
    ensure!(data.len() <= MAX_ENCODED, "Archive too large");
    Ok(data)
}
pub fn export(root: &Path, output: &Path, password: &str) -> Result<usize> {
    let _lock = crate::registration::lock_profile(root)?;
    let v = vault::info(root)?;
    ensure!(
        v.state == "unlocked" && !v.plaintext_remaining,
        "Unlock fully protected profile first"
    );
    let peer = v.peer.context("Missing identity")?;
    let (role, account) = if device::is_device_profile(root) {
        ("device", device::request_info(root)?.account)
    } else {
        ("root", peer.clone())
    };
    let registry = device::backup_registry(root)?;
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    ensure!(
        !fs::canonicalize(parent)?.starts_with(fs::canonicalize(root)?),
        "Backup outside profile"
    );
    let files = collect(root)?;
    let count = files.len();
    let archive = Archive {
        version: 1,
        peer,
        account,
        role: role.into(),
        registry,
        files,
    };
    let plain = Zeroizing::new(serde_json::to_vec(&archive)?);
    ensure!(
        plain.len() <= MAX_ENCODED - 128,
        "Profile archive exceeds limit"
    );
    let encrypted = vault::archive_seal(root, password, &plain)?;
    write_new(output, &encrypted)?;
    #[cfg(unix)]
    fs::File::open(parent)?.sync_all()?;
    Ok(count)
}
/// The latest registry must come from an independently trusted source. A
/// recovered root without one stays fenced from signing any device grants.
pub fn restore(
    root: &Path,
    backup: &Path,
    password: &str,
    latest: Option<&Path>,
) -> Result<String> {
    restore_role(root, backup, password, latest, None)
}
pub fn restore_role(
    root: &Path,
    backup: &Path,
    password: &str,
    latest: Option<&Path>,
    role: Option<&str>,
) -> Result<String> {
    ensure!(
        !root.exists(),
        "Restore requires a new nonexistent profile directory"
    );
    let bytes = read_archive(backup)?;
    let plain = vault::archive_open(password, &bytes)?;
    let mut archive: Archive = serde_json::from_slice(&plain)?;
    ensure!(
        archive.version == 1
            && matches!(archive.role.as_str(), "root" | "device")
            && archive.files.len() <= MAX_FILES
            && archive.files.contains_key("vault.json"),
        "Invalid profile manifest"
    );
    ensure!(
        role.is_none_or(|r| r == archive.role),
        "Archive belongs to another profile role"
    );
    let _: libp2p::PeerId = archive.peer.parse()?;
    let account: libp2p::PeerId = archive.account.parse()?;
    ensure!(
        (archive.role == "device") == archive.files.contains_key("device-request-v1.json")
            && (archive.role != "root" || archive.peer == archive.account),
        "Archive role/identity mismatch"
    );
    let mut used = 0usize;
    for (name, data) in &archive.files {
        ensure!(allowed(name), "Invalid archive path");
        let size = B64.decode(data)?.len();
        used = used.checked_add(size).context("Archive size overflow")?;
        ensure!(used <= MAX_BYTES, "Archive expansion limit");
    }
    let latest = latest.map(device::read_record).transpose()?;
    if let Some(raw) = &latest {
        device::advance_remote_registry(account, archive.registry.as_deref(), raw)?;
    } else if archive.role == "device" && archive.registry.is_some() {
        anyhow::bail!("Recovering a paired device requires a current independently obtained signed account registry");
    }
    let parent = root
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    ensure!(
        parent.is_dir(),
        "Create the destination parent directory first"
    );
    let stage = parent.join(format!(".p2pchat-restore-{}", Uuid::new_v4()));
    let mut b = fs::DirBuilder::new();
    #[cfg(unix)]
    b.mode(0o700);
    b.create(&stage)?;
    let result = (|| -> Result<String> {
        let vault_bytes = Zeroizing::new(
            B64.decode(
                archive
                    .files
                    .remove("vault.json")
                    .context("Missing vault")?,
            )?,
        );
        let vault_file = stage.join("vault-restore-input.json");
        write_new(&vault_file, &vault_bytes)?;
        let peer = vault::restore(&stage, &vault_file, password)?;
        ensure!(peer == archive.peer, "Restored identity mismatch");
        fs::remove_file(vault_file)?;
        for (name, encoded) in archive.files {
            let path = stage.join(&name);
            make_private_dir(path.parent().context("Invalid profile path")?)?;
            write_new(&path, &Zeroizing::new(B64.decode(encoded)?))?;
        }
        ensure!(
            device::backup_registry(&stage)? == archive.registry,
            "Registry snapshot mismatch"
        );
        if let Some(raw) = &latest {
            device::recover_registry(&stage, raw)?;
            let fence = stage.join(device::RECOVERY_FENCE);
            if fence.exists() {
                fs::remove_file(fence)?;
            }
        } else if archive.role == "root" {
            social::atomic_private(
                &stage.join(device::RECOVERY_FENCE),
                b"current signed registry required",
            )?;
        }
        vault::lock(&stage)?;
        #[cfg(unix)]
        fs::File::open(&stage)?.sync_all()?;
        ensure!(
            !root.exists(),
            "Destination appeared during restore; refusing overwrite"
        );
        fs::rename(&stage, root)?;
        #[cfg(unix)]
        fs::File::open(parent)?.sync_all()?;
        Ok(peer)
    })();
    if result.is_err() {
        let _ = vault::lock(&stage);
        let _ = fs::remove_dir_all(&stage);
    }
    result
}
