//! Terminal account enrollment. The same public registration marker used by
//! the GUI is only a profile completion indicator, never an unlock credential.
use crate::{client::Client, social, vault};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::{
    fs,
    io::{self, BufRead, IsTerminal, Read, Write},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const MARKER: &str = "registration-v1.json";
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    version: u8,
    peer: String,
}

pub(crate) fn complete(root: &Path, peer: &str) -> Result<bool> {
    if !root.join("username").is_file()
        || social::local_display_name(&root.join("display-name"))?.is_none()
    {
        return Ok(false);
    }
    social::local_name(&root.join("username"))?;
    let bytes = match social::read_bounded(&root.join(MARKER), 1024) {
        Ok(b) => b,
        Err(e)
            if e.downcast_ref::<io::Error>()
                .is_some_and(|x| x.kind() == io::ErrorKind::NotFound) =>
        {
            return Ok(false)
        }
        Err(e) => return Err(e),
    };
    let Ok(record) = serde_json::from_slice::<Registration>(&bytes) else {
        return Ok(false);
    };
    Ok(record.version == 2 && record.peer == peer)
}

// This lock serializes new terminal sessions and migration tools. Existing
// older binaries and the separate GUI profile do not participate in it.
pub(crate) fn lock_profile(root: &Path) -> Result<fs::File> {
    let mut dirs = fs::DirBuilder::new();
    dirs.recursive(true);
    #[cfg(unix)]
    dirs.mode(0o700);
    dirs.create(root)?;
    let meta = fs::symlink_metadata(root)?;
    ensure!(
        meta.is_dir() && !meta.file_type().is_symlink(),
        "Expected private profile directory"
    );
    #[cfg(unix)]
    ensure!(
        meta.permissions().mode() & 0o077 == 0,
        "Profile directory must be private (0700)"
    );
    let path = root.join("terminal-session.lock");
    if let Ok(m) = fs::symlink_metadata(&path) {
        ensure!(
            m.is_file() && !m.file_type().is_symlink(),
            "Invalid profile lock"
        );
    }
    let mut opt = fs::OpenOptions::new();
    opt.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    opt.mode(0o600);
    let file = opt.open(path)?;
    #[cfg(unix)]
    ensure!(
        file.metadata()?.permissions().mode() & 0o077 == 0,
        "Profile lock must be private"
    );
    file.try_lock()
        .map_err(|e| anyhow::anyhow!("Profile already in use or cannot lock: {e}"))?;
    Ok(file)
}
fn interactive() -> Result<()> {
    ensure!(
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        "Interactive terminal required: run terminal register or chat directly in a TTY"
    );
    Ok(())
}
fn prompt(label: &str, default: Option<&str>) -> Result<String> {
    interactive()?;
    match default {
        Some(d) => print!("{label} [{}]: ", d.escape_debug()),
        None => print!("{label}: "),
    }
    io::stdout().flush()?;
    let mut line = String::new();
    let count = io::stdin().lock().take(1025).read_line(&mut line)?;
    ensure!(
        count > 0 && count <= 1024 && line.ends_with('\n'),
        "Input cancelled or too long"
    );
    let value = line.trim();
    Ok(if value.is_empty() {
        default.unwrap_or("").to_owned()
    } else {
        value.to_owned()
    })
}
fn profile_fields(root: &Path) -> Result<(String, String)> {
    let prior = if root.join("username").is_file() {
        Some(social::local_name(&root.join("username"))?)
    } else {
        None
    };
    let previous_display = social::local_display_name(&root.join("display-name"))?;
    let username = loop {
        let value = prompt(
            "Username (3-24 lowercase letters/digits/_/-)",
            prior.as_deref(),
        )?;
        match social::validate_name(&value) {
            Ok(()) => break value,
            Err(e) => println!("Invalid username: {e}"),
        }
    };
    let display = loop {
        let value = prompt(
            "Display name (Unicode, 1-32 characters)",
            previous_display.as_deref(),
        )?;
        match social::validate_display_name(&value) {
            Ok(()) => break value,
            Err(e) => println!("Invalid display name: {e}"),
        }
    };
    Ok((username, display))
}
fn confirm(message: &str) -> Result<()> {
    println!("{message}");
    ensure!(prompt("Type YES to confirm", None)? == "YES", "Cancelled");
    Ok(())
}
fn record(root: &Path, ips: Vec<String>, name: &str, display: &str) -> Result<Client> {
    social::validate_name(name)?;
    social::validate_display_name(display)?;
    let info = vault::info(root)?;
    ensure!(
        info.state == "unlocked" && !info.plaintext_remaining,
        "Account must be unlocked and migration complete"
    );
    let client = Client::open(root.to_owned(), ips)?;
    client.set_display_name(display)?;
    client.set_username(name)?;
    let peer = client.peer_id();
    social::atomic_private(
        &root.join(MARKER),
        &serde_json::to_vec(&Registration {
            version: 2,
            peer: peer.clone(),
        })?,
    )?;
    #[cfg(unix)]
    fs::File::open(root)?.sync_all()?;
    ensure!(complete(root, &peer)?, "Registration readback failed");
    Ok(client)
}
pub(crate) fn enter(root: PathBuf, ips: Vec<String>) -> Result<Client> {
    ensure!(
        !crate::device::is_device_profile(&root),
        "Device authorization is experimental; secondary profiles cannot start chat"
    );
    let initial = vault::info(&root)?;
    if matches!(initial.state.as_str(), "new" | "legacy") {
        interactive()?;
        println!(
            "\nP2PChat | {}",
            if initial.state == "new" {
                "Create account / 注册账号"
            } else {
                "Protect existing account / 完善注册"
            }
        );
        println!("Names may repeat. The full username#PeerID is the verified identity.");
        let (name, display) = profile_fields(&root)?;
        confirm("Set up local password protection. Existing identity, contacts and history will be retained. Close any older client using this profile. Keep your password and encrypted backup.")?;
        let password = Zeroizing::new(rpassword::prompt_password(
            "Set local password (at least 12 UTF-8 bytes): ",
        )?);
        let repeat = Zeroizing::new(rpassword::prompt_password("Repeat local password: ")?);
        ensure!(
            *password == *repeat,
            "Passwords differ; account not created"
        );
        ensure!(
            (12..=512).contains(&password.len()),
            "Password must contain 12-512 UTF-8 bytes"
        );
        let peer = vault::enroll(&root, &vault::new_id(), &password, None)?;
        vault::remove_legacy_keys(&root)?;
        let client = record(&root, ips, &name, &display)?;
        ensure!(
            client.peer_id() == peer,
            "Identity mismatch after enrollment"
        );
        println!("ACCOUNT_REGISTERED {}", client.handle()?);
        println!("Save an encrypted vault backup. There is no central password reset.");
        return Ok(client);
    }
    if initial.state == "locked" {
        interactive()?;
        println!("\nP2PChat | Login / 登录账号");
        if root.join("username").is_file() {
            println!("Username: {}", social::local_name(&root.join("username"))?);
        }
        if let Some(display) = social::local_display_name(&root.join("display-name"))? {
            println!("Display name: {}", display.escape_debug());
        }
        crate::terminal::unlock_profile(&root)?;
    }
    let info = vault::info(&root)?;
    ensure!(info.state == "unlocked", "Unlock the account first");
    if info.plaintext_remaining {
        confirm(
            "Finish interrupted migration: remove only verified matching legacy private keys.",
        )?;
        vault::remove_legacy_keys(&root)?;
    }
    let peer = info.peer.context("Missing account identity")?;
    let client = if complete(&root, &peer)? {
        Client::open(root, ips)?
    } else {
        println!("Complete account profile / 完善账号资料");
        let (name, display) = profile_fields(&root)?;
        let client = record(&root, ips, &name, &display)?;
        println!("ACCOUNT_REGISTERED {}", client.handle()?);
        client
    };
    println!("LOGIN_SUCCESS {}", client.handle()?);
    Ok(client)
}
