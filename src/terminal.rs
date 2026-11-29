//! Plain interactive terminal client. Uses the same encrypted store as Flutter.
use crate::{
    attachment::MAX_CHUNKED_FILE,
    client::Client,
    delivery::{DeliveryState, DeliveryStatus},
    file_wire::MAX_FILE,
    friend_request::MAX_REQUEST,
    runtime::{file_worker, sender_worker, social_worker},
    social::{self, MAX_FRIEND_CARD},
    vault,
};
use anyhow::{ensure, Context, Result};
use clap::{Args, Subcommand};
use libp2p::Multiaddr;
use rustyline::{
    completion::{Completer, Pair},
    error::ReadlineError,
    highlight::Highlighter,
    hint::Hinter,
    history::DefaultHistory,
    validate::Validator,
    CompletionType, Context as ReadlineContext, Editor, ExternalPrinter, Helper,
};
use serde::Deserialize;
use std::{
    collections::HashMap,
    fs,
    io::{self, BufRead, IsTerminal, Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::sync::mpsc;

#[derive(Args)]
pub(crate) struct Location {
    #[arg(long)]
    data_dir: PathBuf,
    #[arg(long = "lab-ip")]
    lab_ips: Vec<String>,
}
impl Location {
    fn open(self) -> Result<Client> {
        unlock_profile(&self.data_dir)?;
        Client::open(self.data_dir, self.lab_ips)
    }
}
pub(crate) fn unlock_profile(root: &Path) -> Result<()> {
    let info = vault::info(root)?;
    if info.state == "locked" {
        // Password is read from the controlling terminal, never args/env or a log.
        let pass = zeroize::Zeroizing::new(rpassword::prompt_password(
            "Unlock P2PChat (password or recovery code): ",
        )?);
        vault::unlock(root, Some(&pass), None)?;
        if info.plaintext_remaining {
            eprintln!("Warning: legacy key cleanup is incomplete; use terminal cleanup-keys.");
        }
    }
    Ok(())
}
fn confirm_protection(prompt: &str) -> Result<()> {
    ensure!(
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        "Use an interactive terminal"
    );
    print!("{prompt} Type YES to confirm: ");
    io::stdout().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    ensure!(input.trim() == "YES", "Cancelled");
    Ok(())
}
#[derive(Subcommand)]
pub(crate) enum Command {
    /// Experimental independent device pairing and authorization (not chat login).
    Devices {
        #[command(subcommand)]
        command: crate::device_cli::Command,
    },
    /// Register or complete an account interactively without starting chat.
    Register {
        #[command(flatten)]
        location: Location,
    },
    /// Show local account protection status without unlocking.
    VaultInfo {
        #[arg(long)]
        data_dir: PathBuf,
    },
    /// Enroll a password-protected local vault. Existing PeerID is preserved.
    Protect {
        #[arg(long)]
        data_dir: PathBuf,
    },
    /// Finish explicitly authorized legacy key cleanup after unlocking.
    CleanupKeys {
        #[arg(long)]
        data_dir: PathBuf,
    },
    /// Export encrypted vault only (not chat history).
    BackupVault {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Export protected keys, signed state, contacts and encrypted history as one archive.
    BackupProfile {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Restore a full encrypted profile into a new directory.
    RestoreProfile {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        backup: PathBuf,
        #[arg(long)]
        latest_registry: Option<PathBuf>,
    },
    /// Remove a restored root's authorization recovery fence with a current signed registry.
    RecoverRegistry {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        registry: PathBuf,
    },
    /// Recover the identity from an encrypted vault into a new profile.
    RestoreVault {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        backup: PathBuf,
    },
    /// Create or display a local identity.
    Id {
        #[command(flatten)]
        location: Location,
    },
    /// Create signed contact JSON; share only stdout, never keys.
    Share {
        #[command(flatten)]
        location: Location,
        #[arg(long, required = true)]
        mailbox: Vec<String>,
        #[arg(long)]
        allow: Vec<String>,
    },
    /// Import a signed contact JSON via stdin; verify expected PeerID independently.
    Add {
        #[command(flatten)]
        location: Location,
        #[arg(long)]
        peer: String,
    },
    /// Run an interactive terminal session with foreground reception and durable retries.
    Chat {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        config: PathBuf,
        /// Show detailed diagnostic output (plain input mode).
        #[arg(long)]
        debug: bool,
        /// Explicit legacy fixture mode for disposable private-lab tests only.
        /// Cannot bypass a vault or a registered profile.
        #[arg(long, hide = true)]
        lab_unregistered: bool,
    },
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(default)]
    lab_ips: Vec<String>,
    #[serde(default)]
    bootstrap: Vec<String>,
    #[serde(default)]
    relay: Vec<String>,
    #[serde(default)]
    social: Vec<String>,
    #[serde(default)]
    files: Vec<String>,
    listen: Option<Multiaddr>,
    peer: Option<String>,
}
pub(crate) async fn run(command: Command) -> Result<()> {
    match command {
        Command::Devices { command } => crate::device_cli::run(command).await?,
        Command::Register { location } => {
            let _lock = crate::registration::lock_profile(&location.data_dir)?;
            let client = crate::registration::enter(location.data_dir, location.lab_ips)?;
            println!("ACCOUNT_READY {}", client.handle()?);
        }
        Command::VaultInfo { data_dir } => {
            let info = vault::info(&data_dir)?;
            println!(
                "LOCAL_ACCOUNT {} native={} plaintext_keys_remaining={}",
                info.state, info.native, info.plaintext_remaining
            );
            if let Some(peer) = info.peer {
                println!("PEER_ID {peer}");
                println!(
                    "REGISTRATION_COMPLETE {}",
                    crate::registration::complete(&data_dir, &peer)? && !info.plaintext_remaining
                );
            } else {
                println!("REGISTRATION_COMPLETE false");
            }
        }
        Command::Protect { data_dir } => {
            let _lock = crate::registration::lock_profile(&data_dir)?;
            let info = vault::info(&data_dir)?;
            ensure!(
                matches!(info.state.as_str(), "new" | "legacy"),
                "Account already protected"
            );
            confirm_protection("Create encrypted local vault and remove verified legacy plaintext key files. Close every other client using this profile first. Keep your password and encrypted vault backup.")?;
            let pass = zeroize::Zeroizing::new(rpassword::prompt_password(
                "Set local password (at least 12 UTF-8 bytes): ",
            )?);
            let second =
                zeroize::Zeroizing::new(rpassword::prompt_password("Repeat local password: ")?);
            ensure!(*pass == *second, "Passwords differ");
            let peer = vault::enroll(&data_dir, &vault::new_id(), &pass, None)?;
            let count = vault::remove_legacy_keys(&data_dir)?;
            println!("ACCOUNT_PROTECTED {peer}; removed {count} verified plaintext key files.");
            println!(
                "Back up the encrypted vault with terminal backup-vault. No password reset server."
            );
        }
        Command::CleanupKeys { data_dir } => {
            let _lock = crate::registration::lock_profile(&data_dir)?;
            confirm_protection(
                "Remove remaining legacy key files after verifying they match your unlocked vault.",
            )?;
            unlock_profile(&data_dir)?;
            println!(
                "LEGACY_KEYS_REMOVED {}",
                vault::remove_legacy_keys(&data_dir)?
            );
        }
        Command::BackupVault { data_dir, output } => {
            vault::export(&data_dir, &output)?;
            println!("Encrypted vault backup written; keep password/recovery code separately. Chat history not included.");
        }
        Command::BackupProfile { data_dir, output } => {
            confirm_protection("Export the complete encrypted profile. Stop other clients using this identity first.")?;
            let pass = zeroize::Zeroizing::new(rpassword::prompt_password(
                "Profile password or recovery code: ",
            )?);
            vault::unlock(&data_dir, Some(&pass), None)?;
            let count = crate::profile_backup::export(&data_dir, &output, &pass)?;
            vault::lock(&data_dir)?;
            println!("PROFILE_BACKUP_CREATED {count}");
        }
        Command::RestoreProfile {
            data_dir,
            backup,
            latest_registry,
        } => {
            confirm_protection("Restore to a new directory. Stop the original identity before using this recovery. A paired device requires the latest independent signed registry; a root without it cannot sign device grants.")?;
            let pass = zeroize::Zeroizing::new(rpassword::prompt_password(
                "Profile backup password or recovery code: ",
            )?);
            let peer = crate::profile_backup::restore(
                &data_dir,
                &backup,
                &pass,
                latest_registry.as_deref(),
            )?;
            println!("PROFILE_RESTORED {peer}");
        }
        Command::RecoverRegistry { data_dir, registry } => {
            confirm_protection("Use the latest root-signed registry from an independent trusted device or directory. An old signed copy alone does not prove current state.")?;
            let _lock = crate::registration::lock_profile(&data_dir)?;
            unlock_profile(&data_dir)?;
            crate::device::recover_root_registry(
                &data_dir,
                &crate::device::read_record(&registry)?,
            )?;
            println!("ROOT_REGISTRY_RECOVERED");
        }
        Command::RestoreVault { data_dir, backup } => {
            let _lock = crate::registration::lock_profile(&data_dir)?;
            confirm_protection("Restore a backup into a fresh profile. Do not operate the original identity simultaneously. History and contacts are not in this backup.")?;
            let pass = zeroize::Zeroizing::new(rpassword::prompt_password(
                "Backup password or recovery code: ",
            )?);
            let peer = vault::restore(&data_dir, &backup, &pass)?;
            crate::device::fence_key_only_recovery(&data_dir)?;
            println!("ACCOUNT_RECOVERED {peer}; configure the recovered profile before chatting.");
        }
        Command::Id { location } => println!("{}", location.open()?.peer_id()),
        Command::Share {
            location,
            mailbox,
            allow,
        } => println!("{}", location.open()?.create_contact(mailbox, allow)?),
        Command::Add { location, peer } => {
            let mut json = String::new();
            io::stdin()
                .take((MAX_FRIEND_CARD + 1) as u64)
                .read_to_string(&mut json)?;
            println!(
                "CONTACT_ADDED {}",
                location.open()?.import_contact(&peer, json.trim())?
            );
        }
        Command::Chat {
            data_dir,
            config,
            debug,
            lab_unregistered,
        } => {
            let file = match fs::File::open(&config) {
                Ok(file) => file,
                Err(e) if e.kind() == io::ErrorKind::NotFound && !lab_unregistered => {
                    let _lock = crate::registration::lock_profile(&data_dir)?;
                    let client = crate::registration::enter(data_dir, vec![])?;
                    println!("ACCOUNT_READY {}", client.handle()?);
                    println!("NETWORK_SETUP_REQUIRED: create the private network configuration before starting chat.");
                    return Ok(());
                }
                Err(e) => return Err(e.into()),
            };
            let mut bytes = Vec::new();
            file.take(16385).read_to_end(&mut bytes)?;
            ensure!(bytes.len() <= 16384, "Terminal config too large");
            let cfg: Config = serde_json::from_slice(&bytes)?;
            ensure!(
                cfg.bootstrap.len() <= 8 && cfg.relay.len() <= 8,
                "Too many seeds or relays"
            );
            let _lock = crate::registration::lock_profile(&data_dir)?;
            let client = if lab_unregistered {
                let info = vault::info(&data_dir)?;
                ensure!(
                    info.state == "legacy" && !data_dir.join("registration-v1.json").exists(),
                    "Legacy fixture mode cannot bypass registration or a protected account"
                );
                eprintln!("PRIVATE LAB: unregistered legacy fixture");
                Client::open(data_dir.clone(), cfg.lab_ips.clone())?
            } else {
                crate::registration::enter(data_dir.clone(), cfg.lab_ips.clone())?
            };
            if !data_dir.join("self.contact").is_file() {
                println!("ACCOUNT_READY {}", client.handle()?);
                println!("NETWORK_SETUP_REQUIRED: no signed local contact yet. Configure admitted mailbox nodes with terminal share before starting network chat.");
                return Ok(());
            }
            client.require_legacy_transport()?;
            crate::diagnostics::set_enabled(debug);
            chat(client, cfg, debug).await?;
        }
    }
    Ok(())
}
struct Task(tokio::task::JoinHandle<()>);
impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}
fn state_name(s: DeliveryState) -> &'static str {
    match s {
        DeliveryState::Pending => "pending",
        DeliveryState::PartialStorage => "partial_storage",
        DeliveryState::StoredAwaitingReceipt => "stored_awaiting_receipt",
        DeliveryState::Delivered => "delivered",
        DeliveryState::Expired => "expired",
    }
}
const COMMANDS: &[&str] = &[
    "/accept-file",
    "/cancel-file",
    "/files",
    "/remove",
    "/block",
    "/unblock",
    "/blocked",
    "/find",
    "/request",
    "/requests",
    "/receive-request",
    "/accept",
    "/reject",
    "/receive-decision",
    "/export-event",
    "/chat",
    "/friends",
    "/add",
    "/name",
    "/display-name",
    "/invite",
    "/allow",
    "/confirm",
    "/cancel",
    "/save",
    "/history",
    "/status",
    "/retry",
    "/id",
    "/help",
    "/settings",
    "/lock",
    "/logout",
    "/quit",
];
fn user_path(value: &str) -> PathBuf {
    if let Some(rest) = value.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(value)
}
struct ChatHelper;
impl Helper for ChatHelper {}
impl Hinter for ChatHelper {
    type Hint = String;
}
impl Highlighter for ChatHelper {}
impl Validator for ChatHelper {}
impl Completer for ChatHelper {
    type Candidate = Pair;
    fn complete(
        &self,
        line: &str,
        pos: usize,
        _: &ReadlineContext<'_>,
    ) -> rustyline::Result<(usize, Vec<Pair>)> {
        let prefix = &line[..pos];
        if prefix.starts_with('/') && !prefix.contains(' ') {
            return Ok((
                0,
                COMMANDS
                    .iter()
                    .filter(|c| c.starts_with(prefix))
                    .map(|c| Pair {
                        display: (*c).into(),
                        replacement: format!("{c} "),
                    })
                    .collect(),
            ));
        }
        let Some(value) = prefix.strip_prefix('@') else {
            return Ok((pos, vec![]));
        };
        let path = user_path(value);
        let (directory, stem) = if value.is_empty() || value.ends_with('/') {
            (
                if value.is_empty() {
                    PathBuf::from(".")
                } else {
                    path.clone()
                },
                String::new(),
            )
        } else {
            (
                path.parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new("."))
                    .to_owned(),
                path.file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("")
                    .to_string(),
            )
        };
        let mut items = Vec::new();
        if let Ok(entries) = fs::read_dir(directory) {
            for entry in entries.take(256).flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !name.starts_with(&stem)
                    || name.chars().any(char::is_control)
                    || (!stem.starts_with('.') && name.starts_with('.'))
                {
                    continue;
                }
                let Ok(kind) = entry.file_type() else {
                    continue;
                };
                if !kind.is_dir() && !kind.is_file() {
                    continue;
                }
                let base = value
                    .rsplit_once('/')
                    .map(|(p, _)| format!("{p}/"))
                    .unwrap_or_default();
                let candidate = format!("{base}{name}{}", if kind.is_dir() { "/" } else { "" });
                items.push(Pair {
                    display: candidate.clone(),
                    replacement: format!("@{candidate}"),
                });
            }
        }
        items.sort_by(|a, b| a.display.cmp(&b.display));
        items.truncate(50);
        Ok((0, items))
    }
}
fn export_event(path: &Path, text: &str) -> Result<()> {
    ensure!(!path.exists(), "Choose a new output file; no overwrite");
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    Ok(())
}
fn friend_list(ui: &mut Ui, client: &Client) -> Result<()> {
    let list = client.conversations()?;
    if list.is_empty() {
        ui.line("No friends yet. /add <verified handle> <friend-card.json>");
    }
    for (i, c) in list.iter().enumerate() {
        ui.line(format!(
            "{}  {}#{}  {}",
            i + 1,
            c.display_name
                .as_deref()
                .or(c.username.as_deref())
                .unwrap_or("user"),
            c.peer,
            if c.can_send {
                "verified"
            } else {
                "receive-only"
            }
        ));
    }
    Ok(())
}
fn file_choices() -> Result<Vec<PathBuf>> {
    let mut list = Vec::new();
    for entry in fs::read_dir(".")?.take(256) {
        let e = entry?;
        if e.file_type()?.is_file()
            && !e.file_name().to_string_lossy().starts_with('.')
            && !e
                .file_name()
                .to_string_lossy()
                .chars()
                .any(char::is_control)
        {
            list.push(e.path());
        }
    }
    list.sort();
    list.truncate(30);
    Ok(list)
}
struct Ui {
    printer: Option<Box<dyn ExternalPrinter + Send>>,
}
impl Ui {
    fn line(&mut self, text: impl AsRef<str>) {
        let text = text.as_ref();
        if let Some(printer) = &mut self.printer {
            // rustyline redraws the active input buffer around external output.
            let _ = printer.print(format!("{text}\n"));
        } else {
            println!("{text}");
        }
    }
    fn prompt(&self) {
        if self.printer.is_none() {
            print!("> ");
            let _ = io::stdout().flush();
        }
    }
    fn status(&mut self, s: &DeliveryStatus) {
        self.line(format!(
            "STATUS {} {} replicas={}/{}",
            s.id,
            state_name(s.state),
            s.storage_receipts,
            s.expected_replicas
        ));
    }
    fn help(&mut self) {
        self.line("Type a message and Enter to send. Tab completes / commands and @ paths.\n  /chat [N|name|handle]   choose conversation\n  /friends               list verified contacts\n  /remove <friend>           remove and revoke; retain history\n  /block <friend|PeerID>      block chat and requests\n  /unblock <PeerID>           reopen for a new request, not old authorization\n  /blocked                   show removed/blocked identities\n  /find <name|PeerID>          find signed user profiles\n  /add <full-handle>          queue encrypted network friend request\n  /accept or /reject <id>     queue network decision\n  /request <handle> <new-file>    export offline signed request\n  /receive-request <handle> <file> import request (pending)\n  /requests                    list approvals\n  /accept or /reject <id> <new-file> decide and export response\n  /receive-decision <file>      apply signed response\n  /export-event <id> <new-file> re-export request/response\n  /name [username]       view/set qualified handle\n  /display-name [name]  view/set human-readable display name\n  /invite                show signed friend card\n  /allow <peer>           authorize sender in local card; restart receiver\n  /add <handle> <file>   import signed friend card\n  @ [Enter]              list local files; @N or @path selects\n  /confirm, /cancel      send/cancel selected file (max 1 MiB with file spools; 64 KiB legacy)\n  /files                    show file progress in current chat\n  /accept-file <id>         accept independent file download\n  /cancel-file <id>         cancel transfer\n  /save <id> <path>      explicitly save attachment; never overwrite\n  /history, /status, /retry, /settings, /id, /help, /lock, /logout, /quit");
    }
}
fn show(
    ui: &mut Ui,
    client: &Client,
    selected: Option<&str>,
    seen: &mut HashMap<(String, bool), String>,
    full: bool,
) -> Result<()> {
    let Some(peer) = selected else { return Ok(()) };
    let messages = client.history(peer)?;
    // Bound state tracking to the current history page. Terminal control
    // characters are escaped; remote text cannot execute escape sequences.
    let mut current = HashMap::new();
    for m in messages {
        let k = (m.id.clone(), m.outgoing);
        match seen.get(&k) {
            _ if full || !seen.contains_key(&k) => {
                let content = match &m.file_name {
                    Some(name) => format!(
                        "[file: {} · {} bytes · {}/{} parts] /save {} <path>",
                        name.escape_debug(),
                        m.file_size,
                        m.file_parts_done,
                        m.file_parts_total,
                        m.id
                    ),
                    None => m
                        .text
                        .as_deref()
                        .unwrap_or("[no local preview]")
                        .escape_debug()
                        .to_string(),
                };
                ui.line(format!(
                    "{} {} [{}] {}",
                    if m.outgoing { "YOU" } else { "PEER" },
                    m.id,
                    m.state,
                    content
                ));
                if m.state == "file_offered" {
                    ui.line(format!(
                        "Accept: /accept-file {}  Decline: /cancel-file {}",
                        m.id, m.id
                    ));
                }
            }
            Some(old)
                if old != &m.state
                    && (m.state == "delivered"
                        || m.state == "expired"
                        || m.state == "received"
                        || m.state == "invalid_file"
                        || matches!(
                            m.state.as_str(),
                            "file_received"
                                | "file_delivered"
                                | "file_cancelled"
                                | "file_revoked"
                                | "file_expired"
                                | "file_waiting_accept"
                        )
                        || crate::diagnostics::enabled()) =>
            {
                ui.line(format!("STATUS {} {}", m.id, m.state))
            }
            _ => {}
        }
        current.insert(k, m.state);
    }
    *seen = current;
    Ok(())
}
async fn chat(client: Client, cfg: Config, debug: bool) -> Result<()> {
    let relays = cfg
        .relay
        .iter()
        .map(|x| x.parse())
        .collect::<Result<Vec<Multiaddr>, _>>()?;
    let bootstraps = cfg
        .bootstrap
        .iter()
        .map(|x| x.parse())
        .collect::<Result<Vec<Multiaddr>, _>>()?;
    client
        .export_contact()
        .context("Create a signed local descriptor with terminal share first")?;
    let contacts = client.conversations()?;
    let mut selected = cfg
        .peer
        .or_else(|| contacts.first().map(|c| c.peer.clone()));
    if selected
        .as_ref()
        .is_some_and(|p| !contacts.iter().any(|c| &c.peer == p))
    {
        selected = contacts.first().map(|c| c.peer.clone());
    }
    let spawn_receiver = || {
        let c = client.clone();
        let listen = cfg.listen.clone();
        let routes = relays.clone();
        let seeds = bootstraps.clone();
        tokio::spawn(async move { c.receive(listen, routes, seeds).await })
    };
    let mut revision = client.export_contact()?;
    let mut receiver = spawn_receiver();
    let social_addresses = if cfg.social.is_empty() {
        vec![]
    } else {
        client.social_nodes(&cfg.social)?
    };
    let _social = if social_addresses.is_empty() {
        None
    } else {
        Some(Task(tokio::spawn(social_worker(
            client.clone(),
            social_addresses,
        ))))
    };
    let _file = if cfg.files.is_empty() {
        None
    } else {
        let nodes = client.file_nodes(&cfg.files)?;
        Some(Task(tokio::spawn(file_worker(client.clone(), nodes))))
    };
    let (wake_tx, wake_rx) = mpsc::channel(1);
    let _sender = Task(tokio::spawn(sender_worker(
        client.clone(),
        cfg.bootstrap.clone(),
        wake_rx,
    )));
    let (tx, mut input) = mpsc::channel::<String>(16);
    let (ack_tx, ack_rx) = std::sync::mpsc::channel::<()>();
    let (mut ui, editor) = if !debug
        && io::stdin().is_terminal()
        && io::stdout().is_terminal()
        && std::env::var("TERM").is_ok_and(|t| !t.is_empty() && t != "dumb")
    {
        let mut editor = Editor::<ChatHelper, DefaultHistory>::with_config(
            rustyline::Config::builder()
                .completion_type(CompletionType::List)
                .build(),
        )?;
        editor.set_helper(Some(ChatHelper));
        let printer = editor.create_external_printer()?;
        (
            Ui {
                printer: Some(Box::new(printer)),
            },
            Some(editor),
        )
    } else {
        (Ui { printer: None }, None)
    };
    let interactive = editor.is_some();
    ui.line("P2PChat terminal v0.7 | quiet chat | PRIVATE LAB");
    ui.line(format!("YOUR_HANDLE {}", client.handle()?));
    ui.line(format!(
        "DISPLAY_NAME {}",
        client
            .display_name()?
            .unwrap_or(client.username()?)
            .escape_debug()
    ));
    ui.line(format!("LOCAL_PEER {}", client.peer_id()));
    if let Some(peer) = &selected {
        ui.line(format!("SELECTED_PEER {peer}"));
    }
    ui.help();
    let mut seen = HashMap::new();
    let mut choices: Vec<PathBuf> = Vec::new();
    let mut staged: Option<(String, PathBuf)> = None;
    show(&mut ui, &client, selected.as_deref(), &mut seen, true)?;
    ui.line("CHAT_READY");
    ui.prompt();
    std::thread::spawn(move || {
        if let Some(mut editor) = editor {
            loop {
                let line = match editor.readline("> ") {
                    Ok(line) => line,
                    Err(ReadlineError::Interrupted | ReadlineError::Eof) => "/quit".into(),
                    Err(_) => break,
                };
                // Do not start a new raw-mode read while the command is being
                // handled. In particular /quit must leave the terminal restored.
                if tx.blocking_send(line).is_err() || ack_rx.recv().is_err() {
                    break;
                }
            }
        } else {
            let stdin = io::stdin();
            for line in stdin.lock().lines() {
                match line {
                    Ok(line) => {
                        if tx.blocking_send(line).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    });
    let mut receiver_alive = true;
    let mut known_requests = HashMap::<String, String>::new();
    for r in client.friend_requests()? {
        known_requests.insert(r.id, r.state);
    }
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _=tokio::signal::ctrl_c(), if !interactive=>break,
            result=&mut receiver, if receiver_alive=>{
                receiver_alive=false;
                let detail=match result {
                    Ok(Ok(()))=>"receiver stopped".to_string(),
                    Ok(Err(e))=>format!("{e:#}"),
                    Err(e)=>e.to_string(),
                };
                ui.line(format!("RECEIVER_STOPPED: {}. Outbox retained; /quit and restart.",detail.escape_debug()));
            }
            _=tick.tick()=>{
                if let Some(peer)=&selected{
                    if client.conversations().is_ok_and(|c|!c.iter().any(|c|&c.peer==peer)){selected=None;staged=None;seen.clear();}
                }
                if let Ok(next)=client.export_contact(){
                    if next!=revision{
                        revision=next;
                        if receiver_alive{receiver.abort();let _=(&mut receiver).await;}
                        receiver=spawn_receiver();receiver_alive=true;
                    }
                }
                if let Ok(requests)=client.friend_requests(){
                    for r in requests{
                        if known_requests.get(&r.id)!=Some(&r.state){
                            ui.line(format!("FRIEND_REQUEST {} {} {} {}",r.id,if r.outgoing{"OUT"}else{"IN"},r.peer,r.state));
                            known_requests.insert(r.id,r.state);
                        }
                    }
                }
                if let Err(e)=show(&mut ui,&client,selected.as_deref(),&mut seen,false){diag_eprintln!("HISTORY_ERROR {e:#}");}
            }
            line=input.recv()=>{
                let Some(line)=line else{break};
                let line=line.trim_end_matches('\r');
                let mut restart_receiver=false;
                let action:Result<bool>=async{
                    match line {
                        ""=>{},
                        "/quit"|"/exit"|"/lock"|"/logout"=>return Ok(false),
                        "/help"=>ui.help(),
                        "/id"=>ui.line(format!("LOCAL_PEER {}",client.peer_id())),
                        "/peers"|"/friends"|"/chat"|"/to"=>friend_list(&mut ui,&client)?,
                        "/name"=>ui.line(client.handle()?),
                        "/display-name"=>ui.line(client.display_name()?.unwrap_or(client.username()?).escape_debug().to_string()),
                        _ if line.starts_with("/display-name ")=>ui.line(format!("DISPLAY_NAME {}",client.set_display_name(line[14..].trim())?.escape_debug())),
                        "/invite"=>{ui.line(format!("YOUR_HANDLE {}",client.handle()?));ui.line(client.friend_card()?);},
                        "/add"=>ui.line("Usage: /add <full handle or PeerID>; offline import: /add <handle> <card.json>"),
                        "/find"=>ui.line("Usage: /find <username or PeerID>"),
                        _ if line.starts_with("/find ")=>{
                            let results=client.find_users(cfg.social.clone(),line[6..].trim()).await?;
                            if results.is_empty(){ui.line("No matching signed user profile.");}
                            for r in results{ui.line(format!("USER_FOUND {}{}",r.handle,r.display_name.as_ref().map(|n|format!(" · {}",n.escape_debug())).unwrap_or_default()));}
                        }
                        _ if line.starts_with("/add ")&&!line[5..].trim().contains(' ')=>{
                            let id=client.network_friend_request(cfg.social.clone(),line[5..].trim()).await?;
                            ui.line(format!("REQUEST_QUEUED {id} (not yet approved)"));
                        }
                        _ if (line.starts_with("/accept ")||line.starts_with("/reject "))&&!line[8..].trim().contains(' ')=>{
                            ensure!(!cfg.social.is_empty(),"Configure social nodes or export a response file");
                            let accept=line.starts_with("/accept ");
                            let id=client.network_friend_decision(line[8..].trim(),accept)?;
                            restart_receiver=accept;
                            ui.line(format!("DECISION_QUEUED {id}"));
                        }
                        "/blocked"=>{
                            let rules=client.friend_policy()?;
                            if rules.is_empty(){ui.line("No removed/blocked identities");}
                            for (peer,state) in rules{ui.line(format!("{state} {peer}"));}
                        }
                        _ if line.starts_with("/remove ")||line.starts_with("/block ")=>{
                            let block=line.starts_with("/block ");
                            let value=line.split_once(' ').expect("argument").1.trim();
                            let matches:Vec<_>=client.conversations()?.into_iter().filter(|c|c.peer==value||c.username.as_deref()==Some(value)||c.display_name.as_deref()==Some(value)||c.username.as_ref().is_some_and(|n|format!("{n}#{}",c.peer)==value)).collect();
                            ensure!(matches.len()<=1,"Ambiguous name; use full identity");
                            let target=matches.first().map(|c|c.peer.as_str()).unwrap_or(value);
                            let peer=client.revoke_friend(target,block)?;
                            if selected.as_deref()==Some(&peer){selected=None;staged=None;seen.clear();}
                            restart_receiver=true;
                            ui.line(format!("FRIEND_REVOKED {peer} {}",if block{"blocked"}else{"removed"}));
                        }
                        _ if line.starts_with("/unblock ")=>{
                            let peer=client.reopen_friend(line[9..].trim())?;
                            ui.line(format!("FRIEND_REOPENED {peer} (requires a new relationship)"));
                        }
                        "/requests"=>{
                            let requests=client.friend_requests()?;
                            if requests.is_empty(){ui.line("No friend requests.");}
                            for r in requests{ui.line(format!("{} {} {} {}",r.id,if r.outgoing{"OUT"}else{"IN"},r.peer,r.state));}
                        }
                        _ if line.starts_with("/request ")=>{
                            let (target,path)=line[9..].trim().split_once(' ').context("Usage: /request <verified handle> <new-file>")?;
                            let path=user_path(path.trim());
                            ensure!(!path.exists(),"Output already exists");
                            let event=client.create_friend_request(target)?;
                            export_event(&path,&event)?;
                            ui.line("Friend request exported. Deliver the signed request file to the recipient.");
                        }
                        _ if line.starts_with("/receive-request ")=>{
                            let (expected,path)=line[17..].trim().split_once(' ').context("Usage: /receive-request <verified handle> <file>")?;
                            let event=String::from_utf8(social::read_bounded(&user_path(path.trim()),MAX_REQUEST)?)?;
                            let id=client.receive_friend_request(expected,&event)?;
                            let status=client.friend_requests()?.into_iter().find(|r|r.id==id).context("Request journal missing")?;
                            ui.line(format!("REQUEST_IMPORTED {id} {}",status.state));
                        }
                        _ if line.starts_with("/accept ")||line.starts_with("/reject ")=>{
                            let accept=line.starts_with("/accept ");
                            let (id,path)=line[8..].trim().split_once(' ').context("Usage: /accept or /reject <request-id> <new-file>")?;
                            let path=user_path(path.trim());
                            ensure!(!path.exists(),"Output already exists");
                            let event=client.decide_friend_request(id,accept)?;
                            restart_receiver=accept;
                            export_event(&path,&event)?;
                            ui.line(if accept{"Approved; send the signed response file to the applicant."}else{"Rejected; no contact added."});
                        }
                        _ if line.starts_with("/receive-decision ")=>{
                            let event=String::from_utf8(social::read_bounded(&user_path(line[18..].trim()),MAX_REQUEST)?)?;
                            let id=client.receive_friend_decision(&event)?;
                            restart_receiver=true;
                            ui.line(format!("DECISION_APPLIED {id}"));
                        }
                        _ if line.starts_with("/export-event ")=>{
                            let (id,path)=line[14..].trim().split_once(' ').context("Usage: /export-event <id> <new-file>")?;
                            export_event(&user_path(path.trim()),&client.export_friend_event(id)?)?;
                            ui.line("Signed event exported.");
                        }
                        "/settings"=>ui.line(format!("Scope: {:?}; diagnostics: {}; profile: private; no central account",cfg.lab_ips,debug)),
                        "/cancel"=>{staged=None;ui.line("Attachment canceled");},
                        "/confirm"=>{
                            let (peer,path)=staged.take().context("Select a file first with @path")?;
                            let (name,bytes)=client.read_file(&path)?;
                            if bytes.len()>MAX_CHUNKED_FILE{
                                let id=client.prepare_large_file(&peer,&name,&bytes,cfg.files.clone())?;
                                ui.line(format!("FILE_QUEUED {id}"));
                            }else{client.prepare_file(&peer,&name,&bytes)?;}
                            show(&mut ui,&client,selected.as_deref(),&mut seen,false)?;
                            let _=wake_tx.try_send(());
                        }
                        "@"=>{
                            choices=file_choices()?;
                            if choices.is_empty(){ui.line("No visible files in working directory. Use @/absolute/path or @~/path.");}
                            for (i,path) in choices.iter().enumerate(){ui.line(format!("@{}  {}",i+1,path.display().to_string().escape_debug()));}
                            ui.line("Select @N or type @path. /confirm sends the selected file.");
                        }
                        _ if line.starts_with("/name ")=>ui.line(format!("YOUR_HANDLE {}",client.set_username(line[6..].trim())?)),
                        _ if line.starts_with("/allow ")=>{
                            ui.line(client.authorize_friend(line[7..].trim())?);
                            ui.line("Authorization updated. Restart this receiver; mailbox/relay operator must also authorize the peer.");
                        }
                        _ if line.starts_with("/add ")=>{
                            let (expected,path)=line[5..].trim().split_once(' ').context("Usage: /add <verified handle> <file>")?;
                            let json=String::from_utf8(social::read_bounded(&user_path(path.trim()),MAX_FRIEND_CARD)?)?;
                            let peer=client.import_contact(expected,&json)?;
                            selected=Some(peer);staged=None;seen.clear();friend_list(&mut ui,&client)?;
                            show(&mut ui,&client,selected.as_deref(),&mut seen,true)?;
                        }
                        "/files"=>{
                            let peer=selected.as_deref().context("Select conversation first")?;
                            for m in client.history(peer)?.into_iter().filter(|m|m.file_name.is_some()){
                                ui.line(format!("FILE {} {} {}/{} {}",m.id,m.state,m.file_parts_done,m.file_parts_total,m.file_name.unwrap_or_default().escape_debug()));
                            }
                        }
                        _ if line.starts_with("/accept-file ")=>{
                            client.accept_large_file(selected.as_deref().context("Select conversation first")?,line[13..].trim(),cfg.files.clone())?;
                            ui.line("FILE_ACCEPTED");
                        }
                        _ if line.starts_with("/cancel-file ")=>{
                            client.cancel_large_file(selected.as_deref().context("Select conversation first")?,line[13..].trim())?;
                            ui.line("FILE_CANCELLED");
                        }
                        _ if line.starts_with("/save ")=>{
                            let (id,path)=line[6..].trim().split_once(' ').context("Usage: /save <message id> <new path>")?;
                            client.save_attachment(selected.as_deref().context("Select conversation first")?,id,&user_path(path.trim()))?;
                            ui.line("Attachment saved");
                        }
                        _ if line.starts_with('@')&&!line.starts_with("@@")=>{
                            let value=line[1..].trim();
                            let path=if let Ok(n)=value.parse::<usize>(){choices.get(n.checked_sub(1).context("Invalid choice")?).context("No such file choice")?.clone()}else{user_path(value)};
                            let peer=selected.as_deref().context("Select conversation with /chat")?;
                            let meta=fs::metadata(&path)?;
                            let max=if cfg.files.is_empty(){MAX_CHUNKED_FILE}else{MAX_FILE};
                            ensure!(meta.is_file()&&(1..=max as u64).contains(&meta.len()),"File exceeds configured limit");
                            ui.line(format!("Selected {} ({} bytes). /confirm sends; /cancel cancels.",path.display().to_string().escape_debug(),meta.len()));
                            staged=Some((peer.to_string(),path));
                        }
                        "/history"=>show(&mut ui,&client,selected.as_deref(),&mut seen,true)?,
                        "/status"=>for p in client.pending(100)?{ui.status(&p);},
                        "/retry"=>{let _=wake_tx.try_send(());ui.line("QUEUE_WAKE");},
                        _ if line.starts_with("/to ")||line.starts_with("/chat ")=>{
                            let input=line.split_once(' ').expect("command argument").1.trim();
                            let contacts=client.conversations()?;
                            let contact=if let Ok(n)=input.parse::<usize>(){n.checked_sub(1).and_then(|n|contacts.get(n))}
                                else{
                                    let matches:Vec<_>=contacts.iter().filter(|c|c.peer==input||c.username.as_deref()==Some(input)||c.display_name.as_deref()==Some(input)
                                    ||c.username.as_ref().is_some_and(|n|format!("{n}#{}",c.peer)==input)).collect();
                                    ensure!(matches.len()<=1,"Ambiguous username; choose number or full handle");
                                    matches.first().copied()
                                }.context("Unknown contact")?;
                            selected=Some(contact.peer.clone());staged=None;seen.clear();
                            ui.line(format!("SELECTED_PEER {}",contact.peer));
                            show(&mut ui,&client,selected.as_deref(),&mut seen,true)?;
                        }
                        _ if line.starts_with('/') && !line.starts_with("//")=>ui.line("Unknown command. /help"),
                        _=>{
                            let peer=selected.as_deref().context("Select a contact with /to")?;
                            let text=if line.starts_with("//")||line.starts_with("@@"){&line[1..]}else{line};
                            client.prepare(peer,text)?;
                            let _=wake_tx.try_send(());
                            // Background sender notices new records within a second.
                            show(&mut ui,&client,selected.as_deref(),&mut seen,false)?;
                        }
                    }
                    Ok(true)
                }.await;
                match action {
                    Ok(false)=>break,
                    Ok(true)=>{},
                    Err(e)=>ui.line(format!("COMMAND_ERROR {}",format!("{e:#}").escape_debug())),
                }
                if restart_receiver{
                    if receiver_alive{receiver.abort();let _=(&mut receiver).await;}
                    receiver=spawn_receiver();receiver_alive=true;
                    if let Ok(next)=client.export_contact(){revision=next;}
                }
                if interactive {let _=ack_tx.send(());} else {ui.prompt();}
            }
        }
    }
    if receiver_alive {
        receiver.abort();
        let _ = receiver.await;
    }
    drop(ack_tx);
    ui.line("CHAT_STOPPED");
    Ok(())
}
