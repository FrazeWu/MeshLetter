//! File-exchange device enrollment. Public signed records only; all secret
//! inputs use the local controlling terminal. QR/network UI comes later.
use crate::{device, terminal::unlock_profile, vault};
use anyhow::{ensure, Context, Result};
use clap::Subcommand;
use std::{
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Serve an opt-in authenticated device link from the unlocked root.
    ServeLink {
        #[arg(long)]
        root: PathBuf,
        #[arg(long, default_value = "/ip4/127.0.0.1/tcp/0")]
        listen: libp2p::Multiaddr,
        #[arg(long = "lab-ip")]
        lab_ips: Vec<String>,
        #[arg(long)]
        route_output: PathBuf,
        #[arg(long)]
        share_history: bool,
        /// Permit authorized devices to submit text messages through this root.
        #[arg(long)]
        allow_send: bool,
        #[arg(long)]
        bootstrap: Vec<String>,
        #[arg(long)]
        relay: Vec<String>,
        #[arg(long, default_value_t = 1800)]
        seconds: u64,
    },
    /// Connect a paired device, refresh its grant and read a limited snapshot.
    Connect {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        route: PathBuf,
        #[arg(long = "lab-ip")]
        lab_ips: Vec<String>,
        #[arg(long, conflicts_with = "history")]
        contacts: bool,
        #[arg(long)]
        history: Option<String>,
        #[arg(long,default_value_t=16,value_parser=clap::value_parser!(u8).range(1..=16))]
        limit: u8,
    },
    /// Send text via the online root; journal the operation before transmission.
    Send {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        route: PathBuf,
        #[arg(long = "lab-ip")]
        lab_ips: Vec<String>,
        #[arg(long)]
        peer: String,
    },
    /// Retry the exact durable local operation, without creating a new message.
    Retry {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        route: PathBuf,
        #[arg(long = "lab-ip")]
        lab_ips: Vec<String>,
        #[arg(long)]
        operation: uuid::Uuid,
    },
    /// Fetch changed recent text messages into the encrypted local cache.
    Sync {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        route: PathBuf,
        #[arg(long = "lab-ip")]
        lab_ips: Vec<String>,
        #[arg(long)]
        peer: String,
    },
    /// Read already cached text after local unlock.
    CachedHistory {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        peer: String,
    },
    /// Show local operation IDs and committed message IDs without exposing text.
    Operations {
        #[arg(long)]
        dir: PathBuf,
    },
    /// Clear local history or acknowledged send journal entries (not remote data).
    ClearCache {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        acknowledged_operations: bool,
    },
    /// Save a reciprocal grant pair and optional signed remote route.
    ConfigurePeer {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        grant: PathBuf,
        #[arg(long)]
        remote_grant: PathBuf,
        #[arg(long)]
        route: Option<PathBuf>,
        #[arg(long = "lab-ip")]
        lab_ips: Vec<String>,
    },
    /// Update the saved signed route of a configured device while stopped.
    ConfigureRoute {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        route: PathBuf,
        #[arg(long = "lab-ip")]
        lab_ips: Vec<String>,
    },
    /// Forget a configured device while preserving history and revocation floor.
    ForgetPeer {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        peer: String,
    },
    /// Full-duplex independent chat; reconnect and retry durable pending messages.
    DirectChat {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long = "lab-ip")]
        lab_ips: Vec<String>,
        #[arg(long)]
        bootstrap: Vec<String>,
        /// Opt in to polling own and already-pinned account registries via DHT.
        #[arg(long)]
        registry_discovery: bool,
        /// Share private history and signed friend configuration with all currently authorized same-account devices.
        #[arg(long)]
        account_sync: bool,
        #[arg(long, default_value = "/ip4/127.0.0.1/tcp/0")]
        listen: String,
    },
    /// Print a short-lived signed pairing request for QR or private text exchange.
    PairingCode {
        #[arg(long)]
        dir: PathBuf,
    },
    /// Verify and approve a QR-decoded signed request file.
    AuthorizeCode {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        request: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Switch a protected root to administration-only or explicitly reenable the legacy chat transport.
    RootMode {
        #[arg(long)]
        root: PathBuf,
        #[arg(long,value_parser=["authority","legacy"])]
        mode: String,
    },
    /// Create an independent local daily-chat device; preserve the original root.
    MigrateRoot {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        label: String,
        #[arg(long = "lab-ip")]
        lab_ips: Vec<String>,
        #[arg(long)]
        archive_history: bool,
    },
    /// Import only the local root's friend offer; exchange the reciprocal offer privately in account-sync mode.
    ImportOwnOffer {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long = "lab-ip")]
        lab_ips: Vec<String>,
    },
    /// Configure this device's optional encrypted offline mailbox replicas and export its signed descriptor.
    MailboxExport {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long = "lab-ip")]
        lab_ips: Vec<String>,
        #[arg(long, required = true)]
        mailbox: Vec<String>,
        #[arg(long)]
        output: PathBuf,
    },
    /// Import a configured friend device's signed offline mailbox descriptor.
    MailboxImport {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long = "lab-ip")]
        lab_ips: Vec<String>,
        #[arg(long)]
        descriptor: PathBuf,
    },
    /// Explicitly publish the current signed device registry to optional DHT replicas.
    PublishRegistry {
        #[arg(long)]
        root: PathBuf,
        #[arg(long = "lab-ip")]
        lab_ips: Vec<String>,
        #[arg(long, required = true)]
        bootstrap: Vec<String>,
    },
    /// Retrieve a newer signed registry for the local or a pinned remote account.
    SyncRegistry {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        account: Option<String>,
        #[arg(long = "lab-ip")]
        lab_ips: Vec<String>,
        #[arg(long, required = true)]
        bootstrap: Vec<String>,
    },
    /// Authorize all active independent devices for an existing friend account.
    AccountBundle {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        friend: String,
        #[arg(long = "lab-ip")]
        lab_ips: Vec<String>,
        #[arg(long)]
        output: PathBuf,
    },
    /// Configure all devices in reciprocal signed account bundles.
    ConfigureAccount {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        own: PathBuf,
        #[arg(long)]
        remote: PathBuf,
        #[arg(long = "lab-ip")]
        lab_ips: Vec<String>,
    },
    /// Display logical messages and per-device signed delivery state.
    AccountHistory {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        friend: String,
    },
    /// Sign a short-lived independent-device friendship grant on the account root.
    DirectGrant {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        device: String,
        #[arg(long)]
        friend: String,
        #[arg(long = "lab-ip")]
        lab_ips: Vec<String>,
        #[arg(long)]
        output: PathBuf,
    },
    /// Receive directly from one mutually authorized friend device, even if both roots are offline.
    DirectServe {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        grant: PathBuf,
        #[arg(long)]
        remote_grant: PathBuf,
        #[arg(long = "lab-ip")]
        lab_ips: Vec<String>,
        #[arg(long, default_value = "/ip4/127.0.0.1/tcp/0")]
        listen: libp2p::Multiaddr,
        #[arg(long)]
        route_output: PathBuf,
        #[arg(long, default_value_t = 1800)]
        seconds: u64,
    },
    /// Send a signed text directly to a friend device; persist operation before connecting.
    DirectSend {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        grant: PathBuf,
        #[arg(long)]
        remote_grant: PathBuf,
        #[arg(long = "lab-ip")]
        lab_ips: Vec<String>,
        #[arg(long)]
        route: PathBuf,
        #[arg(long)]
        retry: Option<uuid::Uuid>,
    },
    /// Read encrypted local independent-device history for a friend account.
    DirectHistory {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        friend: String,
    },
    /// Import a newer signed registry for a previously pinned remote account.
    DirectUpdate {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        account: String,
        #[arg(long)]
        registry: PathBuf,
    },
    /// Create a separate encrypted device and export a signed pairing request.
    Request {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        account: String,
        #[arg(long)]
        label: String,
        #[arg(long)]
        output: PathBuf,
    },
    /// Renew an expired request on the same pending device.
    RenewRequest {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Export an existing request without changing keys or timestamps.
    ExportRequest {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Approve a device on the existing root account after fingerprint comparison.
    Authorize {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        request: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// List all authorized, expired and revoked device records.
    List {
        #[arg(long)]
        root: PathBuf,
    },
    /// Revoke a device and export the new signed registry.
    Revoke {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        device: String,
        #[arg(long)]
        output: PathBuf,
    },
    /// Issue a fresh signed registry with the existing authorizations.
    Refresh {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Export the last committed signed registry (may be expired).
    Export {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Import a verified root-signed registry on the pending or paired device.
    Import {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        registry: PathBuf,
    },
    /// Show local pairing status without starting chat.
    Status {
        #[arg(long)]
        dir: PathBuf,
    },
}
fn new_output(path: &Path) -> Result<()> {
    ensure!(
        matches!(std::fs::symlink_metadata(path),Err(e) if e.kind()==io::ErrorKind::NotFound),
        "Output already exists or is inaccessible"
    );
    Ok(())
}
fn input(prompt: &str) -> Result<String> {
    ensure!(
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        "Use an interactive terminal for device authorization"
    );
    print!("{prompt}");
    io::stdout().flush()?;
    let mut value = String::new();
    io::stdin().read_line(&mut value)?;
    Ok(value.trim().into())
}
fn password() -> Result<Zeroizing<String>> {
    ensure!(
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        "Use an interactive terminal"
    );
    let pass = Zeroizing::new(rpassword::prompt_password(
        "Set independent device password (at least 12 UTF-8 bytes): ",
    )?);
    let repeat = Zeroizing::new(rpassword::prompt_password("Repeat device password: ")?);
    ensure!(*pass == *repeat, "Passwords differ");
    Ok(pass)
}
fn output(path: &Path, text: &str) -> Result<()> {
    device::write_record(path, text)
        .context("Cannot write public signed record; committed authorization can be exported again")
}
fn print_info<T: serde::Serialize>(info: &T) -> Result<()> {
    println!("{}", serde_json::to_string(info)?);
    Ok(())
}
pub(crate) async fn run(command: Command) -> Result<()> {
    match command {
        Command::ServeLink {
            root,
            listen,
            lab_ips,
            route_output,
            share_history,
            allow_send,
            bootstrap,
            relay,
            seconds,
        } => {
            new_output(&route_output)?;
            let _lock = crate::registration::lock_profile(&root)?;
            unlock_profile(&root)?;
            if share_history {
                ensure!(input("Allow currently authorized devices to read contact names and recent text while this link runs? Type YES to confirm: ")?=="YES","Cancelled");
            }
            if allow_send {
                ensure!(input("Allow currently authorized devices to send text as this account? Type YES to confirm: ")?=="YES","Cancelled");
            }
            // CLI root owns the usual foreground sender and receiver while
            // serving; the GUI already has its existing ClientRuntime.
            let _runtime = if allow_send || (share_history && root.join("self.contact").is_file()) {
                let client = crate::client::Client::open(root.clone(), lab_ips.clone())?;
                Some(crate::runtime::ClientRuntime::start(
                    client,
                    lab_ips.clone(),
                    bootstrap,
                    relay,
                )?)
            } else {
                None
            };
            println!("Device link is experimental; root must stay online. Send and history are separately opt-in.");
            crate::device_link::serve(
                root,
                lab_ips,
                listen,
                route_output,
                share_history,
                allow_send,
                std::time::Duration::from_secs(seconds),
            )
            .await?;
        }
        Command::Connect {
            dir,
            route,
            lab_ips,
            contacts,
            history,
            limit,
        } => {
            let _lock = crate::registration::lock_profile(&dir)?;
            unlock_profile(&dir)?;
            let query = if let Some(peer) = history {
                crate::device_link::Query::History { peer, limit }
            } else if contacts {
                crate::device_link::Query::Contacts
            } else {
                crate::device_link::Query::Profile
            };
            let result = crate::device_link::connect(&dir, &route, lab_ips, query).await?;
            println!("DEVICE_CONNECTED {}", result.account);
            // JSON escaping prevents remote text from executing control codes.
            print_info(&result)?;
        }
        Command::Send {
            dir,
            route,
            lab_ips,
            peer,
        } => {
            let _lock = crate::registration::lock_profile(&dir)?;
            unlock_profile(&dir)?;
            let text = input("Message (single line, max 4096 UTF-8 bytes): ")?;
            let mut cache = crate::device_cache::Cache::open(&dir)?;
            let op = cache.create_operation(&peer, text)?;
            println!("DEVICE_OPERATION {op}");
            io::stdout().flush()?;
            transmit(&dir, &route, lab_ips, &mut cache, op).await?;
        }
        Command::Retry {
            dir,
            route,
            lab_ips,
            operation,
        } => {
            let _lock = crate::registration::lock_profile(&dir)?;
            unlock_profile(&dir)?;
            let mut cache = crate::device_cache::Cache::open(&dir)?;
            transmit(&dir, &route, lab_ips, &mut cache, operation).await?;
        }
        Command::Sync {
            dir,
            route,
            lab_ips,
            peer,
        } => {
            let _lock = crate::registration::lock_profile(&dir)?;
            unlock_profile(&dir)?;
            let mut cache = crate::device_cache::Cache::open(&dir)?;
            let mut changed = 0;
            let mut complete = false;
            // Bounded calls; a busy account may need another sync.
            for _ in 0..8 {
                let result = crate::device_link::connect(
                    &dir,
                    &route,
                    lab_ips.clone(),
                    crate::device_link::Query::Delta {
                        peer: peer.clone(),
                        limit: 16,
                        known: cache.known(&peer)?,
                    },
                )
                .await?;
                changed +=
                    cache.merge(&peer, result.messages.context("Missing delta messages")?)?;
                if !result.truncated {
                    complete = true;
                    break;
                }
            }
            println!("DEVICE_SYNC changed={changed} complete={complete}");
        }
        Command::CachedHistory { dir, peer } => {
            let _lock = crate::registration::lock_profile(&dir)?;
            unlock_profile(&dir)?;
            let cache = crate::device_cache::Cache::open(&dir)?;
            print_info(&cache.history(&peer)?)?;
        }
        Command::Operations { dir } => {
            let _lock = crate::registration::lock_profile(&dir)?;
            unlock_profile(&dir)?;
            print_info(&crate::device_cache::Cache::open(&dir)?.operations())?;
        }
        Command::ClearCache {
            dir,
            acknowledged_operations,
        } => {
            let _lock = crate::registration::lock_profile(&dir)?;
            unlock_profile(&dir)?;
            ensure!(
                input("Clear the selected local cache data? Type YES to confirm: ")? == "YES",
                "Cancelled"
            );
            let mut cache = crate::device_cache::Cache::open(&dir)?;
            if acknowledged_operations {
                cache.clear_acknowledged()?;
            } else {
                cache.clear_history()?;
            }
            println!("DEVICE_CACHE_CLEARED");
        }
        Command::ConfigurePeer {
            dir,
            grant,
            remote_grant,
            route,
            lab_ips,
        } => {
            unlock_profile(&dir)?;
            let peer = crate::direct_device::configure(
                &dir,
                &grant,
                &remote_grant,
                route.as_deref(),
                lab_ips,
            )?;
            println!("DIRECT_PEER_CONFIGURED {peer}");
        }
        Command::ConfigureRoute {
            dir,
            route,
            lab_ips,
        } => {
            unlock_profile(&dir)?;
            println!(
                "DIRECT_ROUTE_CONFIGURED {}",
                crate::direct_device::configure_route(&dir, &route, lab_ips)?
            );
        }
        Command::ForgetPeer { dir, peer } => {
            unlock_profile(&dir)?;
            ensure!(input("Forget the selected device configuration (keep history)? Type YES to confirm: ")?=="YES","Cancelled");
            crate::direct_device::forget_peer(&dir, &peer)?;
            println!("DIRECT_PEER_FORGOTTEN");
        }
        Command::DirectChat {
            dir,
            lab_ips,
            listen,
            bootstrap,
            registry_discovery,
            account_sync,
        } => {
            unlock_profile(&dir)?;
            crate::diagnostics::set_enabled(false);
            crate::direct_terminal::chat(
                dir,
                lab_ips,
                &listen,
                bootstrap,
                registry_discovery,
                account_sync,
            )
            .await?;
        }
        Command::PairingCode { dir } => {
            unlock_profile(&dir)?;
            let info = device::request_info(&dir)?;
            ensure!(
                info.expires_ms > crate::route_record::now_ms()?,
                "Pairing request expired; renew first"
            );
            println!(
                "PAIRING_CODE {}",
                device::read_record(&device::request_path(&dir))?
            );
        }
        Command::AuthorizeCode {
            root,
            request,
            output: out,
        } => {
            new_output(&out)?;
            let _lock = crate::registration::lock_profile(&root)?;
            let raw = device::read_record(&request)?;
            let account = vault::info(&root)?
                .peer
                .context("Protected root required")?;
            let info = device::inspect_request(&raw, &account)?;
            println!(
                "Device: {} / {}\nFingerprint: {}",
                info.label.escape_debug(),
                info.device,
                info.fingerprint
            );
            let confirmed = input("Independently compare and enter its full fingerprint: ")?;
            unlock_profile(&root)?;
            let registry = device::authorize(&root, &raw, &confirmed)?;
            output(&out, &registry)?;
            println!("DEVICE_AUTHORIZED");
        }
        Command::RootMode { root, mode } => {
            let _lock = crate::registration::lock_profile(&root)?;
            unlock_profile(&root)?;
            ensure!(input("Change the root communication mode; existing history is preserved. Type YES to confirm: ")?=="YES","Cancelled");
            device::set_root_authority_only(&root, mode == "authority")?;
            println!("ROOT_MODE {mode}");
        }
        Command::MigrateRoot {
            root,
            dir,
            label,
            lab_ips,
            archive_history,
        } => {
            unlock_profile(&root)?;
            ensure!(input("Create a new independent daily-chat device; retain original root identity and history. Type YES to confirm: ")?=="YES","Cancelled");
            let pass = password()?;
            print_info(&crate::direct_device::migrate_root(
                &root,
                &dir,
                &label,
                &pass,
                lab_ips,
                archive_history,
            )?)?;
            println!("LOCAL_DEVICE_MIGRATED");
        }
        Command::ImportOwnOffer {
            dir,
            bundle,
            lab_ips,
        } => {
            unlock_profile(&dir)?;
            println!(
                "OWN_OFFER_IMPORTED {}",
                crate::direct_device::import_own_offer(&dir, &bundle, lab_ips)?
            );
        }
        Command::MailboxExport {
            dir,
            lab_ips,
            mailbox,
            output: out,
        } => {
            new_output(&out)?;
            unlock_profile(&dir)?;
            ensure!(input("Enable these mailbox replicas for ciphertext from currently authorized friend devices? They see sender/recipient metadata. Type YES to confirm: ")?=="YES","Cancelled");
            let record = crate::direct_device::export_mailbox(&dir, lab_ips, mailbox)?;
            crate::direct_device::write_mailbox(&out, &record)?;
            println!("DEVICE_MAILBOX_EXPORTED");
        }
        Command::MailboxImport {
            dir,
            lab_ips,
            descriptor,
        } => {
            unlock_profile(&dir)?;
            println!(
                "DEVICE_MAILBOX_IMPORTED {}",
                crate::direct_device::import_mailbox(&dir, &descriptor, lab_ips)?
            );
        }
        Command::PublishRegistry {
            root,
            lab_ips,
            bootstrap,
        } => {
            let _lock = crate::registration::lock_profile(&root)?;
            unlock_profile(&root)?;
            ensure!(input("Publish the signed account device IDs, labels and revocation status to configured DHT nodes? No friend graph or private key. Type YES to confirm: ")?=="YES","Cancelled");
            let sequence = device::publish_registry(&root, lab_ips, bootstrap).await?;
            println!("REGISTRY_PUBLISHED {sequence}");
        }
        Command::SyncRegistry {
            dir,
            account,
            lab_ips,
            bootstrap,
        } => {
            unlock_profile(&dir)?;
            let changed =
                crate::direct_device::sync_registry(&dir, account, lab_ips, bootstrap).await?;
            println!("REGISTRY_SYNC changed={changed}");
        }
        Command::AccountBundle {
            root,
            friend,
            lab_ips,
            output: out,
        } => {
            new_output(&out)?;
            let _lock = crate::registration::lock_profile(&root)?;
            unlock_profile(&root)?;
            ensure!(input(&format!("Authorize ALL currently active devices to exchange text with existing friend {friend} until registry expiry? Type YES to confirm: "))?=="YES","Cancelled");
            let bundle = device::account_bundle(&root, &friend, lab_ips)?;
            device::write_account_bundle(&out, &bundle)?;
            println!("ACCOUNT_BUNDLE_CREATED");
        }
        Command::ConfigureAccount {
            dir,
            own,
            remote,
            lab_ips,
        } => {
            unlock_profile(&dir)?;
            println!(
                "ACCOUNT_CONFIGURED {}",
                crate::direct_device::configure_account(&dir, &own, &remote, lab_ips)?
            );
        }
        Command::AccountHistory { dir, friend } => {
            unlock_profile(&dir)?;
            print_info(&crate::direct_device::account_messages(&dir, &friend)?)?;
        }
        Command::DirectGrant {
            root,
            device: peer,
            friend,
            lab_ips,
            output: out,
        } => {
            new_output(&out)?;
            let _lock = crate::registration::lock_profile(&root)?;
            unlock_profile(&root)?;
            let peer: libp2p::PeerId = peer.parse()?;
            let friend: libp2p::PeerId = friend.parse()?;
            ensure!(input(&format!("Authorize device {peer} to independently exchange text with friend account {friend} until the current registry expires? Type YES to confirm: "))?=="YES","Cancelled");
            let grant = device::issue_direct_grant(&root, peer, friend, lab_ips)?;
            device::write_direct_record(&out, &grant.text()?)?;
            println!("DIRECT_GRANT_CREATED {}", grant.expires());
        }
        Command::DirectServe {
            dir,
            grant,
            remote_grant,
            lab_ips,
            listen,
            route_output,
            seconds,
        } => {
            new_output(&route_output)?;
            let _lock = crate::registration::lock_profile(&dir)?;
            unlock_profile(&dir)?;
            let local = crate::direct_device::read_grant(&grant)?;
            let remote = crate::direct_device::read_grant(&remote_grant)?;
            println!("Independent device listener for one pinned friend device. No root connection required.");
            crate::direct_device::serve(
                &dir,
                local,
                remote,
                lab_ips,
                listen,
                &route_output,
                seconds,
            )
            .await?;
        }
        Command::DirectSend {
            dir,
            grant,
            remote_grant,
            lab_ips,
            route,
            retry,
        } => {
            let _lock = crate::registration::lock_profile(&dir)?;
            unlock_profile(&dir)?;
            let local = crate::direct_device::read_grant(&grant)?;
            let remote = crate::direct_device::read_grant(&remote_grant)?;
            let text = if retry.is_none() {
                Some(input(
                    "Direct message (single line, max 4096 UTF-8 bytes): ",
                )?)
            } else {
                None
            };
            crate::direct_device::send(&dir, local, remote, lab_ips, &route, text, retry)
                .await
                .context(
                    "Direct send not confirmed; use --retry with the same operation ID if created",
                )?;
        }
        Command::DirectHistory { dir, friend } => {
            let _lock = crate::registration::lock_profile(&dir)?;
            unlock_profile(&dir)?;
            print_info(&crate::direct_device::history(&dir, friend.parse()?)?)?;
        }
        Command::DirectUpdate {
            dir,
            account,
            registry,
        } => {
            let _lock = crate::registration::lock_profile(&dir)?;
            unlock_profile(&dir)?;
            crate::direct_device::update_remote(
                &dir,
                account.parse()?,
                &device::read_record(&registry)?,
            )?;
            println!("DIRECT_REGISTRY_UPDATED");
        }
        Command::Request {
            dir,
            account,
            label,
            output: out,
        } => {
            new_output(&out)?;
            ensure!(!dir.exists(), "Device directory already exists");
            let _: libp2p::PeerId = account.parse()?;
            crate::social::validate_display_name(&label)?;
            let pass = password()?;
            let text = device::create_request(&dir, &account, &label, &pass)?;
            output(&out, &text)?;
            println!("PAIR_REQUEST_CREATED");
            print_info(&device::inspect_request(&text, &account)?)?;
        }
        Command::RenewRequest { dir, output: out } => {
            new_output(&out)?;
            unlock_profile(&dir)?;
            let text = device::renew_request(&dir)?;
            output(&out, &text)?;
            println!("PAIR_REQUEST_RENEWED");
            // The account ID is already pinned in the existing local request.
            print_info(&device::request_info(&dir)?)?;
        }
        Command::ExportRequest { dir, output: out } => {
            new_output(&out)?;
            unlock_profile(&dir)?;
            let text = device::read_record(&device::request_path(&dir))?;
            let info = device::request_info(&dir)?;
            output(&out, &text)?;
            print_info(&info)?;
        }
        Command::Authorize {
            root,
            request,
            output: out,
        } => {
            new_output(&out)?;
            let account = vault::info(&root)?
                .peer
                .context("Root account must be password/system protected")?;
            let text = device::read_record(&request)?;
            let info = device::inspect_request(&text, &account)?;
            println!("PAIR_REQUEST_REVIEW");
            print_info(&info)?;
            let confirmed=input("Compare the SHA-256 fingerprint on the new device; enter its full fingerprint to authorize: ")?;
            ensure!(
                confirmed == info.fingerprint,
                "Fingerprint mismatch; not authorized"
            );
            unlock_profile(&root)?;
            let text = device::authorize(&root, &text, &confirmed)?;
            output(&out, &text)?;
            println!("DEVICE_AUTHORIZED {}", info.device);
        }
        Command::List { root } => {
            unlock_profile(&root)?;
            print_info(&device::list(&root)?)?;
        }
        Command::Revoke {
            root,
            device: peer,
            output: out,
        } => {
            new_output(&out)?;
            let _: libp2p::PeerId = peer.parse()?;
            ensure!(
                input(&format!("Revoke device {peer}? Type YES to confirm: "))? == "YES",
                "Cancelled"
            );
            unlock_profile(&root)?;
            let text = device::revoke(&root, &peer)?;
            output(&out, &text)?;
            println!("DEVICE_REVOKED {peer}");
        }
        Command::Refresh { root, output: out } => {
            new_output(&out)?;
            unlock_profile(&root)?;
            output(&out, &device::refresh(&root)?)?;
            println!("REGISTRY_REFRESHED");
        }
        Command::Export { root, output: out } => {
            new_output(&out)?;
            unlock_profile(&root)?;
            output(&out, &device::export_registry(&root)?)?;
            println!("REGISTRY_EXPORTED");
        }
        Command::Import { dir, registry } => {
            let _lock = crate::registration::lock_profile(&dir)?;
            unlock_profile(&dir)?;
            print_info(&device::import_registry(
                &dir,
                &device::read_record(&registry)?,
            )?)?;
        }
        Command::Status { dir } => {
            unlock_profile(&dir)?;
            print_info(&device::status(&dir)?)?;
        }
    }
    Ok(())
}

async fn transmit(
    dir: &Path,
    route: &Path,
    ips: Vec<String>,
    cache: &mut crate::device_cache::Cache,
    id: uuid::Uuid,
) -> Result<()> {
    let operation = cache.operation(id)?;
    let receipt =
        crate::device_link::send_text(dir, route, ips, id, &operation.peer, &operation.text)
            .await
            .context("Send not confirmed; retain the operation ID and use devices retry")?;
    cache.acknowledge(id, receipt.clone())?;
    println!("DEVICE_QUEUED {}", receipt.message_id);
    print_info(&receipt)
}
