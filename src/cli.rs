use crate::{
    delivery, discovery, file_net, identity, network, offline_crypto, offline_net, offline_store,
    protocol, relay_net, route_record, social_net, terminal,
};
use anyhow::Result;
use clap::{Parser, Subcommand};
use libp2p::{Multiaddr, PeerId};
use std::{io::Read, net::Ipv4Addr, path::PathBuf};
use uuid::Uuid;

#[derive(Parser)]
#[command(about = "P2PChat direct communication prototype")]
struct Cli {
    #[arg(long, global = true, default_value = ".p2pchat/identity.key")]
    identity: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Interactive encrypted messaging client and setup.
    Terminal {
        #[command(subcommand)]
        command: terminal::Command,
    },
    Id,
    /// Optional independent encrypted file spool (private lab).
    FileServe {
        #[arg(long = "lab-ip")]
        lab_ips: Vec<Ipv4Addr>,
        #[arg(long, default_value = "/ip4/127.0.0.1/tcp/0")]
        listen: Multiaddr,
        #[arg(long)]
        db: PathBuf,
        #[arg(long, required = true)]
        allow: Vec<PeerId>,
    },
    /// Optional private, authenticated directory and encrypted friend-event mailbox.
    SocialServe {
        #[arg(long = "lab-ip")]
        lab_ips: Vec<Ipv4Addr>,
        #[arg(long, default_value = "/ip4/127.0.0.1/tcp/0")]
        listen: Multiaddr,
        #[arg(long)]
        db: PathBuf,
        #[arg(long, required = true)]
        allow: Vec<PeerId>,
    },
    Serve {
        #[arg(long, default_value = "/ip4/127.0.0.1/tcp/0")]
        listen: Multiaddr,
        #[arg(long, required = true)]
        allow: Vec<PeerId>,
    },
    /// Experimental routing-only or authorized messaging node; scoped lab TCP.
    DhtServe {
        /// Exact lab IPs (default: 127.0.0.1 only).
        #[arg(long = "lab-ip")]
        lab_ips: Vec<Ipv4Addr>,
        #[arg(long, default_value = "/ip4/127.0.0.1/tcp/0")]
        listen: Multiaddr,
        #[arg(long)]
        bootstrap: Vec<Multiaddr>,
        #[arg(long)]
        allow: Vec<PeerId>,
    },
    /// Find an authenticated target in the experimental DHT.
    FindPeer {
        /// Exact lab IPs (default: 127.0.0.1 only).
        #[arg(long = "lab-ip")]
        lab_ips: Vec<Ipv4Addr>,
        #[arg(long)]
        peer: PeerId,
        #[arg(long, required = true)]
        bootstrap: Vec<Multiaddr>,
    },
    /// Discover a recipient by PeerId, then send via direct encrypted TCP.
    SendPeer {
        /// Exact lab IPs (default: 127.0.0.1 only).
        #[arg(long = "lab-ip")]
        lab_ips: Vec<Ipv4Addr>,
        #[arg(long)]
        peer: PeerId,
        #[arg(long, required = true)]
        bootstrap: Vec<Multiaddr>,
        #[arg(long, required = true)]
        text: Vec<String>,
    },
    /// Run an explicitly authorized Circuit Relay v2 lab node.
    RelayServe {
        #[arg(long = "lab-ip")]
        lab_ips: Vec<Ipv4Addr>,
        #[arg(long, default_value = "/ip4/127.0.0.1/tcp/0")]
        listen: Multiaddr,
        #[arg(long, required = true)]
        allow: Vec<PeerId>,
        #[arg(long)]
        nat_probe: bool,
    },
    /// Receive messages through one or more relay reservations.
    RelayReceive {
        /// Publish owner-signed ready routes to these DHT bootstrap peers.
        #[arg(long)]
        bootstrap: Vec<Multiaddr>,
        #[arg(long = "lab-ip")]
        lab_ips: Vec<Ipv4Addr>,
        #[arg(long)]
        listen: Option<Multiaddr>,
        #[arg(long)]
        relay: Vec<Multiaddr>,
        #[arg(long, required = true)]
        allow: Vec<PeerId>,
        #[arg(long)]
        punch: bool,
        #[arg(long)]
        nat_probe: bool,
    },
    /// Try a direct address first, then authorized relay routes.
    RelaySend {
        #[arg(long = "lab-ip")]
        lab_ips: Vec<Ipv4Addr>,
        #[arg(long)]
        peer: PeerId,
        #[arg(long)]
        direct: Option<Multiaddr>,
        #[arg(long)]
        relay: Vec<Multiaddr>,
        #[arg(long, required = true)]
        text: Vec<String>,
        #[arg(long)]
        punch: bool,
    },
    /// Discover signed direct/relay routes by recipient PeerId.
    SendDiscovered {
        #[arg(long = "lab-ip")]
        lab_ips: Vec<Ipv4Addr>,
        #[arg(long)]
        peer: PeerId,
        #[arg(long, required = true)]
        bootstrap: Vec<Multiaddr>,
        #[arg(long, required = true)]
        text: Vec<String>,
        #[arg(long)]
        punch: bool,
    },
    /// Create a signed recipient contact and separate local decryption key.
    ContactCreate {
        #[arg(long = "lab-ip")]
        lab_ips: Vec<Ipv4Addr>,
        #[arg(long)]
        secret: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, required = true)]
        mailbox: Vec<Multiaddr>,
        #[arg(long, required = true)]
        allow: Vec<PeerId>,
        #[arg(long, default_value_t = 2592000)]
        ttl_seconds: u64,
    },
    /// Read message text from stdin, encrypt and persist before any network attempt.
    OfflinePrepare {
        #[arg(long = "lab-ip")]
        lab_ips: Vec<Ipv4Addr>,
        #[arg(long)]
        peer: PeerId,
        #[arg(long)]
        contact: PathBuf,
        #[arg(long)]
        db: PathBuf,
        #[arg(long, default_value_t = 2592000)]
        ttl_seconds: u64,
    },
    /// Submit or retry the exact stored envelope, not a new message.
    OfflinePush {
        #[arg(long = "lab-ip")]
        lab_ips: Vec<Ipv4Addr>,
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        id: Uuid,
    },
    /// Start a scoped, authorized persistent mailbox.
    MailboxServe {
        #[arg(long = "lab-ip")]
        lab_ips: Vec<Ipv4Addr>,
        #[arg(long, default_value = "/ip4/127.0.0.1/tcp/0")]
        listen: Multiaddr,
        #[arg(long)]
        db: PathBuf,
        #[arg(long, required = true)]
        recipient: Vec<PeerId>,
        #[arg(long, required = true)]
        allow: Vec<PeerId>,
    },
    /// Fetch, authenticate, decrypt-check, commit, then acknowledge.
    OfflineFetch {
        #[arg(long = "lab-ip")]
        lab_ips: Vec<Ipv4Addr>,
        #[arg(long)]
        secret: PathBuf,
        #[arg(long)]
        contact: PathBuf,
        #[arg(long)]
        db: PathBuf,
    },
    /// Explicitly decrypt one already committed inbox message locally.
    OfflineRead {
        #[arg(long = "lab-ip")]
        lab_ips: Vec<Ipv4Addr>,
        #[arg(long)]
        secret: PathBuf,
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        sender: PeerId,
        #[arg(long)]
        id: Uuid,
    },
    /// Unified receiver: sealed online protocol and automatic mailbox sync.
    DeliveryReceive {
        #[arg(long = "lab-ip")]
        lab_ips: Vec<Ipv4Addr>,
        #[arg(long)]
        listen: Option<Multiaddr>,
        #[arg(long)]
        relay: Vec<Multiaddr>,
        #[arg(long)]
        bootstrap: Vec<Multiaddr>,
        #[arg(long, required = true)]
        allow: Vec<PeerId>,
        #[arg(long)]
        contact: PathBuf,
        #[arg(long)]
        secret: PathBuf,
        #[arg(long)]
        db: PathBuf,
    },
    /// Dispatch an existing encrypted outbox packet with automatic route fallback.
    Deliver {
        #[arg(long = "lab-ip")]
        lab_ips: Vec<Ipv4Addr>,
        #[arg(long)]
        bootstrap: Vec<Multiaddr>,
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        id: Uuid,
        #[arg(long, default_value_t = 3)]
        attempts: u8,
    },
    /// Inspect durable state, optionally retrieve recipient-signed offline proof.
    DeliveryStatus {
        #[arg(long = "lab-ip")]
        lab_ips: Vec<Ipv4Addr>,
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        id: Uuid,
        #[arg(long)]
        refresh: bool,
    },
    /// List restart-recoverable outstanding message IDs without decrypting content.
    DeliveryPending {
        #[arg(long = "lab-ip")]
        lab_ips: Vec<Ipv4Addr>,
        #[arg(long)]
        db: PathBuf,
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    Send {
        #[arg(long)]
        to: Multiaddr,
        #[arg(long, required = true)]
        text: Vec<String>,
    },
}

pub async fn run_cli() -> Result<()> {
    let cli = Cli::parse();
    if let Command::Terminal { command } = cli.command {
        return terminal::run(command).await;
    }
    let key = identity::load_or_create(&cli.identity)?;
    match cli.command {
        Command::Terminal { .. } => unreachable!("handled above"),
        Command::Id => println!("{}", key.public().to_peer_id()),
        Command::FileServe {
            lab_ips,
            listen,
            db,
            allow,
        } => file_net::serve(key, lab_ips, listen, db, allow).await?,
        Command::SocialServe {
            lab_ips,
            listen,
            db,
            allow,
        } => social_net::serve(key, lab_ips, listen, db, allow).await?,
        Command::Serve { listen, allow } => network::serve(key, listen, allow).await?,
        Command::DhtServe {
            listen,
            bootstrap,
            allow,
            lab_ips,
        } => discovery::serve(key, listen, bootstrap, allow, lab_ips).await?,
        Command::FindPeer {
            peer,
            bootstrap,
            lab_ips,
        } => {
            discovery::find(key, peer, bootstrap, lab_ips).await?;
        }
        Command::SendPeer {
            peer,
            bootstrap,
            text,
            lab_ips,
        } => {
            let address = discovery::find(key.clone(), peer, bootstrap, lab_ips).await?;
            network::send(key, address, text).await?;
        }
        Command::RelayServe {
            lab_ips,
            listen,
            allow,
            nat_probe,
        } => relay_net::serve_relay(key, lab_ips, listen, allow, nat_probe).await?,
        Command::RelayReceive {
            lab_ips,
            listen,
            relay,
            allow,
            punch,
            nat_probe,
            bootstrap,
        } => {
            relay_net::receive(
                key,
                relay_net::ReceiveConfig {
                    ips: lab_ips,
                    listen,
                    relays: relay,
                    senders: allow,
                    punch,
                    nat_probe,
                    bootstrap,
                    secure: None,
                },
            )
            .await?
        }
        Command::RelaySend {
            lab_ips,
            peer,
            direct,
            relay,
            text,
            punch,
        } => relay_net::send(key, lab_ips, peer, direct, relay, text, punch).await?,
        Command::SendDiscovered {
            lab_ips,
            peer,
            bootstrap,
            text,
            punch,
        } => {
            let routes =
                discovery::lookup_routes(key.clone(), peer, bootstrap, lab_ips.clone()).await?;
            relay_net::send(
                key,
                lab_ips,
                peer,
                routes.direct,
                routes.relays,
                text,
                punch,
            )
            .await?;
        }
        Command::ContactCreate {
            lab_ips,
            secret,
            output,
            mailbox,
            allow,
            ttl_seconds,
        } => {
            let scope = discovery::LabScope::new(lab_ips)?;
            let ttl = checked_ttl(ttl_seconds)?;
            let encryption_key = offline_crypto::create_or_load_secret(&secret)?;
            let contact = offline_crypto::Contact::create(
                &key,
                &encryption_key,
                mailbox,
                allow,
                &scope,
                route_record::now_ms()?,
                ttl,
            )?;
            contact.write(&output)?;
            println!("CONTACT_CREATED peer={}", key.public().to_peer_id());
        }
        Command::OfflinePrepare {
            lab_ips,
            peer,
            contact,
            db,
            ttl_seconds,
        } => {
            let mut bytes = Vec::new();
            std::io::stdin()
                .take((protocol::MAX_TEXT_BYTES + 1) as u64)
                .read_to_end(&mut bytes)?;
            let text = String::from_utf8(bytes)?;
            let engine = delivery::DeliveryEngine::from_key(key, db, lab_ips)?;
            let id = engine.prepare(&peer.to_string(), &contact, &text, ttl_seconds)?;
            println!("OUTBOX_PREPARED id={id}");
        }
        Command::OfflinePush { lab_ips, db, id } => {
            offline_net::push(key, lab_ips, &db, id).await?
        }
        Command::MailboxServe {
            lab_ips,
            listen,
            db,
            recipient,
            allow,
        } => {
            offline_net::serve(
                key,
                offline_net::ServerConfig {
                    ips: lab_ips,
                    listen,
                    db,
                    recipients: recipient,
                    senders: allow,
                },
            )
            .await?
        }
        Command::OfflineFetch {
            lab_ips,
            secret,
            contact,
            db,
        } => offline_net::fetch(key, lab_ips, &db, &contact, &secret).await?,
        Command::OfflineRead {
            lab_ips,
            secret,
            db,
            sender,
            id,
        } => {
            let scope = discovery::LabScope::new(lab_ips)?;
            let store = offline_store::Store::open(&db, key.public().to_peer_id(), "inbox")?;
            let packet = store.inbox_get(key.public().to_peer_id(), sender, id)?;
            // Local history was already authenticated before durable commit; retention
            // expiry is a delivery policy, not an automatic deletion of local history.
            let text = packet.open(
                &key,
                &offline_crypto::load_secret(&secret)?,
                &scope,
                packet.header().issued,
            )?;
            println!("{text}");
        }
        Command::DeliveryReceive {
            lab_ips,
            listen,
            relay,
            bootstrap,
            allow,
            contact,
            secret,
            db,
        } => {
            relay_net::receive(
                key,
                relay_net::ReceiveConfig {
                    ips: lab_ips,
                    listen,
                    relays: relay,
                    senders: allow,
                    punch: false,
                    nat_probe: false,
                    bootstrap,
                    secure: Some(relay_net::SecureReceive {
                        db,
                        secret,
                        contact,
                    }),
                },
            )
            .await?;
        }
        Command::Deliver {
            lab_ips,
            bootstrap,
            db,
            id,
            attempts,
        } => {
            let engine = delivery::DeliveryEngine::from_key(key, db, lab_ips)?;
            let status = engine
                .dispatch(
                    id,
                    bootstrap.iter().map(ToString::to_string).collect(),
                    attempts,
                )
                .await?;
            println!("DELIVERY_STATUS {}", serde_json::to_string(&status)?);
            anyhow::ensure!(
                matches!(
                    status.state,
                    delivery::DeliveryState::Delivered
                        | delivery::DeliveryState::StoredAwaitingReceipt
                ),
                "Delivery is pending, partial, or expired"
            );
        }
        Command::DeliveryStatus {
            lab_ips,
            db,
            id,
            refresh,
        } => {
            let engine = delivery::DeliveryEngine::from_key(key, db, lab_ips)?;
            let status = if refresh {
                engine.refresh_status(id).await?
            } else {
                engine.status(id)?
            };
            println!("DELIVERY_STATUS {}", serde_json::to_string(&status)?);
        }
        Command::DeliveryPending { lab_ips, db, limit } => {
            let engine = delivery::DeliveryEngine::from_key(key, db, lab_ips)?;
            println!(
                "DELIVERY_PENDING {}",
                serde_json::to_string(&engine.outstanding(limit)?)?
            );
        }
        Command::Send { to, text } => network::send(key, to, text).await?,
    }
    Ok(())
}

fn checked_ttl(seconds: u64) -> Result<u64> {
    anyhow::ensure!(
        (1..=offline_crypto::MAX_TTL / 1000).contains(&seconds),
        "TTL must be 1..=2592000 seconds"
    );
    Ok(seconds * 1000)
}
