//! Scoped, authenticated mailbox transport; no plaintext at the mailbox.
use crate::{
    delivery_receipt::Receipt,
    discovery::{LabScope, LabTransport},
    friend_policy,
    offline_crypto::{self, Contact, Packet, MAX_PACKET},
    offline_store::{self, Store, PAGE},
    route_record::now_ms,
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use futures::StreamExt;
use libp2p::{
    allow_block_list, connection_limits,
    core::{upgrade, Transport},
    identity::Keypair,
    noise, request_response,
    swarm::{NetworkBehaviour, SwarmEvent},
    tcp, yamux, Multiaddr, PeerId, StreamProtocol, Swarm,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    net::Ipv4Addr,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use uuid::Uuid;

const PROTOCOL: &str = "/p2pchat/mailbox/0.2.0";
const REQUEST_LIMIT: u64 = 24 * 1024;
const RESPONSE_LIMIT: u64 = 144 * 1024;
const RATE_LIMIT: u32 = 180;

#[derive(Debug, Serialize, Deserialize)]
enum Request {
    Put {
        packet: String,
    },
    Fetch,
    Policy {
        contact: String,
    },
    Discard {
        sender: String,
        id: Uuid,
        digest: Vec<u8>,
    },
    Ack {
        sender: String,
        id: Uuid,
        digest: Vec<u8>,
        proof: Receipt,
    },
    GetReceipt {
        recipient: String,
        id: Uuid,
        digest: Vec<u8>,
    },
}
#[derive(Debug, Serialize, Deserialize)]
enum Response {
    Stored {
        id: Uuid,
        digest: Vec<u8>,
        state: String,
    },
    Page {
        packets: Vec<String>,
    },
    Acked {
        id: Uuid,
    },
    DeliveryReceipt {
        proof: Option<Receipt>,
    },
    Rejected,
    PolicyUpdated,
    Discarded {
        id: Uuid,
    },
}
mod behaviour {
    #![allow(
        unreachable_code,
        reason = "upstream NetworkBehaviour derive with Infallible"
    )]
    use super::*;
    #[derive(NetworkBehaviour)]
    pub(super) struct Behaviour {
        pub(super) access: allow_block_list::Behaviour<allow_block_list::AllowedPeers>,
        pub(super) limits: connection_limits::Behaviour,
        pub(super) mailbox: request_response::cbor::Behaviour<Request, Response>,
    }
}
use behaviour::{Behaviour, BehaviourEvent};

fn build(
    key: Keypair,
    scope: &LabScope,
    peers: HashSet<PeerId>,
    server: bool,
) -> Result<Swarm<Behaviour>> {
    let local = key.public().to_peer_id();
    ensure!(
        !peers.is_empty() && peers.len() <= 32 && !peers.contains(&local),
        "Require 1..=32 authorized remote peers"
    );
    let mut access = allow_block_list::Behaviour::<allow_block_list::AllowedPeers>::default();
    for p in peers {
        access.allow_peer(p);
    }
    let limits = connection_limits::Behaviour::new(
        connection_limits::ConnectionLimits::default()
            .with_max_pending_incoming(Some(16))
            .with_max_pending_outgoing(Some(16))
            .with_max_established(Some(32))
            .with_max_established_per_peer(Some(2)),
    );
    let transport = LabTransport(
        tcp::tokio::Transport::new(tcp::Config::default().nodelay(true)),
        scope.clone(),
    )
    .upgrade(upgrade::Version::V1Lazy)
    .authenticate(noise::Config::new(&key)?)
    .multiplex(yamux::Config::default())
    .boxed();
    let codec = request_response::cbor::codec::Codec::<Request, Response>::default()
        .set_request_size_maximum(REQUEST_LIMIT)
        .set_response_size_maximum(RESPONSE_LIMIT);
    let mailbox = request_response::Behaviour::with_codec(
        codec,
        [(
            StreamProtocol::new(PROTOCOL),
            if server {
                request_response::ProtocolSupport::Inbound
            } else {
                request_response::ProtocolSupport::Outbound
            },
        )],
        request_response::Config::default()
            .with_request_timeout(Duration::from_secs(8))
            .with_max_concurrent_streams(8),
    );
    Ok(Swarm::new(
        transport,
        Behaviour {
            access,
            limits,
            mailbox,
        },
        local,
        libp2p::swarm::Config::with_tokio_executor()
            .with_idle_connection_timeout(Duration::from_secs(60))
            .with_max_negotiating_inbound_streams(16),
    ))
}

fn handle(
    db: &mut Store,
    scope: &LabScope,
    local: PeerId,
    authenticated: PeerId,
    recipients: &HashSet<PeerId>,
    request: Request,
) -> Result<Response> {
    let now = now_ms()?;
    match request {
        Request::Put { packet } => {
            let packet = Packet::parse(packet.as_bytes())?;
            let h = packet.header();
            let recipient: PeerId = h.recipient.parse()?;
            ensure!(
                recipients.contains(&recipient) && h.sender.parse::<PeerId>()? == authenticated,
                "Recipient or authenticated sender not authorized"
            );
            let contact = packet.verify(recipient, scope, now)?;
            ensure!(
                contact.owner == recipient
                    && contact
                        .mailboxes
                        .iter()
                        .any(|a| offline_crypto::peer(a).ok() == Some(local)),
                "Mailbox not authorized by recipient descriptor"
            );
            if let Some(policy) = db.mailbox_policy(recipient)? {
                let policy = policy.verify(recipient, scope, now)?;
                ensure!(
                    policy.senders.contains(&authenticated),
                    "Sender revoked by current mailbox policy"
                );
            }
            let digest = offline_store::digest(&packet)?;
            let state = db.put(&packet, now)?;
            diag_println!("MAILBOX_PUT id={} state={state}", h.id);
            Ok(Response::Stored {
                id: h.id,
                digest,
                state: state.to_string(),
            })
        }
        Request::Policy { contact } => {
            ensure!(
                recipients.contains(&authenticated) && contact.len() <= offline_crypto::MAX_CONTACT,
                "Invalid policy owner/size"
            );
            let descriptor: Contact = serde_json::from_str(&contact)?;
            let verified = descriptor.verify(authenticated, scope, now)?;
            ensure!(
                verified
                    .mailboxes
                    .iter()
                    .any(|a| offline_crypto::peer(a).ok() == Some(local)),
                "Policy not addressed to this mailbox"
            );
            db.set_mailbox_policy(authenticated, &descriptor)?;
            Ok(Response::PolicyUpdated)
        }
        Request::Discard { sender, id, digest } => {
            ensure!(
                recipients.contains(&authenticated),
                "Only recipient may discard"
            );
            db.discard(authenticated, sender.parse()?, id, &digest, now)?;
            Ok(Response::Discarded { id })
        }
        Request::Fetch => {
            ensure!(
                recipients.contains(&authenticated),
                "Only recipient may fetch"
            );
            let packets = db
                .fetch(authenticated, now)?
                .iter()
                .map(|p| Ok(String::from_utf8(p.bytes()?)?))
                .collect::<Result<Vec<_>>>()?;
            Ok(Response::Page { packets })
        }
        Request::Ack {
            sender,
            id,
            digest,
            proof,
        } => {
            ensure!(
                recipients.contains(&authenticated),
                "Only recipient may acknowledge"
            );
            db.acknowledge_proof(authenticated, sender.parse()?, id, &digest, &proof, now)?;
            diag_println!("MAILBOX_ACK id={id}");
            Ok(Response::Acked { id })
        }
        Request::GetReceipt {
            recipient,
            id,
            digest,
        } => {
            let recipient: PeerId = recipient.parse()?;
            ensure!(
                recipients.contains(&recipient) && digest.len() == 32,
                "Invalid receipt query"
            );
            Ok(Response::DeliveryReceipt {
                proof: db.mailbox_receipt(recipient, authenticated, id, &digest, now)?,
            })
        }
    }
}

pub struct ServerConfig {
    pub ips: Vec<Ipv4Addr>,
    pub listen: Multiaddr,
    pub db: PathBuf,
    pub recipients: Vec<PeerId>,
    pub senders: Vec<PeerId>,
}
pub async fn serve(key: Keypair, cfg: ServerConfig) -> Result<()> {
    let scope = LabScope::new(cfg.ips)?;
    ensure!(
        scope.permits(&cfg.listen, true),
        "Mailbox listen outside approved scope"
    );
    let local = key.public().to_peer_id();
    let recipients: HashSet<_> = cfg.recipients.into_iter().collect();
    ensure!(
        !recipients.is_empty(),
        "Require explicit authorized recipients"
    );
    let peers = recipients.iter().copied().chain(cfg.senders).collect();
    let mut db = Store::open(&cfg.db, local, "mailbox")?;
    let mut swarm = build(key, &scope, peers, true)?;
    swarm.listen_on(cfg.listen)?;
    let mut rates: HashMap<PeerId, (Instant, u32)> = HashMap::new();
    let mut prune = tokio::time::interval(Duration::from_secs(60));
    loop {
        tokio::select! {
            _=tokio::signal::ctrl_c()=>return Ok(()),
            _=prune.tick()=>{ if db.prune(now_ms()?).is_err(){diag_eprintln!("MAILBOX_PRUNE_FAILED");} },
            event=swarm.select_next_some()=>match event {
                SwarmEvent::NewListenAddr{address,..}=>diag_println!("MAILBOX_LISTEN {}",address.with(libp2p::core::multiaddr::Protocol::P2p(local))),
                SwarmEvent::ListenerError{error,..}=>bail!("Mailbox listener error: {error}"),
                SwarmEvent::Behaviour(BehaviourEvent::Mailbox(request_response::Event::Message{
                    peer,message:request_response::Message::Request{request,channel,..},..
                }))=>{
                    let rate=rates.entry(peer).or_insert((Instant::now(),0));
                    if rate.0.elapsed()>=Duration::from_secs(60){*rate=(Instant::now(),0);}
                    let response=if rate.1>=RATE_LIMIT {
                        Response::Rejected
                    } else {
                        rate.1+=1;
                        match handle(&mut db,&scope,local,peer,&recipients,request){
                            Ok(r)=>r,
                            Err(_)=>{diag_eprintln!("MAILBOX_REJECT peer={peer}");Response::Rejected}
                        }
                    };
                    let _=swarm.behaviour_mut().mailbox.send_response(channel,response);
                }
                _=>{}
            }
        }
    }
}

struct Session {
    swarm: Swarm<Behaviour>,
    target: PeerId,
}
impl Session {
    async fn connect(key: Keypair, scope: &LabScope, address: Multiaddr) -> Result<Self> {
        ensure!(
            scope.permits(&address, false),
            "Mailbox outside approved scope"
        );
        let target = offline_crypto::peer(&address)?;
        let mut swarm = build(key, scope, HashSet::from([target]), false)?;
        swarm.dial(address)?;
        tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                match swarm.select_next_some().await {
                    SwarmEvent::ConnectionEstablished { peer_id, .. } if peer_id == target => {
                        return Ok::<_, anyhow::Error>(())
                    }
                    SwarmEvent::OutgoingConnectionError { error, .. } => {
                        bail!("Mailbox unavailable: {error}")
                    }
                    _ => {}
                }
            }
        })
        .await
        .context("Mailbox connection deadline")??;
        Ok(Self { swarm, target })
    }
    async fn call(&mut self, request: Request) -> Result<Response> {
        let target = self.target;
        let id = self
            .swarm
            .behaviour_mut()
            .mailbox
            .send_request(&target, request);
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match self.swarm.select_next_some().await {
                    SwarmEvent::Behaviour(BehaviourEvent::Mailbox(
                        request_response::Event::Message {
                            peer,
                            message:
                                request_response::Message::Response {
                                    request_id,
                                    response,
                                },
                            ..
                        },
                    )) if peer == target && request_id == id => return Ok(response),
                    SwarmEvent::Behaviour(BehaviourEvent::Mailbox(
                        request_response::Event::OutboundFailure {
                            peer,
                            request_id,
                            error,
                            ..
                        },
                    )) if peer == target && request_id == id => {
                        bail!("Mailbox request failed: {error}")
                    }
                    SwarmEvent::ConnectionClosed {
                        peer_id,
                        num_established: 0,
                        ..
                    } if peer_id == target => bail!("Mailbox disconnected"),
                    _ => {}
                }
            }
        })
        .await
        .context("Mailbox request deadline")?
    }
}

pub async fn push(key: Keypair, ips: Vec<Ipv4Addr>, db_path: &Path, id: Uuid) -> Result<()> {
    let scope = LabScope::new(ips)?;
    let mut db = Store::open(db_path, key.public().to_peer_id(), "outbox")?;
    let packet = db.outbox_get(id)?;
    let h = packet.header();
    ensure!(
        h.sender.parse::<PeerId>()? == key.public().to_peer_id(),
        "Outbox sender mismatch"
    );
    let contact = packet.verify_now(h.recipient.parse()?, &scope)?;
    let data = String::from_utf8(packet.bytes()?)?;
    let digest = offline_store::digest(&packet)?;
    let total = contact.mailboxes.len();
    let mut count = 0;
    for addr in contact.mailboxes {
        let target = offline_crypto::peer(&addr)?;
        if db.stored(id, target)? {
            count += 1;
            diag_println!("REPLICA_ALREADY_RECORDED mailbox={target} id={id}");
            continue;
        }
        let attempt = async {
            let mut s = Session::connect(key.clone(), &scope, addr).await?;
            match s
                .call(Request::Put {
                    packet: data.clone(),
                })
                .await?
            {
                Response::Stored {
                    id: ack,
                    digest: hash,
                    state,
                } if ack == id
                    && hash == digest
                    && ["stored", "duplicate", "already-acked"].contains(&state.as_str()) =>
                {
                    Ok::<_, anyhow::Error>(state)
                }
                _ => Err(anyhow!("Mailbox rejected or invalid storage receipt")),
            }
        }
        .await;
        match attempt {
            Ok(state) => {
                db.record_stored(id, target)?;
                count += 1;
                diag_println!("REPLICA_STORED mailbox={target} id={id} state={state}");
            }
            Err(e) => diag_eprintln!("REPLICA_UNAVAILABLE mailbox={target}: {e:#}"),
        }
    }
    diag_println!("STORAGE_RECEIPTS {count}/{total} id={id} (not recipient delivery)");
    ensure!(
        count == total,
        "Pending replication: retry the same message ID"
    );
    Ok(())
}

async fn fetch_one(
    key: &Keypair,
    scope: &LabScope,
    secret_path: &Path,
    db: &mut Store,
    addr: Multiaddr,
    counts: &mut (usize, usize),
    contact_path: &Path,
) -> Result<()> {
    let mut session = Session::connect(key.clone(), scope, addr.clone()).await?;
    let descriptor = Contact::read(contact_path)?;
    let policy = serde_json::to_string(&descriptor)?;
    // Legacy servers may reject the extension. Reconnect and retain the
    // local authorization fence; never synthesize a delivery receipt.
    if !matches!(
        session.call(Request::Policy { contact: policy }).await,
        Ok(Response::PolicyUpdated)
    ) {
        diag_eprintln!("MAILBOX_POLICY_EXTENSION_UNAVAILABLE");
        session = Session::connect(key.clone(), scope, addr).await?;
    }
    let secret = offline_crypto::load_secret(secret_path)?;
    let owner = key.public().to_peer_id();
    // At most 100 live messages per mailbox; a final empty page is required.
    for _ in 0..14 {
        let packets = match session.call(Request::Fetch).await? {
            Response::Page { packets } => packets,
            _ => bail!("Mailbox rejected fetch"),
        };
        ensure!(packets.len() <= PAGE as usize, "Oversized mailbox page");
        if packets.is_empty() {
            return Ok(());
        }
        for bytes in packets {
            ensure!(bytes.len() <= MAX_PACKET, "Oversized mailbox packet");
            let packet = Packet::parse(bytes.as_bytes())?;
            let verified = packet.verify_now(owner, scope)?;
            ensure!(
                verified
                    .mailboxes
                    .iter()
                    .any(|a| offline_crypto::peer(a).ok() == Some(session.target)),
                "Packet not authorized for this mailbox"
            );
            let h = packet.header();
            let sender: PeerId = h.sender.parse()?;
            let proof = {
                let _guard = friend_policy::guard()?;
                if !friend_policy::authorized(contact_path, scope, owner, sender, h.issued)? {
                    None
                } else {
                    let text = packet.open(key, &secret, scope, now_ms()?)?;
                    crate::file_wire::validate_message(&text, &packet, scope)?;
                    let part = crate::attachment::part_index(&text)?;
                    if db.inbox_insert_part(&packet, now_ms()?, part)? {
                        counts.0 += 1;
                        diag_println!("INBOX_STORED id={} sender={}", h.id, h.sender);
                    } else {
                        counts.1 += 1;
                        diag_println!("INBOX_DUPLICATE id={}", h.id);
                    }
                    Some(Receipt::create(key, &packet)?)
                }
            };
            let Some(proof) = proof else {
                // A revoked identity may not clog the queue or earn a delivery proof.
                // Pending offers without a removal fence are left uncommitted.
                if friend_policy::denies(
                    contact_path.parent().unwrap_or(Path::new(".")),
                    sender,
                    Some(h.issued),
                )? {
                    match session
                        .call(Request::Discard {
                            sender: h.sender.clone(),
                            id: h.id,
                            digest: offline_store::digest(&packet)?,
                        })
                        .await?
                    {
                        Response::Discarded { id } if id == h.id => continue,
                        _ => bail!("Mailbox does not support revoked packet discard"),
                    }
                }
                continue;
            };
            match session
                .call(Request::Ack {
                    sender: h.sender.clone(),
                    id: h.id,
                    digest: offline_store::digest(&packet)?,
                    proof,
                })
                .await?
            {
                Response::Acked { id } if id == h.id => {}
                _ => bail!("Mailbox acknowledgement failed; inbox remains committed"),
            }
        }
    }
    bail!("Mailbox fetch page limit reached")
}

pub async fn fetch(
    key: Keypair,
    ips: Vec<Ipv4Addr>,
    db_path: &Path,
    contact_path: &Path,
    secret_path: &Path,
) -> Result<()> {
    let scope = LabScope::new(ips)?;
    let owner = key.public().to_peer_id();
    let contact = Contact::read(contact_path)?.verify(owner, &scope, now_ms()?)?;
    let mut db = Store::open(db_path, owner, "inbox")?;
    let total = contact.mailboxes.len();
    let mut success = 0;
    let mut counts = (0, 0);
    for addr in contact.mailboxes {
        let mailbox = offline_crypto::peer(&addr)?;
        match fetch_one(
            &key,
            &scope,
            secret_path,
            &mut db,
            addr,
            &mut counts,
            contact_path,
        )
        .await
        {
            Ok(()) => success += 1,
            Err(e) => diag_eprintln!("FETCH_INCOMPLETE mailbox={mailbox}: {e:#}"),
        }
    }
    diag_println!(
        "FETCH_COMPLETE replicas={success}/{total} new={} duplicates={}",
        counts.0,
        counts.1
    );
    ensure!(
        success == total,
        "Partial mailbox sync; committed inbox messages are preserved"
    );
    Ok(())
}

pub(crate) async fn query_delivery(
    key: Keypair,
    ips: Vec<Ipv4Addr>,
    db_path: &Path,
    id: Uuid,
) -> Result<bool> {
    let scope = LabScope::new(ips)?;
    let mut db = Store::open(db_path, key.public().to_peer_id(), "outbox")?;
    let packet = db.outbox_get(id)?;
    if db.delivered(&packet)? {
        return Ok(true);
    }
    let h = packet.header();
    let verified = packet.verify_now(h.recipient.parse()?, &scope)?;
    for address in verified.mailboxes {
        let attempt = async {
            let mut session = Session::connect(key.clone(), &scope, address).await?;
            match session
                .call(Request::GetReceipt {
                    recipient: h.recipient.clone(),
                    id,
                    digest: offline_store::digest(&packet)?,
                })
                .await?
            {
                Response::DeliveryReceipt { proof: Some(proof) } => {
                    proof.verify(&packet)?;
                    Ok::<_, anyhow::Error>(Some(proof))
                }
                Response::DeliveryReceipt { proof: None } => Ok(None),
                _ => bail!("Receipt query rejected"),
            }
        }
        .await;
        match attempt {
            Ok(Some(proof)) => {
                db.record_delivery(&packet, &proof)?;
                return Ok(true);
            }
            Ok(None) => {}
            Err(e) => diag_eprintln!("RECEIPT_QUERY_UNAVAILABLE {e:#}"),
        }
    }
    Ok(false)
}

// Reuse the authenticated opaque mailbox protocol for the independent-device
// workspace. The caller owns the separate device store and authorization
// transaction; this adapter cannot manufacture a delivery acknowledgement.
pub(crate) async fn device_mailbox_round(
    key: Keypair,
    scope: LabScope,
    packet: Packet,
) -> Result<(Vec<String>, Option<Receipt>)> {
    let header = packet.header();
    ensure!(
        header.sender == key.public().to_peer_id().to_string(),
        "Mailbox sender mismatch"
    );
    let verified = packet.verify_now(header.recipient.parse()?, &scope)?;
    let data = String::from_utf8(packet.bytes()?)?;
    let digest = offline_store::digest(&packet)?;
    let mut stored = Vec::new();
    for address in verified.mailboxes {
        let mailbox = offline_crypto::peer(&address)?;
        let attempt = async {
            let mut s = Session::connect(key.clone(), &scope, address).await?;
            match s
                .call(Request::GetReceipt {
                    recipient: header.recipient.clone(),
                    id: header.id,
                    digest: digest.clone(),
                })
                .await?
            {
                Response::DeliveryReceipt { proof: Some(proof) } => {
                    proof.verify(&packet)?;
                    return Ok::<_, anyhow::Error>((true, Some(proof)));
                }
                Response::DeliveryReceipt { proof: None } => {}
                _ => bail!("Mailbox receipt query rejected"),
            }
            match s
                .call(Request::Put {
                    packet: data.clone(),
                })
                .await?
            {
                Response::Stored {
                    id,
                    digest: hash,
                    state,
                } if id == header.id
                    && hash == digest
                    && matches!(state.as_str(), "stored" | "duplicate" | "already-acked") =>
                {
                    Ok((true, None))
                }
                _ => bail!("Mailbox storage rejected"),
            }
        }
        .await;
        if let Ok((true, proof)) = attempt {
            stored.push(mailbox.to_string());
            if proof.is_some() {
                return Ok((stored, proof));
            }
        }
    }
    Ok((stored, None))
}
pub(crate) async fn device_mailbox_fetch(
    key: Keypair,
    scope: LabScope,
    contact: Contact,
    address: Multiaddr,
) -> Result<Vec<Packet>> {
    let owner = key.public().to_peer_id();
    let verified = contact.verify(owner, &scope, now_ms()?)?;
    ensure!(
        verified.mailboxes.contains(&address),
        "Mailbox not configured"
    );
    let mut s = Session::connect(key, &scope, address).await?;
    ensure!(
        matches!(
            s.call(Request::Policy {
                contact: serde_json::to_string(&contact)?
            })
            .await?,
            Response::PolicyUpdated
        ),
        "Mailbox policy update rejected"
    );
    let Response::Page { packets } = s.call(Request::Fetch).await? else {
        bail!("Mailbox fetch rejected")
    };
    ensure!(packets.len() <= PAGE as usize, "Mailbox page exceeds limit");
    packets
        .into_iter()
        .map(|data| {
            let packet = Packet::parse(data.as_bytes())?;
            let c = packet.verify_now(owner, &scope)?;
            ensure!(
                c.mailboxes
                    .iter()
                    .any(|a| offline_crypto::peer(a).ok() == Some(s.target)),
                "Packet not addressed to mailbox"
            );
            Ok(packet)
        })
        .collect()
}
pub(crate) async fn device_mailbox_ack(
    key: Keypair,
    scope: LabScope,
    address: Multiaddr,
    packets: Vec<(Packet, Receipt)>,
) -> Result<()> {
    ensure!(packets.len() <= PAGE as usize, "Too many mailbox receipts");
    let owner = key.public().to_peer_id();
    let mut s = Session::connect(key, &scope, address).await?;
    for (packet, proof) in packets {
        let c = packet.verify_now(owner, &scope)?;
        ensure!(
            c.mailboxes
                .iter()
                .any(|a| offline_crypto::peer(a).ok() == Some(s.target)),
            "Packet not addressed to mailbox"
        );
        proof.verify(&packet)?;
        let h = packet.header();
        ensure!(
            matches!(s.call(Request::Ack{sender:h.sender.clone(),id:h.id,digest:offline_store::digest(&packet)?,proof}).await?,Response::Acked{id}if id==h.id),
            "Mailbox receipt commit rejected"
        );
    }
    Ok(())
}
