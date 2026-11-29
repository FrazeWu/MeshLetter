//! Optional replicated, authenticated social directory and encrypted control
//! mailbox. No global account registry, no message admission via this service.
use crate::{
    discovery::{LabScope, LabTransport},
    offline_crypto,
    route_record::now_ms,
    social_wire::{Envelope, Profile},
};
use anyhow::{bail, ensure, Context, Result};
use futures::StreamExt;
use libp2p::{
    allow_block_list, connection_limits,
    core::{multiaddr::Protocol, upgrade, Transport},
    identity::Keypair,
    noise, request_response,
    swarm::{NetworkBehaviour, SwarmEvent},
    tcp, yamux, Multiaddr, PeerId, StreamProtocol, Swarm,
};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::{
    collections::{HashMap, HashSet},
    fs,
    net::Ipv4Addr,
    path::PathBuf,
    time::{Duration, Instant},
};
use uuid::Uuid;

const PROTOCOL: &str = "/p2pchat/social/1.0.0";
const PAGE: usize = 4;
const MAX_PEERS: usize = 32;
const MAX_TARGET_ROWS: i64 = 128;
const MAX_PAIR_ROWS: i64 = 12;
const MAX_TOTAL_ROWS: i64 = 1024;
const RATE: u32 = 180;
#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum Request {
    Publish(Profile),
    Find(String),
    Put(Envelope),
    Fetch,
    Ack {
        sender: String,
        id: Uuid,
        digest: Vec<u8>,
    },
}
#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum Response {
    Published,
    Profiles(Vec<Profile>),
    Stored { id: Uuid, digest: Vec<u8> },
    Page(Vec<Envelope>),
    Acked(Uuid),
    Rejected,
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
        pub(super) social: request_response::cbor::Behaviour<Request, Response>,
    }
}
use behaviour::{Behaviour, BehaviourEvent};
fn build(
    key: Keypair,
    scope: &LabScope,
    peers: &HashSet<PeerId>,
    server: bool,
) -> Result<Swarm<Behaviour>> {
    let local = key.public().to_peer_id();
    ensure!(
        !peers.is_empty() && peers.len() <= MAX_PEERS && !peers.contains(&local),
        "Require 1..=32 authorized remote peers"
    );
    let mut access = allow_block_list::Behaviour::<allow_block_list::AllowedPeers>::default();
    for p in peers {
        access.allow_peer(*p);
    }
    let transport = LabTransport(
        tcp::tokio::Transport::new(tcp::Config::default().nodelay(true)),
        scope.clone(),
    )
    .upgrade(upgrade::Version::V1Lazy)
    .authenticate(noise::Config::new(&key)?)
    .multiplex(yamux::Config::default())
    .boxed();
    let codec = request_response::cbor::codec::Codec::<Request, Response>::default()
        .set_request_size_maximum(32 * 1024)
        .set_response_size_maximum(112 * 1024);
    let social = request_response::Behaviour::with_codec(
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
            .with_request_timeout(Duration::from_secs(6))
            .with_max_concurrent_streams(8),
    );
    let limits = connection_limits::Behaviour::new(
        connection_limits::ConnectionLimits::default()
            .with_max_pending_incoming(Some(16))
            .with_max_pending_outgoing(Some(16))
            .with_max_established(Some(32))
            .with_max_established_per_peer(Some(2)),
    );
    Ok(Swarm::new(
        transport,
        Behaviour {
            access,
            limits,
            social,
        },
        local,
        libp2p::swarm::Config::with_tokio_executor()
            .with_idle_connection_timeout(Duration::from_secs(30))
            .with_max_negotiating_inbound_streams(16),
    ))
}
struct Database {
    conn: Connection,
}
impl Database {
    fn open(path: &std::path::Path, local: PeerId) -> Result<Self> {
        let mut options = fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        options.mode(0o600);
        let file = options.open(path)?;
        let meta = file.metadata()?;
        ensure!(meta.is_file(), "Social DB must be a regular file");
        #[cfg(unix)]
        ensure!(
            meta.permissions().mode() & 0o077 == 0,
            "Social DB must be private"
        );
        drop(file);
        let mut conn = Connection::open(path)?;
        conn.busy_timeout(Duration::from_secs(3))?;
        conn.execute_batch("PRAGMA synchronous=FULL; PRAGMA journal_mode=DELETE;")?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch("CREATE TABLE IF NOT EXISTS meta (singleton INTEGER PRIMARY KEY CHECK(singleton=1),owner TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS profiles (owner TEXT PRIMARY KEY,issued INTEGER NOT NULL,expires INTEGER NOT NULL,body BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS events (target TEXT NOT NULL,sender TEXT NOT NULL,id TEXT NOT NULL,expires INTEGER NOT NULL,digest BLOB NOT NULL,body BLOB,PRIMARY KEY(target,sender,id));")?;
        tx.execute(
            "INSERT OR IGNORE INTO meta VALUES(1,?1)",
            [local.to_string()],
        )?;
        let owner: String =
            tx.query_row("SELECT owner FROM meta WHERE singleton=1", [], |r| r.get(0))?;
        ensure!(
            owner == local.to_string(),
            "Social DB belongs to another node"
        );
        tx.commit()?;
        Ok(Self { conn })
    }
    fn handle(
        &mut self,
        authenticated: PeerId,
        peers: &HashSet<PeerId>,
        request: Request,
    ) -> Result<Response> {
        let now = now_ms()?;
        let auth = authenticated.to_string();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM events WHERE expires<=?1", [now])?;
        tx.execute("DELETE FROM profiles WHERE expires<=?1", [now])?;
        let result = match request {
            Request::Publish(profile) => {
                profile.verify(now)?;
                ensure!(profile.owner()? == authenticated, "Profile owner mismatch");
                let body = serde_json::to_vec(&profile)?;
                let old: Option<(u64, Vec<u8>)> = tx
                    .query_row(
                        "SELECT issued,body FROM profiles WHERE owner=?1",
                        [&auth],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                if let Some((issued, bytes)) = old {
                    ensure!(
                        profile.issued() > issued || (profile.issued() == issued && bytes == body),
                        "Stale or conflicting profile"
                    );
                }
                tx.execute("INSERT INTO profiles VALUES(?1,?2,?3,?4) ON CONFLICT(owner) DO UPDATE SET issued=excluded.issued,expires=excluded.expires,body=excluded.body",
                    params![auth,profile.issued(),profile.expires(),body])?;
                Response::Published
            }
            Request::Find(query) => {
                ensure!(!query.is_empty() && query.len() <= 160, "Invalid search");
                let mut stmt = tx.prepare("SELECT body FROM profiles ORDER BY owner LIMIT 32")?;
                let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
                let mut profiles = Vec::new();
                for row in rows {
                    let p: Profile = serde_json::from_slice(&row?)?;
                    if p.verify(now).is_ok() && peers.contains(&p.owner()?) && p.matches(&query) {
                        profiles.push(p);
                    }
                }
                Response::Profiles(profiles)
            }
            Request::Put(event) => {
                event.verify(now)?;
                let target = event.target()?;
                ensure!(
                    event.sender()? == authenticated && peers.contains(&target),
                    "Unauthorized social event"
                );
                let target = target.to_string();
                let id = event.id().to_string();
                let digest = event.digest()?;
                let old: Option<Vec<u8>> = tx
                    .query_row(
                        "SELECT digest FROM events WHERE target=?1 AND sender=?2 AND id=?3",
                        params![target, auth, id],
                        |r| r.get(0),
                    )
                    .optional()?;
                if let Some(old) = old {
                    ensure!(old == digest, "Conflicting social event");
                } else {
                    let rows: i64 = tx.query_row(
                        "SELECT count(*) FROM events WHERE target=?1",
                        [&target],
                        |r| r.get(0),
                    )?;
                    let pair: i64 = tx.query_row(
                        "SELECT count(*) FROM events WHERE target=?1 AND sender=?2",
                        params![target, auth],
                        |r| r.get(0),
                    )?;
                    let total: i64 =
                        tx.query_row("SELECT count(*) FROM events", [], |r| r.get(0))?;
                    ensure!(
                        rows < MAX_TARGET_ROWS && pair < MAX_PAIR_ROWS && total < MAX_TOTAL_ROWS,
                        "Social mailbox quota exceeded"
                    );
                    tx.execute(
                        "INSERT INTO events VALUES(?1,?2,?3,?4,?5,?6)",
                        params![
                            target,
                            auth,
                            id,
                            event.expires(),
                            digest,
                            serde_json::to_vec(&event)?
                        ],
                    )?;
                }
                Response::Stored {
                    id: event.id(),
                    digest,
                }
            }
            Request::Fetch => {
                let mut stmt=tx.prepare("SELECT body FROM events WHERE target=?1 AND body IS NOT NULL ORDER BY rowid LIMIT ?2")?;
                let rows =
                    stmt.query_map(params![auth, PAGE as i64], |r| r.get::<_, Vec<u8>>(0))?;
                let mut out = Vec::new();
                for row in rows {
                    out.push(serde_json::from_slice(&row?)?);
                }
                Response::Page(out)
            }
            Request::Ack { sender, id, digest } => {
                let _: PeerId = sender.parse()?;
                ensure!(digest.len() == 32, "Invalid social ack");
                let n=tx.execute("UPDATE events SET body=NULL WHERE target=?1 AND sender=?2 AND id=?3 AND digest=?4",params![auth,sender,id.to_string(),digest])?;
                ensure!(n == 1, "Unknown social ack");
                Response::Acked(id)
            }
        };
        tx.commit()?;
        Ok(result)
    }
}
pub(crate) async fn serve(
    key: Keypair,
    ips: Vec<Ipv4Addr>,
    listen: Multiaddr,
    db: PathBuf,
    allow: Vec<PeerId>,
) -> Result<()> {
    let scope = LabScope::new(ips)?;
    ensure!(
        scope.permits(&listen, true),
        "Social listen outside approved scope"
    );
    let local = key.public().to_peer_id();
    let peers: HashSet<_> = allow.into_iter().collect();
    let mut db = Database::open(&db, local)?;
    let mut swarm = build(key, &scope, &peers, true)?;
    swarm.listen_on(listen)?;
    let mut rates = HashMap::<PeerId, (Instant, u32)>::new();
    loop {
        tokio::select! {
            _=tokio::signal::ctrl_c()=>return Ok(()),
            event=swarm.select_next_some()=>match event{
                SwarmEvent::NewListenAddr{address,..}=>diag_println!("SOCIAL_LISTEN {}",address.with(Protocol::P2p(local))),
                SwarmEvent::ListenerError{error,..}=>bail!("Social listener: {error}"),
                SwarmEvent::Behaviour(BehaviourEvent::Social(request_response::Event::Message{peer,message:request_response::Message::Request{request,channel,..},..}))=>{
                    let rate=rates.entry(peer).or_insert((Instant::now(),0));
                    if rate.0.elapsed()>=Duration::from_secs(60){*rate=(Instant::now(),0);}
                    let response=if rate.1>=RATE{Response::Rejected}else{
                        rate.1+=1;db.handle(peer,&peers,request).unwrap_or(Response::Rejected)
                    };
                    let _=swarm.behaviour_mut().social.send_response(channel,response);
                }
                _=>{}
            }
        }
    }
}
pub(crate) struct Session {
    swarm: Swarm<Behaviour>,
    pub target: PeerId,
}
impl Session {
    pub async fn connect(key: Keypair, scope: &LabScope, address: Multiaddr) -> Result<Self> {
        ensure!(
            scope.permits(&address, false),
            "Social node outside approved scope"
        );
        let target = offline_crypto::peer(&address)?;
        let mut swarm = build(key, scope, &HashSet::from([target]), false)?;
        swarm.dial(address)?;
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match swarm.select_next_some().await {
                    SwarmEvent::ConnectionEstablished { peer_id, .. } if peer_id == target => {
                        return Ok::<_, anyhow::Error>(())
                    }
                    SwarmEvent::OutgoingConnectionError { error, .. } => {
                        bail!("Social node unavailable: {error}")
                    }
                    _ => {}
                }
            }
        })
        .await
        .context("Social connect deadline")??;
        Ok(Self { swarm, target })
    }
    pub async fn call(&mut self, request: Request) -> Result<Response> {
        let target = self.target;
        let id = self
            .swarm
            .behaviour_mut()
            .social
            .send_request(&target, request);
        tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                match self.swarm.select_next_some().await {
                    SwarmEvent::Behaviour(BehaviourEvent::Social(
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
                    SwarmEvent::Behaviour(BehaviourEvent::Social(
                        request_response::Event::OutboundFailure {
                            peer,
                            request_id,
                            error,
                            ..
                        },
                    )) if peer == target && request_id == id => bail!("Social request: {error}"),
                    SwarmEvent::ConnectionClosed {
                        peer_id,
                        num_established: 0,
                        ..
                    } if peer_id == target => bail!("Social node disconnected"),
                    _ => {}
                }
            }
        })
        .await
        .context("Social request deadline")?
    }
}
pub(crate) fn nodes(
    scope: &LabScope,
    owner: PeerId,
    addresses: &[String],
) -> Result<Vec<Multiaddr>> {
    ensure!(
        (1..=4).contains(&addresses.len()),
        "Configure 1..=4 social nodes"
    );
    let mut seen = HashSet::new();
    let mut result = Vec::new();
    for a in addresses {
        let addr: Multiaddr = a.parse()?;
        let peer = offline_crypto::peer(&addr)?;
        ensure!(
            scope.permits(&addr, false) && peer != owner && seen.insert(peer),
            "Invalid or duplicate social node"
        );
        result.push(addr);
    }
    Ok(result)
}
