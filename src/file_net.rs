//! Separate bounded ciphertext spool, authenticated by Noise and signed tickets.
use crate::{
    discovery::{LabScope, LabTransport},
    file_wire::{Cancellation, Completion, Ticket, CHUNK, MAX_FILE},
    offline_crypto,
    route_record::now_ms,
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
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
const PROTOCOL: &str = "/p2pchat/file/1.0.0";
#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum Request {
    Put {
        ticket: Ticket,
        index: usize,
        bytes: Vec<u8>,
    },
    Get {
        ticket: Ticket,
        index: usize,
    },
    Complete {
        ticket: Ticket,
        proof: Completion,
    },
    Status {
        ticket: Ticket,
    },
    Cancel {
        ticket: Ticket,
        proof: Cancellation,
    },
}
#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum Response {
    Stored(usize),
    Chunk(Vec<u8>),
    Missing,
    Completed(Completion),
    Pending,
    Cancelled(Cancellation),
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
        pub(super) file: request_response::cbor::Behaviour<Request, Response>,
    }
}
use behaviour::{Behaviour, BehaviourEvent};
fn build(
    key: Keypair,
    scope: &LabScope,
    peers: &HashSet<PeerId>,
    server: bool,
) -> Result<Swarm<Behaviour>> {
    let owner = key.public().to_peer_id();
    ensure!(
        !peers.is_empty() && peers.len() <= 32 && !peers.contains(&owner),
        "Require 1..=32 admitted identities"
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
    .authenticate(noise::Config::new(&key)?)
    .multiplex(yamux::Config::default())
    .boxed();
    // CBOR serializes Vec<u8> as integer sequence; bound wire size generously
    // while independently enforcing the exact ciphertext chunk length.
    let codec = request_response::cbor::codec::Codec::<Request, Response>::default()
        .set_request_size_maximum(2 * CHUNK as u64 + 8192)
        .set_response_size_maximum(2 * CHUNK as u64 + 8192);
    let file = request_response::Behaviour::with_codec(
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
            .with_request_timeout(Duration::from_secs(12))
            .with_max_concurrent_streams(4),
    );
    let limits = connection_limits::Behaviour::new(
        connection_limits::ConnectionLimits::default()
            .with_max_pending_incoming(Some(8))
            .with_max_pending_outgoing(Some(8))
            .with_max_established(Some(24))
            .with_max_established_per_peer(Some(2)),
    );
    Ok(Swarm::new(
        transport,
        Behaviour {
            access,
            limits,
            file,
        },
        owner,
        libp2p::swarm::Config::with_tokio_executor()
            .with_idle_connection_timeout(Duration::from_secs(30))
            .with_max_negotiating_inbound_streams(8),
    ))
}
type TransferRow = (Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>);
struct Db(Connection);
impl Db {
    fn open(path: &Path, owner: PeerId) -> Result<Self> {
        let mut options = fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        options.mode(0o600);
        let f = options.open(path)?;
        let meta = f.metadata()?;
        ensure!(meta.is_file(), "Expected regular spool DB");
        #[cfg(unix)]
        ensure!(
            meta.permissions().mode() & 0o077 == 0,
            "Spool DB must be private"
        );
        drop(f);
        let mut db = Connection::open(path)?;
        db.busy_timeout(Duration::from_secs(3))?;
        db.execute_batch(
            "PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;",
        )?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch("CREATE TABLE IF NOT EXISTS file_meta (singleton INTEGER PRIMARY KEY CHECK(singleton=1),owner TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS transfers (sender TEXT NOT NULL,id TEXT NOT NULL,recipient TEXT NOT NULL,expires INTEGER NOT NULL,ticket BLOB NOT NULL,bytes INTEGER NOT NULL,cancelled BLOB,proof BLOB,PRIMARY KEY(sender,id));
            CREATE TABLE IF NOT EXISTS chunks (sender TEXT NOT NULL,id TEXT NOT NULL,part INTEGER NOT NULL,data BLOB NOT NULL,PRIMARY KEY(sender,id,part),FOREIGN KEY(sender,id) REFERENCES transfers(sender,id) ON DELETE CASCADE);")?;
        tx.execute(
            "INSERT OR IGNORE INTO file_meta VALUES(1,?1)",
            [owner.to_string()],
        )?;
        let bound: String =
            tx.query_row("SELECT owner FROM file_meta WHERE singleton=1", [], |r| {
                r.get(0)
            })?;
        ensure!(bound == owner.to_string(), "Wrong spool owner");
        tx.commit()?;
        Ok(Self(db))
    }
    fn prune(&mut self, now: u64) -> Result<()> {
        self.0
            .execute("DELETE FROM transfers WHERE expires<=?1", [now])?;
        Ok(())
    }
    fn handle(
        &mut self,
        peer: PeerId,
        peers: &HashSet<PeerId>,
        request: Request,
    ) -> Result<Response> {
        let ticket = match &request {
            Request::Put { ticket, .. }
            | Request::Get { ticket, .. }
            | Request::Complete { ticket, .. }
            | Request::Status { ticket }
            | Request::Cancel { ticket, .. } => ticket,
        };
        let now = now_ms()?;
        ticket.verify(now)?;
        let sender = ticket.sender()?;
        let recipient = ticket.recipient()?;
        ensure!(
            peers.contains(&sender) && peers.contains(&recipient),
            "Both transfer peers must be admitted"
        );
        ensure!(
            match &request {
                Request::Put { .. } => peer == sender,
                Request::Get { .. } | Request::Complete { .. } => peer == recipient,
                _ => peer == sender || peer == recipient,
            },
            "Unauthorized file operation"
        );
        let id = ticket.id().to_string();
        let sender = sender.to_string();
        let recipient = recipient.to_string();
        let encoded = serde_json::to_vec(ticket)?;
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM transfers WHERE expires<=?1", [now])?;
        let existing: Option<TransferRow> = tx
            .query_row(
                "SELECT ticket,cancelled,proof FROM transfers WHERE sender=?1 AND id=?2",
                params![sender, id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if let Some((old, cancelled, proof)) = &existing {
            ensure!(*old == encoded, "Conflicting transfer ticket");
            if let Some(cancelled) = cancelled {
                let proof: Cancellation = serde_json::from_slice(cancelled)?;
                proof.verify(ticket)?;
                tx.commit()?;
                return Ok(Response::Cancelled(proof));
            }
            if let Some(proof) = proof {
                let proof: Completion = serde_json::from_slice(proof)?;
                tx.commit()?;
                return Ok(Response::Completed(proof));
            }
        } else if matches!(
            &request,
            Request::Put { .. } | Request::Cancel { .. } | Request::Complete { .. }
        ) {
            let count: i64 = tx.query_row("SELECT count(*) FROM transfers", [], |r| r.get(0))?;
            let (rows, used): (i64, i64) = tx.query_row(
                "SELECT count(*),coalesce(sum(bytes),0) FROM transfers WHERE recipient=?1",
                [&recipient],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let global: i64 =
                tx.query_row("SELECT coalesce(sum(bytes),0) FROM transfers", [], |r| {
                    r.get(0)
                })?;
            ensure!(
                count < 128
                    && rows < 16
                    && used + ticket.size() as i64 <= 8 * MAX_FILE as i64
                    && global + ticket.size() as i64 <= 32 * MAX_FILE as i64,
                "File spool quota exceeded"
            );
            tx.execute("INSERT INTO transfers(sender,id,recipient,expires,ticket,bytes) VALUES(?1,?2,?3,?4,?5,?6)",params![sender,id,recipient,ticket.expires(),encoded,ticket.size()])?;
        } else {
            tx.commit()?;
            return Ok(Response::Missing);
        }
        let result = match request {
            Request::Put {
                ticket,
                index,
                bytes,
            } => {
                ticket.validate_chunk(index, &bytes)?;
                let old: Option<Vec<u8>> = tx
                    .query_row(
                        "SELECT data FROM chunks WHERE sender=?1 AND id=?2 AND part=?3",
                        params![sender, id, index],
                        |r| r.get(0),
                    )
                    .optional()?;
                if let Some(old) = old {
                    ensure!(old == bytes, "Conflicting chunk");
                } else {
                    tx.execute(
                        "INSERT INTO chunks VALUES(?1,?2,?3,?4)",
                        params![sender, id, index, bytes],
                    )?;
                }
                Response::Stored(index)
            }
            Request::Get { index, .. } => {
                ensure!(index < ticket.total(), "Invalid chunk index");
                let chunk: Option<Vec<u8>> = tx
                    .query_row(
                        "SELECT data FROM chunks WHERE sender=?1 AND id=?2 AND part=?3",
                        params![sender, id, index],
                        |r| r.get(0),
                    )
                    .optional()?;
                chunk.map_or(Response::Missing, Response::Chunk)
            }
            Request::Complete { ticket, proof } => {
                proof.verify(&ticket)?;
                tx.execute(
                    "UPDATE transfers SET proof=?3 WHERE sender=?1 AND id=?2",
                    params![sender, id, serde_json::to_vec(&proof)?],
                )?;
                tx.execute(
                    "DELETE FROM chunks WHERE sender=?1 AND id=?2",
                    params![sender, id],
                )?;
                Response::Completed(proof)
            }
            Request::Status { .. } => Response::Pending,
            Request::Cancel { ticket, proof } => {
                proof.verify(&ticket)?;
                tx.execute(
                    "UPDATE transfers SET cancelled=?3 WHERE sender=?1 AND id=?2",
                    params![sender, id, serde_json::to_vec(&proof)?],
                )?;
                tx.execute(
                    "DELETE FROM chunks WHERE sender=?1 AND id=?2",
                    params![sender, id],
                )?;
                Response::Cancelled(proof)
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
        "File spool outside scoped network"
    );
    let owner = key.public().to_peer_id();
    let peers: HashSet<_> = allow.into_iter().collect();
    let mut db = Db::open(&db, owner)?;
    let mut swarm = build(key, &scope, &peers, true)?;
    swarm.listen_on(listen)?;
    let mut rates = HashMap::<PeerId, (Instant, u32)>::new();
    let mut prune = tokio::time::interval(Duration::from_secs(60));
    loop {
        tokio::select! {
            _=tokio::signal::ctrl_c()=>return Ok(()),
            _=prune.tick()=>{db.prune(now_ms()?)?;},
            event=swarm.select_next_some()=>match event{
                SwarmEvent::NewListenAddr{address,..}=>diag_println!("FILE_LISTEN {}",address.with(Protocol::P2p(owner))),
                SwarmEvent::ListenerError{error,..}=>bail!("File spool listen: {error}"),
                SwarmEvent::Behaviour(BehaviourEvent::File(request_response::Event::Message{peer,message:request_response::Message::Request{request,channel,..},..}))=>{
                    let rate=rates.entry(peer).or_insert((Instant::now(),0));if rate.0.elapsed()>=Duration::from_secs(60){*rate=(Instant::now(),0);}
                    let response=if rate.1>=240{Response::Rejected}else{rate.1+=1;db.handle(peer,&peers,request).unwrap_or(Response::Rejected)};
                    let _=swarm.behaviour_mut().file.send_response(channel,response);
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
    pub async fn connect(key: Keypair, scope: &LabScope, addr: Multiaddr) -> Result<Self> {
        ensure!(
            scope.permits(&addr, false),
            "File spool outside approved scope"
        );
        let target = offline_crypto::peer(&addr)?;
        let mut swarm = build(key, scope, &HashSet::from([target]), false)?;
        swarm.dial(addr)?;
        tokio::time::timeout(Duration::from_secs(6), async {
            loop {
                match swarm.select_next_some().await {
                    SwarmEvent::ConnectionEstablished { peer_id, .. } if peer_id == target => {
                        return Ok::<_, anyhow::Error>(())
                    }
                    SwarmEvent::OutgoingConnectionError { error, .. } => {
                        bail!("Spool unavailable: {error}")
                    }
                    _ => {}
                }
            }
        })
        .await
        .context("File spool connection deadline")??;
        Ok(Self { swarm, target })
    }
    pub async fn call(&mut self, request: Request) -> Result<Response> {
        let target = self.target;
        let id = self
            .swarm
            .behaviour_mut()
            .file
            .send_request(&target, request);
        tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                match self.swarm.select_next_some().await {
                    SwarmEvent::Behaviour(BehaviourEvent::File(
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
                    SwarmEvent::Behaviour(BehaviourEvent::File(
                        request_response::Event::OutboundFailure {
                            peer,
                            request_id,
                            error,
                            ..
                        },
                    )) if peer == target && request_id == id => {
                        bail!("File spool request: {error}")
                    }
                    SwarmEvent::ConnectionClosed {
                        peer_id,
                        num_established: 0,
                        ..
                    } if peer_id == target => bail!("File spool disconnected"),
                    _ => {}
                }
            }
        })
        .await
        .context("File request deadline")?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file_wire::Offer;
    #[test]
    fn only_endpoints_and_exact_signed_chunks_and_cancellation() {
        let root =
            std::env::temp_dir().join(format!("p2pchat-file-spool-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let a = Keypair::generate_ed25519();
        let b = Keypair::generate_ed25519();
        let c = Keypair::generate_ed25519();
        let n = Keypair::generate_ed25519();
        let alice = a.public().to_peer_id();
        let bob = b.public().to_peer_id();
        let charlie = c.public().to_peer_id();
        let node = n.public().to_peer_id();
        let peers = HashSet::from([alice, bob, charlie]);
        let (offer, mut chunks) = Offer::create(
            &a,
            bob,
            "x.bin",
            &vec![17u8; CHUNK + 1],
            vec![format!("/ip4/127.0.0.1/tcp/9876/p2p/{node}")],
            &LabScope::new(vec![]).unwrap(),
        )
        .unwrap();
        let ticket = offer.ticket;
        let mut db = Db::open(&root.join("spool.db"), node).unwrap();
        let put = |bytes: Vec<u8>| Request::Put {
            ticket: ticket.clone(),
            index: 0,
            bytes,
        };
        assert!(db.handle(charlie, &peers, put(chunks[0].clone())).is_err());
        assert!(matches!(
            db.handle(alice, &peers, put(chunks[0].clone())).unwrap(),
            Response::Stored(0)
        ));
        assert!(matches!(
            db.handle(alice, &peers, put(chunks[0].clone())).unwrap(),
            Response::Stored(0)
        ));
        let get = || Request::Get {
            ticket: ticket.clone(),
            index: 0,
        };
        assert!(db.handle(charlie, &peers, get()).is_err());
        assert!(
            matches!(db.handle(bob,&peers,get()).unwrap(),Response::Chunk(bytes) if bytes==chunks[0])
        );
        chunks[0][0] ^= 1;
        assert!(db.handle(alice, &peers, put(chunks[0].clone())).is_err());
        assert!(Cancellation::create(&c, &ticket).is_err());
        let cancel = Cancellation::create(&b, &ticket).unwrap();
        assert!(
            matches!(db.handle(bob,&peers,Request::Cancel{ticket:ticket.clone(),proof:cancel}).unwrap(),Response::Cancelled(proof) if proof.verify(&ticket).is_ok())
        );
        drop(db);
        let mut db = Db::open(&root.join("spool.db"), node).unwrap();
        assert!(
            matches!(db.handle(alice,&peers,put(chunks[0].clone())).unwrap(),Response::Cancelled(proof) if proof.verify(&ticket).is_ok())
        );
        assert_eq!(
            db.0.query_row("SELECT count(*) FROM chunks", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0
        );
        drop(db);
        fs::remove_dir_all(root).unwrap();
    }
}
