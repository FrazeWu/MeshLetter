//! Direct, opt-in intra-account device link. Uses scoped Noise/Yamux and
//! verifier-owned proof-of-possession. A root must be online; this is not
//! the distributed multi-device messaging protocol or a central service.
use crate::{
    client::Client,
    device,
    discovery::{LabScope, LabTransport},
    route_record::now_ms,
};
use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use futures::StreamExt;
use libp2p::{
    allow_block_list, connection_limits,
    core::{multiaddr::Protocol, upgrade, Transport},
    identity::{Keypair, PublicKey},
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

const PROTOCOL: &str = "/p2pchat/device-link/1.0.0";
const MAX_ROUTE: usize = 2048;
const MAX_PROOF: usize = 48 * 1024;
const ROUTE_TTL: u64 = 4 * 60 * 60 * 1000;
const MAX_PAGE: u8 = 16;
const MAX_CONTACTS: usize = 64;
const MAX_RATE: u32 = 60;
const DOMAIN: &[u8] = b"p2pchat/device-link-route/v1\0";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteBody {
    version: u8,
    account: String,
    address: String,
    issued: u64,
    expires: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Route {
    body: RouteBody,
    public: String,
    signature: String,
}
fn signed(body: &RouteBody) -> Result<Vec<u8>> {
    let mut bytes = DOMAIN.to_vec();
    bytes.extend(serde_json::to_vec(body)?);
    Ok(bytes)
}
impl Route {
    fn create(key: &Keypair, address: Multiaddr, scope: &LabScope, now: u64) -> Result<Self> {
        let body = RouteBody {
            version: 1,
            account: key.public().to_peer_id().to_string(),
            address: address.to_string(),
            issued: now,
            expires: now.checked_add(ROUTE_TTL).context("Time overflow")?,
        };
        let route = Self {
            public: B64.encode(key.public().encode_protobuf()),
            signature: B64.encode(key.sign(&signed(&body)?)?),
            body,
        };
        route.verify(key.public().to_peer_id(), scope, now)?;
        Ok(route)
    }
    fn verify(&self, account: PeerId, scope: &LabScope, now: u64) -> Result<Multiaddr> {
        let b = &self.body;
        ensure!(
            b.version == 1
                && b.account == account.to_string()
                && b.issued <= now.saturating_add(120_000)
                && b.expires == b.issued.checked_add(ROUTE_TTL).context("Time overflow")?
                && now < b.expires,
            "Invalid or expired account route"
        );
        let address: Multiaddr = b.address.parse()?;
        ensure!(
            scope.permits(&address, false)
                && matches!(address.iter().last(),Some(Protocol::P2p(p))if p==account),
            "Route outside approved private scope or wrong peer"
        );
        let public = PublicKey::try_decode_protobuf(&B64.decode(&self.public)?)?;
        ensure!(
            public.to_peer_id() == account
                && public.verify(&signed(b)?, &B64.decode(&self.signature)?),
            "Invalid account route signature"
        );
        Ok(address)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) enum Query {
    Profile,
    Contacts,
    History {
        peer: String,
        limit: u8,
    },
    Delta {
        peer: String,
        limit: u8,
        known: Vec<KnownMessage>,
    },
}
#[derive(Debug, Serialize, Deserialize)]
enum Request {
    Registry,
    Challenge,
    Read {
        proof: String,
        query: Query,
    },
    Send {
        proof: String,
        operation: uuid::Uuid,
        peer: String,
        text: String,
    },
}
#[derive(Debug, Serialize, Deserialize)]
enum Response {
    Registry(String),
    Challenge(String),
    Snapshot(Snapshot),
    Queued(SendReceipt),
    Rejected,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContactView {
    pub peer: String,
    pub username: Option<String>,
    pub display_name: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MessageView {
    pub id: String,
    pub outgoing: bool,
    pub text: String,
    pub timestamp_ms: u64,
    pub state: String,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Snapshot {
    pub account: String,
    pub device: String,
    pub registry_sequence: u64,
    pub username: String,
    pub display_name: Option<String>,
    pub contacts: Option<Vec<ContactView>>,
    pub history_peer: Option<String>,
    pub messages: Option<Vec<MessageView>>,
    pub truncated: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KnownMessage {
    pub id: String,
    pub outgoing: bool,
    pub digest: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SendReceipt {
    pub account: String,
    pub device: String,
    pub operation: uuid::Uuid,
    pub message_id: String,
    pub replayed: bool,
    pub state: String,
}
pub(crate) fn message_digest(message: &MessageView) -> Result<String> {
    use sha2::{Digest, Sha256};
    Ok(format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(message)?)
    ))
}
fn validate_known(known: &[KnownMessage]) -> Result<()> {
    ensure!(known.len() <= 100, "Too many known messages");
    let mut seen = HashSet::new();
    for m in known {
        ensure!(
            m.id.parse::<uuid::Uuid>().is_ok()
                && m.digest.len() == 64
                && m.digest.bytes().all(|b| b.is_ascii_hexdigit())
                && seen.insert((&m.id, m.outgoing)),
            "Invalid or duplicate message fingerprint"
        );
    }
    Ok(())
}
fn text_history(client: &Client, peer: &str) -> Result<Vec<MessageView>> {
    let p: PeerId = peer.parse()?;
    ensure!(
        client
            .conversations()?
            .iter()
            .any(|c| c.peer == p.to_string()),
        "Unknown or blocked contact"
    );
    Ok(client
        .history(&p.to_string())?
        .into_iter()
        .filter_map(|m| {
            if m.file_name.is_some() {
                return None;
            }
            m.text.map(|text| MessageView {
                id: m.id,
                outgoing: m.outgoing,
                text,
                timestamp_ms: m.timestamp_ms,
                state: m.state,
            })
        })
        .collect())
}
mod behaviour {
    #![allow(unreachable_code, reason = "libp2p derive for Infallible behaviours")]
    use super::*;
    #[derive(NetworkBehaviour)]
    pub(super) struct Behaviour {
        pub(super) access: allow_block_list::Behaviour<allow_block_list::AllowedPeers>,
        pub(super) limits: connection_limits::Behaviour,
        pub(super) link: request_response::cbor::Behaviour<Request, Response>,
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
        !peers.is_empty() && peers.len() <= 32 && !peers.contains(&local),
        "No eligible devices"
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
        .set_request_size_maximum(64 * 1024)
        .set_response_size_maximum(192 * 1024);
    let link = request_response::Behaviour::with_codec(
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
            .with_max_concurrent_streams(4),
    );
    let limits = connection_limits::Behaviour::new(
        connection_limits::ConnectionLimits::default()
            .with_max_pending_incoming(Some(16))
            .with_max_pending_outgoing(Some(8))
            .with_max_established(Some(32))
            .with_max_established_per_peer(Some(1)),
    );
    Ok(Swarm::new(
        transport,
        Behaviour {
            access,
            limits,
            link,
        },
        local,
        libp2p::swarm::Config::with_tokio_executor()
            .with_idle_connection_timeout(Duration::from_secs(20))
            .with_max_negotiating_inbound_streams(8),
    ))
}
fn scope(ips: &[String]) -> Result<LabScope> {
    LabScope::new(
        ips.iter()
            .map(|s| s.parse::<Ipv4Addr>())
            .collect::<Result<Vec<_>, _>>()?,
    )
}
fn snapshot(
    client: &Client,
    device: PeerId,
    seq: u64,
    query: Query,
    share_history: bool,
) -> Result<Snapshot> {
    let mut result = Snapshot {
        account: client.peer_id(),
        device: device.to_string(),
        registry_sequence: seq,
        username: client.username()?,
        display_name: client.display_name()?,
        contacts: None,
        history_peer: None,
        messages: None,
        truncated: false,
    };
    match query {
        Query::Profile => {}
        Query::Contacts => {
            ensure!(share_history, "Contact and history sharing not enabled");
            let contacts = client.conversations()?;
            result.truncated = contacts.len() > MAX_CONTACTS;
            result.contacts = Some(
                contacts
                    .into_iter()
                    .take(MAX_CONTACTS)
                    .map(|c| ContactView {
                        peer: c.peer,
                        username: c.username,
                        display_name: c.display_name,
                    })
                    .collect(),
            );
        }
        Query::History { peer, limit } => {
            ensure!(
                share_history && (1..=MAX_PAGE).contains(&limit),
                "History preview not enabled or invalid page size"
            );
            let p: PeerId = peer.parse()?;
            let all = text_history(client, &p.to_string())?;
            result.truncated = all.len() > limit as usize;
            result.history_peer = Some(p.to_string());
            result.messages = Some(
                all.into_iter()
                    .rev()
                    .take(limit as usize)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect(),
            );
        }
        Query::Delta { peer, limit, known } => {
            ensure!(
                share_history && (1..=MAX_PAGE).contains(&limit),
                "History sync not enabled or invalid page size"
            );
            validate_known(&known)?;
            let p: PeerId = peer.parse()?;
            let mut changed = Vec::new();
            for m in text_history(client, &p.to_string())? {
                let digest = message_digest(&m)?;
                if !known
                    .iter()
                    .any(|k| k.id == m.id && k.outgoing == m.outgoing && k.digest == digest)
                {
                    changed.push(m);
                }
            }
            result.truncated = changed.len() > limit as usize;
            result.history_peer = Some(p.to_string());
            result.messages = Some(changed.into_iter().take(limit as usize).collect());
        }
    }
    while serde_json::to_vec(&result)?.len() > 128 * 1024 {
        let messages = result
            .messages
            .as_mut()
            .context("Snapshot exceeds preview budget")?;
        ensure!(messages.len() > 1, "Single message exceeds preview budget");
        messages.pop();
        result.truncated = true;
    }
    Ok(result)
}
struct Server {
    root: PathBuf,
    client: Client,
    account: PeerId,
    sessions: HashMap<PeerId, device::ChallengeSession>,
    rates: HashMap<PeerId, (Instant, u32)>,
    share_history: bool,
    allow_send: bool,
}
impl Server {
    fn handle(&mut self, peer: PeerId, request: Request) -> Result<Response> {
        let rate = self.rates.entry(peer).or_insert((Instant::now(), 0));
        if rate.0.elapsed() >= Duration::from_secs(60) {
            *rate = (Instant::now(), 0);
        }
        ensure!(rate.1 < MAX_RATE, "Rate limit");
        rate.1 += 1;
        match request {
            Request::Registry => Ok(Response::Registry(device::link_registry(
                &self.root, peer, false,
            )?)),
            Request::Challenge => {
                device::link_registry(&self.root, peer, true)?;
                let session = device::ChallengeSession::new(
                    &self.account.to_string(),
                    &peer.to_string(),
                    &self.account.to_string(),
                )?;
                let encoded = serde_json::to_string(session.challenge())?;
                self.sessions.insert(peer, session);
                Ok(Response::Challenge(encoded))
            }
            Request::Send {
                proof,
                operation,
                peer: target,
                text,
            } => {
                let session = self
                    .sessions
                    .remove(&peer)
                    .context("No pending challenge")?;
                ensure!(
                    self.allow_send && proof.len() <= MAX_PROOF,
                    "Device sending not enabled"
                );
                let proof: device::Proof = serde_json::from_str(&proof)?;
                let (id, replayed) =
                    device::link_verified(&self.root, peer, session, &proof, |_| {
                        self.client
                            .prepare_device_text(peer, operation, &target, &text)
                    })?;
                Ok(Response::Queued(SendReceipt {
                    account: self.account.to_string(),
                    device: peer.to_string(),
                    operation,
                    message_id: id.to_string(),
                    replayed,
                    state: "queued".into(),
                }))
            }
            Request::Read { proof, query } => {
                // Consume the challenge before parsing, including on failure.
                let session = self
                    .sessions
                    .remove(&peer)
                    .context("No pending challenge")?;
                ensure!(proof.len() <= MAX_PROOF, "Proof too large");
                let proof: device::Proof = serde_json::from_str(&proof)?;
                let view = device::link_verified(&self.root, peer, session, &proof, |seq| {
                    snapshot(&self.client, peer, seq, query, self.share_history)
                })?;
                Ok(Response::Snapshot(view))
            }
        }
    }
}
struct LinkService {
    swarm: Swarm<Behaviour>,
    server: Server,
    key: Keypair,
    scope: LabScope,
    duration: Duration,
}
impl LinkService {
    fn new(
        root: PathBuf,
        ips: Vec<String>,
        listen: Multiaddr,
        share_history: bool,
        allow_send: bool,
        duration: Duration,
    ) -> Result<Self> {
        ensure!(
            !duration.is_zero() && duration <= Duration::from_secs(4 * 3600),
            "Link service duration must be 1..14400 seconds"
        );
        let scope = scope(&ips)?;
        ensure!(
            scope.permits(&listen, true),
            "Listen outside approved private scope"
        );
        let key = device::link_root_key(&root)?;
        let account = key.public().to_peer_id();
        let peers = device::link_known_devices(&root)?;
        let client = Client::open(root.clone(), ips)?;
        let mut swarm = build(key.clone(), &scope, &peers, true)?;
        let server = Server {
            root,
            client,
            account,
            sessions: HashMap::new(),
            rates: HashMap::new(),
            share_history,
            allow_send,
        };
        swarm.listen_on(listen)?;
        Ok(Self {
            swarm,
            server,
            key,
            scope,
            duration,
        })
    }
    async fn run(mut self, ready: impl FnOnce(String, String) -> Result<()>) -> Result<()> {
        let end = tokio::time::sleep(self.duration);
        tokio::pin!(end);
        let startup = tokio::time::sleep(Duration::from_secs(10));
        tokio::pin!(startup);
        let mut ready = Some(ready);
        loop {
            tokio::select! {
                _=&mut end=>return Ok(()),
                _=&mut startup,if ready.is_some()=>bail!("Device link listen deadline"),
                event=self.swarm.select_next_some()=>match event{
                    SwarmEvent::NewListenAddr{address,..} if ready.is_some()=>{
                        let route=Route::create(&self.key,address.with(Protocol::P2p(self.server.account)),&self.scope,now_ms()?)?;
                        let encoded=serde_json::to_string(&route)?;
                        ensure!(encoded.len()<=MAX_ROUTE,"Route too large");
                        ready.take().expect("ready callback")(route.body.address,encoded)?;
                    }
                    SwarmEvent::ListenerError{error,..}=>bail!("Device link listener: {error}"),
                    SwarmEvent::ListenerClosed{..}=>bail!("Device link listener closed"),
                    SwarmEvent::ConnectionClosed{peer_id,num_established:0,..}=>{self.server.sessions.remove(&peer_id);}
                    SwarmEvent::Behaviour(BehaviourEvent::Link(request_response::Event::Message{peer,message:request_response::Message::Request{request,channel,..},..}))=>{
                        let response=self.server.handle(peer,request).unwrap_or(Response::Rejected);
                        let _=self.swarm.behaviour_mut().link.send_response(channel,response);
                    }
                    _=>{}
                }
            }
        }
    }
}
pub(crate) async fn serve(
    root: PathBuf,
    ips: Vec<String>,
    listen: Multiaddr,
    route_output: PathBuf,
    share_history: bool,
    allow_send: bool,
    duration: Duration,
) -> Result<()> {
    let service = LinkService::new(root, ips, listen, share_history, allow_send, duration)?;
    tokio::select! {
        _=tokio::signal::ctrl_c()=>Ok(()),
        result=service.run(|address,record|{
            device::write_record(&route_output,&record)?;
            println!("DEVICE_LINK_READY {address}");
            Ok(())
        })=>result,
    }
}
/// Foreground application-owned device link. No daemon, and Drop stops it.
#[derive(Clone, Debug)]
pub struct LinkState {
    pub state: String,
    pub address: Option<String>,
    pub route: Option<String>,
    pub error: Option<String>,
}
pub struct LinkRuntime {
    task: tokio::task::JoinHandle<()>,
    state: std::sync::Arc<std::sync::Mutex<LinkState>>,
}
impl LinkRuntime {
    pub fn start(
        root: PathBuf,
        ips: Vec<String>,
        listen: &str,
        share_history: bool,
        allow_send: bool,
        seconds: u32,
    ) -> Result<Self> {
        let service = LinkService::new(
            root,
            ips,
            listen.parse()?,
            share_history,
            allow_send,
            Duration::from_secs(seconds.into()),
        )?;
        let state = std::sync::Arc::new(std::sync::Mutex::new(LinkState {
            state: "starting".into(),
            address: None,
            route: None,
            error: None,
        }));
        let worker_state = state.clone();
        let task = tokio::spawn(async move {
            let ready_state = worker_state.clone();
            let outcome = service
                .run(move |address, route| {
                    let mut s = ready_state
                        .lock()
                        .map_err(|_| anyhow::anyhow!("Device link state poisoned"))?;
                    *s = LinkState {
                        state: "ready".into(),
                        address: Some(address),
                        route: Some(route),
                        error: None,
                    };
                    Ok(())
                })
                .await;
            if let Ok(mut s) = worker_state.lock() {
                *s = LinkState {
                    state: if outcome.is_ok() { "stopped" } else { "error" }.into(),
                    address: None,
                    route: None,
                    error: outcome.err().map(|e| e.to_string()),
                };
            }
        });
        Ok(Self { task, state })
    }
    pub fn state(&self) -> LinkState {
        let state = self.state.lock().expect("Device link state").clone();
        if self.task.is_finished() && matches!(state.state.as_str(), "starting" | "ready") {
            return LinkState {
                state: "error".into(),
                address: None,
                route: None,
                error: Some("Device link task ended unexpectedly".into()),
            };
        }
        state
    }
    pub async fn quiesce(mut self) {
        self.task.abort();
        let _ = (&mut self.task).await;
    }
    pub fn finished(&self) -> bool {
        self.task.is_finished()
    }
}
impl Drop for LinkRuntime {
    fn drop(&mut self) {
        self.task.abort();
    }
}
struct Session {
    swarm: Swarm<Behaviour>,
    target: PeerId,
}
impl Session {
    async fn connect(
        key: Keypair,
        scope: &LabScope,
        address: Multiaddr,
        target: PeerId,
    ) -> Result<Self> {
        let mut swarm = build(key, scope, &HashSet::from([target]), false)?;
        swarm.dial(address)?;
        tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                match swarm.select_next_some().await {
                    SwarmEvent::ConnectionEstablished { peer_id, .. } if peer_id == target => {
                        return Ok::<_, anyhow::Error>(())
                    }
                    SwarmEvent::OutgoingConnectionError { error, .. } => {
                        bail!("Account device link unavailable: {error}")
                    }
                    _ => {}
                }
            }
        })
        .await
        .context("Device link connection deadline")??;
        Ok(Self { swarm, target })
    }
    async fn call(&mut self, request: Request) -> Result<Response> {
        let id = self
            .swarm
            .behaviour_mut()
            .link
            .send_request(&self.target, request);
        tokio::time::timeout(Duration::from_secs(12), async {
            loop {
                match self.swarm.select_next_some().await {
                    SwarmEvent::Behaviour(BehaviourEvent::Link(
                        request_response::Event::Message {
                            peer,
                            message:
                                request_response::Message::Response {
                                    request_id,
                                    response,
                                },
                            ..
                        },
                    )) if peer == self.target && request_id == id => return Ok(response),
                    SwarmEvent::Behaviour(BehaviourEvent::Link(
                        request_response::Event::OutboundFailure {
                            peer,
                            request_id,
                            error,
                            ..
                        },
                    )) if peer == self.target && request_id == id => {
                        bail!("Device link request failed: {error}")
                    }
                    SwarmEvent::ConnectionClosed {
                        peer_id,
                        num_established: 0,
                        ..
                    } if peer_id == self.target => bail!("Account device link disconnected"),
                    _ => {}
                }
            }
        })
        .await
        .context("Device link request deadline")?
    }
}
async fn authenticated(
    dir: &Path,
    route_path: &Path,
    ips: Vec<String>,
) -> Result<(Session, PeerId, PeerId, u64, String)> {
    let (key, account) = device::link_device_key(dir)?;
    let peer = key.public().to_peer_id();
    let scope = scope(&ips)?;
    let route = String::from_utf8(crate::social::read_bounded(route_path, MAX_ROUTE)?)?;
    let route: Route = serde_json::from_str(&route)?;
    let address = route.verify(account, &scope, now_ms()?)?;
    let mut session = Session::connect(key, &scope, address, account).await?;
    let Response::Registry(registry) = session.call(Request::Registry).await? else {
        bail!("Account rejected registry request; confirm the root link and authorization")
    };
    let info = device::import_registry(dir, &registry)?;
    ensure!(
        info.state == "authorized",
        "Device authorization is {}",
        info.state
    );
    let Response::Challenge(challenge) = session.call(Request::Challenge).await? else {
        bail!("Account refused device challenge")
    };
    ensure!(challenge.len() <= 2048, "Invalid challenge length");
    let challenge: device::Challenge = serde_json::from_str(&challenge)?;
    device::verify_link_challenge(&challenge, account, peer)?;
    let proof = serde_json::to_string(&device::prove(dir, &challenge)?)?;
    ensure!(proof.len() <= MAX_PROOF, "Proof exceeds limit");
    Ok((session, account, peer, info.sequence, proof))
}
pub(crate) async fn connect(
    dir: &Path,
    route_path: &Path,
    ips: Vec<String>,
    query: Query,
) -> Result<Snapshot> {
    let (mut session, account, peer, sequence, proof) = authenticated(dir, route_path, ips).await?;
    let Response::Snapshot(result) = session
        .call(Request::Read {
            proof,
            query: query.clone(),
        })
        .await?
    else {
        bail!("Account refused read; authorization may have changed or history sharing is disabled")
    };
    ensure!(
        result.account == account.to_string()
            && result.device == peer.to_string()
            && result.registry_sequence == sequence,
        "Snapshot identity or sequence mismatch"
    );
    match query {
        Query::Profile => ensure!(
            result.contacts.is_none() && result.messages.is_none() && result.history_peer.is_none(),
            "Unexpected private data in profile"
        ),
        Query::Contacts => ensure!(
            result
                .contacts
                .as_ref()
                .is_some_and(|c| c.len() <= MAX_CONTACTS)
                && result.history_peer.is_none()
                && result.messages.is_none(),
            "Invalid contact snapshot"
        ),
        Query::History { peer, limit } | Query::Delta { peer, limit, .. } => {
            let target: PeerId = peer.parse()?;
            ensure!(
                result.contacts.is_none()
                    && result.history_peer.as_deref() == Some(target.to_string().as_str())
                    && result
                        .messages
                        .as_ref()
                        .is_some_and(|m| m.len() <= limit as usize),
                "Invalid history snapshot"
            );
        }
    }
    Ok(result)
}

pub(crate) async fn send_text(
    dir: &Path,
    route_path: &Path,
    ips: Vec<String>,
    operation: uuid::Uuid,
    target: &str,
    text: &str,
) -> Result<SendReceipt> {
    ensure!(
        operation.get_version_num() == 4
            && !text.is_empty()
            && text.len() <= crate::protocol::MAX_TEXT_BYTES,
        "Invalid send operation"
    );
    let target: PeerId = target.parse()?;
    let (mut session, account, device, _, proof) = authenticated(dir, route_path, ips).await?;
    let Response::Queued(receipt) = session
        .call(Request::Send {
            proof,
            operation,
            peer: target.to_string(),
            text: text.to_owned(),
        })
        .await?
    else {
        bail!("Account refused send; check device permission, friend authorization or operation ID")
    };
    ensure!(
        receipt.account == account.to_string()
            && receipt.device == device.to_string()
            && receipt.operation == operation
            && receipt.message_id.parse::<uuid::Uuid>().is_ok()
            && receipt.state == "queued",
        "Invalid queue receipt"
    );
    Ok(receipt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault;
    #[tokio::test]
    async fn noise_device_link_refreshes_registry_and_reads_only_with_permission() {
        let temp =
            std::env::temp_dir().join(format!("p2pchat-device-link-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&temp).unwrap();
        let root = temp.join("root");
        let dir = temp.join("device");
        let password = "test-only-device-link-password";
        let account = vault::enroll(&root, &vault::new_id(), password, None).unwrap();
        let client = Client::open(root.clone(), vec![]).unwrap();
        client.set_username("root-test").unwrap();
        client.set_display_name("测试账号").unwrap();
        let friend = Client::open(temp.join("friend"), vec![]).unwrap();
        let mb = Keypair::generate_ed25519().public().to_peer_id();
        let addr = format!("/ip4/127.0.0.1/tcp/9/p2p/{mb}");
        let descriptor = friend
            .create_contact(vec![addr], vec![account.clone()])
            .unwrap();
        client
            .import_contact(&friend.peer_id(), &descriptor)
            .unwrap();
        client
            .prepare(&friend.peer_id(), "device history fixture")
            .unwrap();
        let req = device::create_request(&dir, &account, "Test device", password).unwrap();
        let info = device::inspect_request(&req, &account).unwrap();
        let grant = device::authorize(&root, &req, &info.fingerprint).unwrap();
        // No manual import: authenticated connection fetches the fresh signed state.
        // Default-deny history: use a separate short-lived listener and verify
        // that profile access does not grant access to contact/message content.
        let private_route = temp.join("private-route.json");
        let private_task = tokio::spawn(serve(
            root.clone(),
            vec![],
            "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
            private_route.clone(),
            false,
            false,
            Duration::from_secs(45),
        ));
        for _ in 0..100 {
            if private_route.is_file() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(private_route.is_file());
        assert!(connect(&dir, &private_route, vec![], Query::Profile)
            .await
            .is_ok());
        assert!(send_text(
            &dir,
            &private_route,
            vec![],
            uuid::Uuid::new_v4(),
            &friend.peer_id(),
            "not allowed"
        )
        .await
        .is_err());
        assert!(connect(&dir, &private_route, vec![], Query::Contacts)
            .await
            .is_err());
        assert!(connect(
            &dir,
            &private_route,
            vec![],
            Query::History {
                peer: friend.peer_id(),
                limit: 8
            }
        )
        .await
        .is_err());
        let unknown = temp.join("unknown-device");
        device::create_request(&unknown, &account, "Unapproved device", password).unwrap();
        assert!(connect(&unknown, &private_route, vec![], Query::Profile)
            .await
            .is_err());
        vault::lock(&unknown).unwrap();
        private_task.abort();
        let _ = private_task.await;
        let route = temp.join("route.json");
        let task = tokio::spawn(serve(
            root.clone(),
            vec![],
            "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
            route.clone(),
            true,
            true,
            Duration::from_secs(45),
        ));
        for _ in 0..100 {
            if route.is_file() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(route.is_file());
        let profile = connect(&dir, &route, vec![], Query::Profile).await.unwrap();
        assert_eq!(profile.account, account);
        assert_eq!(profile.device, info.device);
        assert_eq!(profile.username, "root-test");
        assert_eq!(profile.registry_sequence, 1);
        assert!(profile.contacts.is_none());
        let op = uuid::Uuid::new_v4();
        let receipt = send_text(
            &dir,
            &route,
            vec![],
            op,
            &friend.peer_id(),
            "secondary send fixture",
        )
        .await
        .unwrap();
        assert!(!receipt.replayed);
        let retry = send_text(
            &dir,
            &route,
            vec![],
            op,
            &friend.peer_id(),
            "secondary send fixture",
        )
        .await
        .unwrap();
        assert!(retry.replayed);
        assert_eq!(receipt.message_id, retry.message_id);
        assert!(send_text(
            &dir,
            &route,
            vec![],
            op,
            &friend.peer_id(),
            "different text"
        )
        .await
        .is_err());
        assert!(send_text(
            &dir,
            &route,
            vec![],
            uuid::Uuid::new_v4(),
            &account,
            "not a friend"
        )
        .await
        .is_err());
        let root_history = client.history(&friend.peer_id()).unwrap();
        assert_eq!(
            root_history
                .iter()
                .filter(|m| m.id == receipt.message_id)
                .count(),
            1
        );
        let mut cache = crate::device_cache::Cache::open(&dir).unwrap();
        let delta = connect(
            &dir,
            &route,
            vec![],
            Query::Delta {
                peer: friend.peer_id(),
                limit: 16,
                known: cache.known(&friend.peer_id()).unwrap(),
            },
        )
        .await
        .unwrap();
        assert_eq!(
            cache
                .merge(&friend.peer_id(), delta.messages.unwrap())
                .unwrap(),
            2
        );
        let cached = std::fs::read(dir.join("device-cache-v1.sealed")).unwrap();
        assert!(!cached
            .windows("secondary send fixture".len())
            .any(|w| w == b"secondary send fixture"));
        let delta = connect(
            &dir,
            &route,
            vec![],
            Query::Delta {
                peer: friend.peer_id(),
                limit: 16,
                known: cache.known(&friend.peer_id()).unwrap(),
            },
        )
        .await
        .unwrap();
        assert!(delta.messages.unwrap().is_empty());
        client
            .prepare(&friend.peer_id(), "new incremental message")
            .unwrap();
        let delta = connect(
            &dir,
            &route,
            vec![],
            Query::Delta {
                peer: friend.peer_id(),
                limit: 16,
                known: cache.known(&friend.peer_id()).unwrap(),
            },
        )
        .await
        .unwrap();
        assert_eq!(
            cache
                .merge(&friend.peer_id(), delta.messages.unwrap())
                .unwrap(),
            1
        );
        drop(cache);
        vault::lock(&dir).unwrap();
        assert!(crate::device_cache::Cache::open(&dir).is_err());
        vault::unlock(&dir, Some(password), None).unwrap();
        assert_eq!(
            crate::device_cache::Cache::open(&dir)
                .unwrap()
                .history(&friend.peer_id())
                .unwrap()
                .len(),
            3
        );
        let list = connect(&dir, &route, vec![], Query::Contacts)
            .await
            .unwrap();
        assert_eq!(list.contacts.unwrap()[0].peer, friend.peer_id());
        let history = connect(
            &dir,
            &route,
            vec![],
            Query::History {
                peer: friend.peer_id(),
                limit: 8,
            },
        )
        .await
        .unwrap();
        assert!(history
            .messages
            .unwrap()
            .iter()
            .any(|m| m.text == "device history fixture"));
        device::refresh(&root).unwrap();
        assert_eq!(
            connect(&dir, &route, vec![], Query::Profile)
                .await
                .unwrap()
                .registry_sequence,
            2
        );
        device::revoke(&root, &info.device).unwrap();
        assert!(connect(&dir, &route, vec![], Query::Profile).await.is_err());
        assert_eq!(device::status(&dir).unwrap().state, "revoked");
        assert!(send_text(
            &dir,
            &route,
            vec![],
            uuid::Uuid::new_v4(),
            &friend.peer_id(),
            "revoked device"
        )
        .await
        .is_err());
        assert!(crate::device_cache::Cache::open(&dir)
            .unwrap()
            .history(&friend.peer_id())
            .is_err());
        let path = dir.join("device-cache-v1.sealed");
        let mut corrupt = std::fs::read(&path).unwrap();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 1;
        std::fs::write(&path, &corrupt).unwrap();
        assert!(crate::device_cache::Cache::open(&dir).is_err());

        assert!(device::import_registry(&dir, &grant).is_err());
        task.abort();
        let _ = task.await;
        vault::lock(&root).unwrap();
        vault::lock(&dir).unwrap();
        std::fs::remove_dir_all(temp).unwrap();
    }
    #[test]
    fn route_signature_scope_and_expiry() {
        let key = Keypair::generate_ed25519();
        let account = key.public().to_peer_id();
        let scope = LabScope::new(vec![]).unwrap();
        let now = 1_000_000;
        let address = format!("/ip4/127.0.0.1/tcp/12345/p2p/{account}")
            .parse()
            .unwrap();
        let mut route = Route::create(&key, address, &scope, now).unwrap();
        assert!(route.verify(account, &scope, now + ROUTE_TTL).is_err());
        assert!(route
            .verify(
                Keypair::generate_ed25519().public().to_peer_id(),
                &scope,
                now
            )
            .is_err());
        route.body.address = format!("/ip4/127.0.0.1/tcp/12346/p2p/{account}");
        assert!(route.verify(account, &scope, now).is_err());
    }
}
