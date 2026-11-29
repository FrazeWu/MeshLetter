//! Scoped Kademlia discovery: owner-signed route metadata and opt-in public account registries.
use crate::{
    protocol::{Ack, Message, PROTOCOL},
    route_record::{self, RouteSet},
};
use anyhow::{bail, ensure, Context as _, Result};
use futures::StreamExt;
use libp2p::{
    connection_limits,
    core::{
        multiaddr::Protocol,
        transport::{DialOpts, ListenerId, TransportError, TransportEvent},
        upgrade, ConnectedPoint, Transport,
    },
    identify,
    identity::Keypair,
    kad::{self, store::RecordStore},
    noise, request_response,
    swarm::{NetworkBehaviour, SwarmEvent},
    tcp, yamux, Multiaddr, PeerId, StreamProtocol, Swarm,
};
use std::{
    collections::{HashMap, HashSet},
    net::Ipv4Addr,
    pin::Pin,
    task::{Context, Poll},
    time::{Duration, Instant},
};

const KAD_PROTOCOL: &str = "/p2pchat/kad/0.1.0";
const IDENTIFY_PROTOCOL: &str = "/p2pchat/identify/0.1.0";
const MAX_BOOTSTRAPS: usize = 8;
const REGISTRY_PREFIX: &[u8] = b"p2pchat/account-registry/v1/";
const MAX_REGISTRIES: usize = 32;
fn registry_key(account: PeerId) -> kad::RecordKey {
    let mut k = REGISTRY_PREFIX.to_vec();
    k.extend(account.to_bytes());
    kad::RecordKey::new(&k)
}
fn is_registry(key: &kad::RecordKey) -> bool {
    key.as_ref().starts_with(REGISTRY_PREFIX)
}
fn verify_registry_record(record: &kad::Record) -> Result<crate::device::RegistryMeta> {
    let m = crate::device::registry_meta(std::str::from_utf8(&record.value)?)?;
    ensure!(
        record.key == registry_key(m.account) && record.publisher == Some(m.account),
        "Registry publisher/key mismatch"
    );
    Ok(m)
}

// Restrict all DHT-generated TCP dials to exact operator-approved lab IPs.
#[derive(Clone)]
pub(crate) struct LabScope(HashSet<Ipv4Addr>);

impl LabScope {
    pub(crate) fn new(mut ips: Vec<Ipv4Addr>) -> Result<Self> {
        if ips.is_empty() {
            ips.push(Ipv4Addr::LOCALHOST);
        }
        ensure!(ips.len() <= 8, "At most eight lab IPs");
        ensure!(
            ips.iter()
                .all(|ip| ip.is_private() || *ip == Ipv4Addr::LOCALHOST),
            "M1 lab IP must be RFC1918 private IPv4 or 127.0.0.1"
        );
        Ok(Self(ips.into_iter().collect()))
    }

    pub(crate) fn permits(&self, address: &Multiaddr, listen: bool) -> bool {
        let mut parts = address.iter();
        if !matches!(parts.next(), Some(Protocol::Ip4(ip)) if self.0.contains(&ip)) {
            return false;
        }
        if !matches!(parts.next(), Some(Protocol::Tcp(port)) if listen || port != 0) {
            return false;
        }
        match parts.next() {
            None => true,
            Some(Protocol::P2p(_)) if !listen => parts.next().is_none(),
            _ => false,
        }
    }
}

pub(crate) struct LabTransport<T>(pub(crate) T, pub(crate) LabScope);

impl<T: Transport + Unpin> Transport for LabTransport<T> {
    type Output = T::Output;
    type Error = T::Error;
    type ListenerUpgrade = T::ListenerUpgrade;
    type Dial = T::Dial;

    fn listen_on(
        &mut self,
        id: ListenerId,
        addr: Multiaddr,
    ) -> std::result::Result<(), TransportError<Self::Error>> {
        if !self.1.permits(&addr, true) {
            return Err(TransportError::MultiaddrNotSupported(addr));
        }
        self.0.listen_on(id, addr)
    }
    fn remove_listener(&mut self, id: ListenerId) -> bool {
        self.0.remove_listener(id)
    }
    fn dial(
        &mut self,
        addr: Multiaddr,
        opts: DialOpts,
    ) -> std::result::Result<Self::Dial, TransportError<Self::Error>> {
        if !self.1.permits(&addr, false) {
            return Err(TransportError::MultiaddrNotSupported(addr));
        }
        self.0.dial(addr, opts)
    }
    fn poll(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        Pin::new(&mut self.get_mut().0).poll(cx)
    }
}

mod behaviour {
    // The upstream derive emits unreachable forwarding arms for the
    // Infallible connection-limits behaviour. Scope the lint exception
    // to the generated composite; keep the rest of this module checked.
    #![allow(
        unreachable_code,
        reason = "libp2p NetworkBehaviour derive with Infallible"
    )]
    use super::*;
    #[derive(NetworkBehaviour)]
    pub(super) struct Behaviour {
        pub(super) limits: connection_limits::Behaviour,
        pub(super) chat: request_response::cbor::Behaviour<Message, Ack>,
        pub(super) kad: kad::Behaviour<kad::store::MemoryStore>,
        pub(super) identify: identify::Behaviour,
    }
}
use behaviour::{Behaviour, BehaviourEvent};

fn build(key: Keypair, server: bool, scope: &LabScope) -> Result<Swarm<Behaviour>> {
    let peer = key.public().to_peer_id();
    let transport = LabTransport(
        tcp::tokio::Transport::new(tcp::Config::default().nodelay(true)),
        scope.clone(),
    )
    .upgrade(upgrade::Version::V1Lazy)
    .authenticate(noise::Config::new(&key)?)
    .multiplex(yamux::Config::default())
    .boxed();

    let mut config = kad::Config::new(StreamProtocol::new(KAD_PROTOCOL));
    config
        .set_query_timeout(Duration::from_secs(8))
        .set_substreams_timeout(Duration::from_secs(5))
        .set_kbucket_inserts(kad::BucketInserts::Manual)
        .set_record_filtering(kad::StoreInserts::FilterBoth)
        .set_max_packet_size(64 * 1024)
        .set_periodic_bootstrap_interval(None)
        .set_replication_interval(None)
        .set_publication_interval(None)
        .set_record_ttl(Some(Duration::from_secs(50)))
        .set_caching(kad::Caching::Disabled);
    let store = kad::store::MemoryStore::with_config(
        peer,
        kad::store::MemoryStoreConfig {
            max_records: 256,
            max_value_bytes: crate::device::MAX_MANIFEST + 1,
            max_providers_per_key: 0,
            max_provided_keys: 0,
        },
    );
    let mut routing = kad::Behaviour::with_config(peer, store, config);
    routing.set_mode(Some(if server {
        kad::Mode::Server
    } else {
        kad::Mode::Client
    }));
    let id = identify::Behaviour::new(
        identify::Config::new_with_signed_peer_record(IDENTIFY_PROTOCOL.to_string(), &key)
            .with_cache_size(0)
            .with_push_listen_addr_updates(true),
    );
    let chat = request_response::cbor::Behaviour::new(
        [(
            StreamProtocol::new(PROTOCOL),
            request_response::ProtocolSupport::Full,
        )],
        request_response::Config::default()
            .with_request_timeout(Duration::from_secs(10))
            .with_max_concurrent_streams(32),
    );
    let behaviour = Behaviour {
        limits: connection_limits::Behaviour::new(
            connection_limits::ConnectionLimits::default()
                .with_max_pending_incoming(Some(16))
                .with_max_pending_outgoing(Some(16))
                .with_max_established(Some(64))
                .with_max_established_per_peer(Some(2)),
        ),
        chat,
        kad: routing,
        identify: id,
    };
    Ok(Swarm::new(
        transport,
        behaviour,
        peer,
        libp2p::swarm::Config::with_tokio_executor()
            .with_idle_connection_timeout(Duration::from_secs(60))
            .with_max_negotiating_inbound_streams(32),
    ))
}

fn peer_address(scope: &LabScope, peer: PeerId, address: Multiaddr) -> Option<Multiaddr> {
    if !scope.permits(&address, false) {
        return None;
    }
    let qualified = address.with_p2p(peer).ok()?;
    if scope.permits(&qualified, false) {
        Some(qualified)
    } else {
        None
    }
}

fn seed(
    swarm: &mut Swarm<Behaviour>,
    scope: &LabScope,
    bootstrap: &[Multiaddr],
    connect: bool,
) -> Result<()> {
    ensure!(
        bootstrap.len() <= MAX_BOOTSTRAPS,
        "At most eight bootstrap nodes"
    );
    let mut peers = HashSet::new();
    for address in bootstrap {
        let peer = match address.iter().last() {
            Some(Protocol::P2p(peer)) => peer,
            _ => bail!("Bootstrap must contain /p2p/<PeerId>"),
        };
        ensure!(peer != *swarm.local_peer_id(), "Cannot bootstrap to self");
        ensure!(
            scope.permits(address, false),
            "M1 bootstrap must use an approved lab IP (loopback by default) and TCP"
        );
        if peers.insert(peer) {
            swarm
                .behaviour_mut()
                .kad
                .add_address(&peer, address.clone());
            if connect && !swarm.is_connected(&peer) {
                if let Err(e) = swarm.dial(address.clone()) {
                    diag_eprintln!("BOOTSTRAP_DIAL_ERROR {peer}: {e}");
                }
            }
        }
    }
    Ok(())
}

// Only accept listen addresses from an authenticated Identify exchange,
// with a matching identity and support for our separate routing namespace.
fn learn(
    swarm: &mut Swarm<Behaviour>,
    scope: &LabScope,
    peer: PeerId,
    info: identify::Info,
) -> Vec<Multiaddr> {
    if info.public_key.to_peer_id() != peer
        || !info.protocols.iter().any(|p| p.as_ref() == KAD_PROTOCOL)
    {
        return vec![];
    }
    let mut out = Vec::new();
    for addr in info.listen_addrs.into_iter().take(8) {
        if let Some(addr) = peer_address(scope, peer, addr) {
            swarm.behaviour_mut().kad.add_address(&peer, addr.clone());
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
    }
    out
}

pub async fn serve(
    key: Keypair,
    listen: Multiaddr,
    bootstrap: Vec<Multiaddr>,
    allow: Vec<PeerId>,
    lab_ips: Vec<Ipv4Addr>,
) -> Result<()> {
    let scope = LabScope::new(lab_ips)?;
    ensure!(
        scope.permits(&listen, true),
        "M1 DHT listens only on an approved lab IP (loopback by default) and TCP"
    );
    let mut swarm = build(key, true, &scope)?;
    let local = *swarm.local_peer_id();
    let allowed: HashSet<_> = allow.into_iter().collect();
    let mut seen = HashSet::new();
    swarm.listen_on(listen)?;
    // Dial seeds only after listening; push Identify updates on address changes.
    let mut seeded = false;
    let mut retry = tokio::time::interval(Duration::from_secs(10));
    retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    retry.tick().await;
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => return Ok(()),
            _ = retry.tick(), if seeded && !bootstrap.is_empty() => {
                seed(&mut swarm, &scope, &bootstrap, true)?;
            }
            event = swarm.select_next_some() => match event {
                SwarmEvent::NewListenAddr { address, .. } => {
                    diag_println!("LISTEN {}", address.with(Protocol::P2p(local)));
                    if !seeded {
                        seed(&mut swarm, &scope, &bootstrap, true)?;
                        seeded = true;
                    }
                }
                SwarmEvent::ListenerError { error, .. } => bail!("Listener error: {error}"),
                SwarmEvent::Behaviour(BehaviourEvent::Identify(identify::Event::Received { peer_id, info, .. })) => {
                    for addr in learn(&mut swarm, &scope, peer_id, info) {
                        diag_println!("ROUTE {peer_id} {addr}");
                    }
                }
                SwarmEvent::Behaviour(BehaviourEvent::Chat(request_response::Event::Message {
                    peer, message: request_response::Message::Request { request, channel, .. }, ..
                })) => {
                    let accepted = allowed.contains(&peer) && request.valid();
                    if accepted {
                        if seen.len() >= 10_000 { seen.clear(); }
                        if seen.insert((peer, request.id)) {
                            diag_println!("RECEIVED peer={} id={} text={:?}", peer, request.id, request.text);
                        }
                    }
                    let _ = swarm.behaviour_mut().chat.send_response(channel, Ack { id: request.id, accepted });
                }
                SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
                    diag_eprintln!("DIAL_ERROR {peer_id:?}: {error}");
                }
                SwarmEvent::Behaviour(BehaviourEvent::Kad(kad::Event::InboundRequest {
                    request: kad::InboundRequest::PutRecord { source, record: Some(record), .. },
                })) => {
                    let result=if is_registry(&record.key){store_signed_registry(&mut swarm,source,record)}else{store_signed_route(&mut swarm,&scope,source,record)};
                    if let Err(e) = result {
                        diag_eprintln!("ROUTE_REJECTED {source}: {e:#}");
                    }
                }
                // Provider records and all other values are ignored.
                _ => {}
            }
        }
    }
}

pub async fn find(
    key: Keypair,
    target: PeerId,
    bootstrap: Vec<Multiaddr>,
    lab_ips: Vec<Ipv4Addr>,
) -> Result<Multiaddr> {
    ensure!(!bootstrap.is_empty(), "Provide at least one bootstrap node");
    let scope = LabScope::new(lab_ips)?;
    let mut swarm = build(key, false, &scope)?;
    ensure!(target != *swarm.local_peer_id(), "Cannot discover self");
    seed(&mut swarm, &scope, &bootstrap, false)?;
    let start = Instant::now();
    let query = swarm.behaviour_mut().kad.get_closest_peers(target);
    let operation =
        async {
            let mut authenticated = HashMap::new();
            loop {
                match swarm.select_next_some().await {
                    SwarmEvent::ConnectionEstablished {
                        peer_id,
                        endpoint: ConnectedPoint::Dialer { address, .. },
                        ..
                    } => {
                        if let Some(addr) = peer_address(&scope, peer_id, address) {
                            authenticated.insert(peer_id, addr);
                        }
                    }
                    SwarmEvent::Behaviour(BehaviourEvent::Identify(
                        identify::Event::Received { peer_id, info, .. },
                    )) => {
                        let _ = learn(&mut swarm, &scope, peer_id, info);
                    }
                    SwarmEvent::Behaviour(BehaviourEvent::Kad(
                        kad::Event::OutboundQueryProgressed {
                            id,
                            result: kad::QueryResult::GetClosestPeers(result),
                            step,
                            ..
                        },
                    )) if id == query && step.last => {
                        let (peers, timed_out) = match result {
                            Ok(ok) => (ok.peers, false),
                            Err(kad::GetClosestPeersError::Timeout { peers, .. }) => (peers, true),
                        };
                        peers
                            .into_iter()
                            .find(|p| p.peer_id == target)
                            .context("Target peer not found in DHT")?;
                        // Require an authenticated connection to the exact target, not
                        // merely a third-party claim that it owns an address.
                        let address = authenticated.remove(&target).context(
                            "Target route was not authenticated by a successful connection",
                        )?;
                        diag_println!(
                        "FOUND peer={target} addr={address} lookup_ms={:.1} partial={timed_out}",
                        start.elapsed().as_secs_f64() * 1000.0
                    );
                        return Ok(address);
                    }
                    _ => {}
                }
            }
        };
    tokio::time::timeout(Duration::from_secs(15), operation)
        .await
        .context("DHT lookup deadline exceeded")?
}

fn store_signed_route(
    swarm: &mut Swarm<Behaviour>,
    scope: &LabScope,
    source: PeerId,
    mut record: kad::Record,
) -> Result<()> {
    let now = route_record::now_ms()?;
    let verified = route_record::verify(&record, scope, now)?;
    // Owner publishes directly to each selected bootstrap; no third-party writes.
    ensure!(
        source == verified.owner,
        "Only the owner may publish a route"
    );
    let store = swarm.behaviour_mut().kad.store_mut();
    store.retain(|_, old| !old.is_expired(Instant::now()));
    if let Some(old) = store.get(&record.key) {
        if let Ok(previous) = route_record::verify(&old, scope, now) {
            ensure!(
                verified.issued_ms > previous.issued_ms,
                "Stale or duplicate route"
            );
        }
    }
    record.expires = Some(Instant::now() + Duration::from_millis(verified.expires_ms - now));
    store.put(record)?;
    diag_println!(
        "ROUTE_STORED peer={} issued_ms={} relays={} direct={}",
        verified.owner,
        verified.issued_ms,
        verified.routes.relays.len(),
        verified.routes.direct.is_some()
    );
    Ok(())
}

fn store_signed_registry(
    swarm: &mut Swarm<Behaviour>,
    source: PeerId,
    mut record: kad::Record,
) -> Result<()> {
    let meta = verify_registry_record(&record)?;
    ensure!(
        source == meta.account,
        "Only account root can publish its registry"
    );
    let now = route_record::now_ms()?;
    let store = swarm.behaviour_mut().kad.store_mut();
    store.retain(|_, old| !old.is_expired(Instant::now()));
    if let Some(old) = store.get(&record.key) {
        let old = std::str::from_utf8(&old.value)?;
        crate::device::advance_remote_registry(meta.account, Some(old), &meta.canonical)?;
    } else {
        ensure!(
            store.records().filter(|r| is_registry(&r.key)).count() < MAX_REGISTRIES,
            "Registry cache quota exceeded"
        );
    }
    record.value = meta.canonical.into_bytes();
    record.expires = Some(
        Instant::now()
            + Duration::from_millis(meta.expires.checked_sub(now).context("Registry expired")?),
    );
    store.put(record)?;
    Ok(())
}
pub(crate) async fn publish_registry(
    key: &Keypair,
    raw: &str,
    bootstrap: &[Multiaddr],
    ips: Vec<Ipv4Addr>,
) -> Result<()> {
    let scope = LabScope::new(ips)?;
    let account = key.public().to_peer_id();
    let peers = validate_bootstraps(&scope, account, bootstrap)?;
    let m = crate::device::registry_meta(raw)?;
    ensure!(m.account == account, "Not account root");
    let record = kad::Record {
        key: registry_key(account),
        value: m.canonical.into_bytes(),
        publisher: Some(account),
        expires: Some(
            Instant::now()
                + Duration::from_millis(
                    m.expires
                        .checked_sub(route_record::now_ms()?)
                        .context("Registry expired")?,
                ),
        ),
    };
    let mut swarm = build(key.clone(), false, &scope)?;
    seed(&mut swarm, &scope, bootstrap, false)?;
    let query =
        swarm
            .behaviour_mut()
            .kad
            .put_record_to(record, peers.into_iter(), kad::Quorum::All);
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let SwarmEvent::Behaviour(BehaviourEvent::Kad(
                kad::Event::OutboundQueryProgressed {
                    id,
                    result: kad::QueryResult::PutRecord(result),
                    step,
                    ..
                },
            )) = swarm.select_next_some().await
            {
                if id == query && step.last {
                    return match result {
                        Ok(_) => Ok(()),
                        Err(
                            kad::PutRecordError::QuorumFailed { success, .. }
                            | kad::PutRecordError::Timeout { success, .. },
                        ) if !success.is_empty() => Ok(()),
                        Err(e) => Err(e.into()),
                    };
                }
            }
        }
    })
    .await
    .context("Registry publication deadline")?
}
pub(crate) async fn lookup_registry(
    key: Keypair,
    account: PeerId,
    bootstrap: Vec<Multiaddr>,
    ips: Vec<Ipv4Addr>,
) -> Result<String> {
    let scope = LabScope::new(ips)?;
    validate_bootstraps(&scope, key.public().to_peer_id(), &bootstrap)?;
    let mut swarm = build(key, false, &scope)?;
    seed(&mut swarm, &scope, &bootstrap, false)?;
    let query = swarm.behaviour_mut().kad.get_record(registry_key(account));
    tokio::time::timeout(Duration::from_secs(15), async {
        let mut best: Option<crate::device::RegistryMeta> = None;
        let mut conflict = false;
        loop {
            if let SwarmEvent::Behaviour(BehaviourEvent::Kad(
                kad::Event::OutboundQueryProgressed {
                    id,
                    result: kad::QueryResult::GetRecord(result),
                    step,
                    ..
                },
            )) = swarm.select_next_some().await
            {
                if id != query {
                    continue;
                }
                if let Ok(kad::GetRecordOk::FoundRecord(found)) = result {
                    if let Ok(candidate) = verify_registry_record(&found.record) {
                        if candidate.account == account {
                            match &best {
                                Some(old) if old.sequence > candidate.sequence => {}
                                Some(old) if old.sequence == candidate.sequence => {
                                    if old.canonical != candidate.canonical {
                                        conflict = true;
                                    }
                                }
                                _ => {
                                    best = Some(candidate);
                                    conflict = false;
                                }
                            }
                        }
                    }
                }
                if step.last {
                    break;
                }
            }
        }
        ensure!(!conflict, "Conflicting signed account registry");
        let best = best.context("No valid account registry found")?;
        ensure!(
            best.expires > route_record::now_ms()?,
            "Registry expired during lookup"
        );
        Ok(best.canonical)
    })
    .await
    .context("Registry lookup deadline")?
}
pub(crate) fn validate_bootstraps(
    scope: &LabScope,
    owner: PeerId,
    bootstrap: &[Multiaddr],
) -> Result<Vec<PeerId>> {
    ensure!(
        !bootstrap.is_empty() && bootstrap.len() <= MAX_BOOTSTRAPS,
        "Require 1..=8 bootstrap addresses"
    );
    let mut peers = Vec::new();
    for address in bootstrap {
        ensure!(
            scope.permits(address, false),
            "Bootstrap outside approved scope"
        );
        let peer = match address.iter().last() {
            Some(Protocol::P2p(peer)) => peer,
            _ => bail!("Bootstrap must contain /p2p/<PeerId>"),
        };
        ensure!(
            peer != owner && !peers.contains(&peer),
            "Duplicate or self bootstrap"
        );
        peers.push(peer);
    }
    Ok(peers)
}

pub(crate) async fn publish_once(
    key: &Keypair,
    scope: &LabScope,
    bootstrap: &[Multiaddr],
    routes: &RouteSet,
) -> Result<()> {
    let peers = validate_bootstraps(scope, key.public().to_peer_id(), bootstrap)?;
    let record = route_record::sign(key, routes, scope, route_record::now_ms()?)?;
    let mut swarm = build(key.clone(), false, scope)?;
    seed(&mut swarm, scope, bootstrap, false)?;
    // Explicit replication to every configured bootstrap; no dependence on one.
    let total = peers.len();
    let query =
        swarm
            .behaviour_mut()
            .kad
            .put_record_to(record, peers.into_iter(), kad::Quorum::All);
    let wait = async {
        loop {
            match swarm.select_next_some().await {
                SwarmEvent::Behaviour(BehaviourEvent::Kad(
                    kad::Event::OutboundQueryProgressed {
                        id,
                        result: kad::QueryResult::PutRecord(result),
                        step,
                        ..
                    },
                )) if id == query && step.last => {
                    let acknowledged = match result {
                        Ok(_) => total,
                        Err(
                            kad::PutRecordError::QuorumFailed { success, .. }
                            | kad::PutRecordError::Timeout { success, .. },
                        ) => success.len(),
                    };
                    // libp2p PUT acknowledgement does not itself prove application-level validation.
                    diag_println!("ROUTE_PUT_ACK {acknowledged}/{total}");
                    ensure!(
                        acknowledged > 0,
                        "No bootstrap acknowledged route publication"
                    );
                    return Ok(());
                }
                _ => {}
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(12), wait)
        .await
        .context("Route publish deadline")?
}

pub(crate) async fn publish_routes(
    key: Keypair,
    scope: LabScope,
    bootstrap: Vec<Multiaddr>,
    mut updates: tokio::sync::watch::Receiver<Option<RouteSet>>,
) {
    let mut refresh = tokio::time::interval(Duration::from_secs(10));
    refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            result = updates.changed() => if result.is_err() { return; },
            _ = refresh.tick() => {},
        }
        let snapshot = updates.borrow_and_update().clone();
        if let Some(routes) = snapshot {
            if let Err(e) = publish_once(&key, &scope, &bootstrap, &routes).await {
                diag_eprintln!("ROUTE_PUBLISH_ERROR {e:#}");
            }
        }
    }
}

pub(crate) async fn lookup_routes(
    key: Keypair,
    target: PeerId,
    bootstrap: Vec<Multiaddr>,
    ips: Vec<Ipv4Addr>,
) -> Result<RouteSet> {
    let scope = LabScope::new(ips)?;
    let owner = key.public().to_peer_id();
    ensure!(owner != target, "Cannot discover self");
    validate_bootstraps(&scope, owner, &bootstrap)?;
    let mut swarm = build(key, false, &scope)?;
    seed(&mut swarm, &scope, &bootstrap, false)?;
    let start = Instant::now();
    let query = swarm
        .behaviour_mut()
        .kad
        .get_record(route_record::key_for(target));
    let wait = async {
        let mut best: Option<route_record::Verified> = None;
        let mut conflict = false;
        loop {
            match swarm.select_next_some().await {
                SwarmEvent::Behaviour(BehaviourEvent::Kad(
                    kad::Event::OutboundQueryProgressed {
                        id,
                        result: kad::QueryResult::GetRecord(result),
                        step,
                        ..
                    },
                )) if id == query => {
                    if let Ok(kad::GetRecordOk::FoundRecord(found)) = result {
                        if let Ok(candidate) =
                            route_record::verify(&found.record, &scope, route_record::now_ms()?)
                        {
                            if candidate.owner == target {
                                match &best {
                                    Some(previous) if candidate.issued_ms < previous.issued_ms => {}
                                    Some(previous) if candidate.issued_ms == previous.issued_ms => {
                                        if candidate.routes != previous.routes {
                                            conflict = true;
                                        }
                                    }
                                    _ => {
                                        best = Some(candidate);
                                        conflict = false;
                                    }
                                }
                            }
                        }
                    }
                    if step.last {
                        break;
                    }
                }
                _ => {}
            }
        }
        ensure!(!conflict, "Conflicting signed route records");
        let best = best.context("No valid signed route record found")?;
        ensure!(
            best.expires_ms > route_record::now_ms()?,
            "Route expired during lookup"
        );
        ensure!(
            best.routes.direct.is_some() || !best.routes.relays.is_empty(),
            "Recipient withdrew all routes"
        );
        diag_println!(
            "ROUTES_FOUND peer={target} direct={} relays={} lookup_ms={:.1}",
            best.routes.direct.is_some(),
            best.routes.relays.len(),
            start.elapsed().as_secs_f64() * 1000.0
        );
        Ok(best.routes)
    };
    tokio::time::timeout(Duration::from_secs(15), wait)
        .await
        .context("Signed route lookup deadline")?
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scope_rejects_unapproved_dials() {
        let scope = LabScope::new(vec![]).unwrap();
        for address in [
            "/ip4/8.8.8.8/tcp/443",
            "/ip4/192.168.1.1/tcp/22",
            "/dns4/localhost/tcp/1234",
            "/ip4/0.0.0.0/tcp/1234",
            "/ip4/127.0.0.1/udp/1234/quic-v1",
            "/ip4/127.0.0.1/tcp/0",
            "/ip6/::1/tcp/1234",
            "/ip4/127.0.0.2/tcp/1234",
        ] {
            assert!(
                !scope.permits(&address.parse().unwrap(), false),
                "{address}"
            );
        }
        assert!(scope.permits(&"/ip4/127.0.0.1/tcp/1234".parse().unwrap(), false));
        assert!(scope.permits(&"/ip4/127.0.0.1/tcp/0".parse().unwrap(), true));
    }
    #[test]
    fn explicit_lab_ip_scope_is_exact() {
        let scope = LabScope::new(vec!["10.254.0.10".parse().unwrap()]).unwrap();
        assert!(scope.permits(&"/ip4/10.254.0.10/tcp/1234".parse().unwrap(), false));
        assert!(!scope.permits(&"/ip4/10.254.0.11/tcp/1234".parse().unwrap(), false));
        assert!(!scope.permits(&"/ip4/127.0.0.1/tcp/1234".parse().unwrap(), false));
        assert!(LabScope::new(vec!["8.8.8.8".parse().unwrap()]).is_err());
    }
    #[test]
    fn rejects_wrong_peer_suffix() {
        let scope = LabScope::new(vec![]).unwrap();
        let a = Keypair::generate_ed25519().public().to_peer_id();
        let b = Keypair::generate_ed25519().public().to_peer_id();
        assert!(peer_address(
            &scope,
            a,
            format!("/ip4/127.0.0.1/tcp/1234/p2p/{b}").parse().unwrap()
        )
        .is_none());
    }
}
