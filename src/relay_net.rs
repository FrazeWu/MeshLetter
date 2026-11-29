//! M2: authorized, bounded relay circuits; no public listener or implicit trust.
use crate::{
    delivery_receipt::Receipt,
    discovery::{self, LabScope, LabTransport},
    offline_crypto::{self, Packet},
    offline_net,
    offline_store::Store,
    protocol::{Ack, Message, PROTOCOL},
    route_record::{self, RouteSet},
};
use anyhow::{bail, ensure, Context, Result};
use futures::StreamExt;
use libp2p::{
    allow_block_list, autonat, connection_limits,
    core::{multiaddr::Protocol, transport::ListenerId, upgrade, Transport},
    dcutr, identify,
    identity::Keypair,
    noise, relay, request_response,
    swarm::{
        behaviour::{toggle::Toggle, FromSwarm, NewExternalAddrCandidate},
        ConnectionId, NetworkBehaviour, SwarmEvent,
    },
    tcp, yamux, Multiaddr, PeerId, StreamProtocol, Swarm,
};
use std::{
    collections::{HashMap, HashSet},
    net::Ipv4Addr,
    path::PathBuf,
    time::{Duration, Instant},
};

const MAX_ROUTES: usize = 8;
const MAX_PEERS: usize = 32;
const SEALED_PROTOCOL: &str = "/p2pchat/sealed-delivery/0.1.0";

#[derive(Debug, serde::Serialize, serde::Deserialize)]
enum SealedAck {
    Committed(Receipt),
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
        pub(super) server: Toggle<relay::Behaviour>,
        pub(super) client: relay::client::Behaviour,
        pub(super) identify: identify::Behaviour,
        pub(super) punch: Toggle<dcutr::Behaviour>,
        pub(super) nat: Toggle<autonat::Behaviour>,
        pub(super) chat: Toggle<request_response::cbor::Behaviour<Message, Ack>>,
        pub(super) sealed: Toggle<request_response::cbor::Behaviour<String, SealedAck>>,
    }
}
use behaviour::{Behaviour, BehaviourEvent};

fn peer_id(address: &Multiaddr) -> Result<PeerId> {
    match address.iter().last() {
        Some(Protocol::P2p(peer)) => Ok(peer),
        _ => bail!("Address must contain a final /p2p/<PeerId>"),
    }
}

fn routes(scope: &LabScope, relays: &[Multiaddr]) -> Result<Vec<(PeerId, Multiaddr)>> {
    ensure!(relays.len() <= MAX_ROUTES, "At most eight relay routes");
    let mut seen = HashSet::new();
    let mut out = vec![];
    for addr in relays {
        ensure!(
            scope.permits(addr, false),
            "Relay address is outside approved lab scope"
        );
        let peer = peer_id(addr)?;
        ensure!(seen.insert(peer), "Duplicate relay PeerId");
        out.push((peer, addr.clone().with(Protocol::P2pCircuit)));
    }
    Ok(out)
}

fn build(
    key: Keypair,
    scope: &LabScope,
    allowed: &HashSet<PeerId>,
    server: bool,
    punch: bool,
    nat_probe: bool,
    secure: bool,
) -> Result<Swarm<Behaviour>> {
    let peer = key.public().to_peer_id();
    ensure!(
        (!allowed.is_empty() || (secure && !server)) && allowed.len() <= MAX_PEERS,
        "Require bounded authorized peers (secure recipient may start empty)"
    );
    ensure!(
        !allowed.contains(&peer),
        "Local PeerId cannot be an authorized remote peer"
    );
    let mut access = allow_block_list::Behaviour::<allow_block_list::AllowedPeers>::default();
    for p in allowed {
        access.allow_peer(*p);
    }
    let limits = connection_limits::Behaviour::new(
        connection_limits::ConnectionLimits::default()
            .with_max_pending_incoming(Some(16))
            .with_max_pending_outgoing(Some(16))
            .with_max_established(Some(64))
            .with_max_established_per_peer(Some(4)),
    );
    let (rtransport, client) = relay::client::new(peer);
    // Noise and Yamux above the relay circuit authenticate the real endpoint.
    let circuit = rtransport
        .upgrade(upgrade::Version::V1Lazy)
        .authenticate(noise::Config::new(&key)?)
        .multiplex(yamux::Config::default())
        .boxed();
    let direct = LabTransport(
        tcp::tokio::Transport::new(tcp::Config::default().nodelay(true)),
        scope.clone(),
    )
    .upgrade(upgrade::Version::V1Lazy)
    .authenticate(noise::Config::new(&key)?)
    .multiplex(yamux::Config::default())
    .boxed();
    let transport = circuit
        .or_transport(direct)
        .map(|either, _| either.into_inner())
        .boxed();
    let server_config = relay::Config {
        max_reservations: 16,
        max_reservations_per_peer: 1,
        reservation_duration: Duration::from_secs(120),
        max_circuits: 16,
        max_circuits_per_peer: 4,
        max_circuit_duration: Duration::from_secs(60),
        max_circuit_bytes: 256 * 1024,
        ..Default::default()
    };
    let nat_config = autonat::Config {
        timeout: Duration::from_secs(5),
        boot_delay: Duration::from_secs(1),
        retry_interval: Duration::from_secs(5),
        refresh_interval: Duration::from_secs(30),
        throttle_server_period: Duration::from_secs(5),
        confidence_max: 1,
        use_connected: false,
        only_global_ips: false, // explicit private lab, not an Internet reachability claim
        max_peer_addresses: 2,
        throttle_clients_global_max: 8,
        throttle_clients_peer_max: 2,
        ..Default::default()
    };
    let behaviour = Behaviour {
        access,
        limits,
        server: server
            .then(|| relay::Behaviour::new(peer, server_config))
            .into(),
        client,
        identify: identify::Behaviour::new(
            identify::Config::new_with_signed_peer_record("/p2pchat/relay/0.1.0".into(), &key)
                .with_cache_size(0)
                .with_push_listen_addr_updates(true),
        ),
        punch: punch.then(|| dcutr::Behaviour::new(peer)).into(),
        nat: nat_probe
            .then(|| autonat::Behaviour::new(peer, nat_config))
            .into(),
        chat: (!server && !secure)
            .then(|| {
                request_response::cbor::Behaviour::new(
                    [(
                        StreamProtocol::new(PROTOCOL),
                        request_response::ProtocolSupport::Full,
                    )],
                    request_response::Config::default()
                        .with_request_timeout(Duration::from_secs(5))
                        .with_max_concurrent_streams(16),
                )
            })
            .into(),
        sealed: (!server && secure)
            .then(|| {
                let codec = request_response::cbor::codec::Codec::<String, SealedAck>::default()
                    .set_request_size_maximum(24 * 1024)
                    .set_response_size_maximum(4096);
                request_response::Behaviour::with_codec(
                    codec,
                    [(
                        StreamProtocol::new(SEALED_PROTOCOL),
                        request_response::ProtocolSupport::Full,
                    )],
                    request_response::Config::default()
                        .with_request_timeout(Duration::from_secs(5))
                        .with_max_concurrent_streams(8),
                )
            })
            .into(),
    };
    Ok(Swarm::new(
        transport,
        behaviour,
        peer,
        libp2p::swarm::Config::with_tokio_executor()
            .with_idle_connection_timeout(Duration::from_secs(90))
            .with_max_negotiating_inbound_streams(32),
    ))
}

fn observe(swarm: &mut Swarm<Behaviour>, event: &SwarmEvent<BehaviourEvent>, scope: &LabScope) {
    match event {
        SwarmEvent::NewListenAddr { address, .. } if scope.permits(address, true) => {
            // Only explicitly bound lab addresses, never relayed candidates, are confirmed here.
            swarm.add_external_address(address.clone());
            if let Some(punch) = swarm.behaviour_mut().punch.as_mut() {
                punch.on_swarm_event(FromSwarm::NewExternalAddrCandidate(
                    NewExternalAddrCandidate { addr: address },
                ));
            }
        }
        SwarmEvent::Behaviour(BehaviourEvent::Punch(event)) => {
            diag_println!(
                "DCUTR peer={} result={:?}",
                event.remote_peer_id,
                event.result
            );
        }
        SwarmEvent::Behaviour(BehaviourEvent::Nat(event)) => {
            diag_println!("AUTONAT {event:?}");
        }
        _ => {}
    }
}

pub async fn serve_relay(
    key: Keypair,
    ips: Vec<Ipv4Addr>,
    listen: Multiaddr,
    allowed: Vec<PeerId>,
    nat_probe: bool,
) -> Result<()> {
    let scope = LabScope::new(ips)?;
    ensure!(
        scope.permits(&listen, true),
        "Relay listen is outside approved lab scope"
    );
    let allowed = allowed.into_iter().collect();
    let mut swarm = build(key, &scope, &allowed, true, false, nat_probe, false)?;
    let local = *swarm.local_peer_id();
    swarm.listen_on(listen)?;
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => return Ok(()),
            event = swarm.select_next_some() => {
                observe(&mut swarm, &event, &scope);
                match event {
                    SwarmEvent::NewListenAddr { address, .. } => diag_println!("RELAY_LISTEN {}", address.with(Protocol::P2p(local))),
                    SwarmEvent::ListenerError { error, .. } => bail!("Relay listener error: {error}"),
                    SwarmEvent::Behaviour(BehaviourEvent::Server(relay::Event::ReservationReqAccepted { src_peer_id, renewed })) => {
                        diag_println!("RESERVATION_ACCEPTED peer={src_peer_id} renewed={renewed}");
                    }
                    SwarmEvent::Behaviour(BehaviourEvent::Server(relay::Event::CircuitReqAccepted { src_peer_id, dst_peer_id })) => {
                        diag_println!("CIRCUIT_ACCEPTED from={src_peer_id} to={dst_peer_id}");
                    }
                    _ => {}
                }
            }
        }
    }
}

pub(crate) struct SecureReceive {
    pub db: PathBuf,
    pub secret: PathBuf,
    pub contact: PathBuf,
}
struct SyncTask(tokio::task::JoinHandle<()>);
impl Drop for SyncTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(crate) struct ReceiveConfig {
    pub ips: Vec<Ipv4Addr>,
    pub listen: Option<Multiaddr>,
    pub relays: Vec<Multiaddr>,
    pub senders: Vec<PeerId>,
    pub punch: bool,
    pub nat_probe: bool,
    pub bootstrap: Vec<Multiaddr>,
    pub secure: Option<SecureReceive>,
}

pub async fn receive(key: Keypair, config: ReceiveConfig) -> Result<()> {
    let ReceiveConfig {
        ips,
        listen,
        relays,
        senders,
        punch,
        nat_probe,
        bootstrap,
        secure,
    } = config;
    let scope = LabScope::new(ips.clone())?;
    let routes = routes(&scope, &relays)?;
    ensure!(
        !routes.is_empty() || listen.is_some(),
        "Require relay or direct listener"
    );
    let senders: HashSet<_> = senders.into_iter().collect();
    ensure!(
        !senders.is_empty() || secure.is_some(),
        "Require authorized message sender"
    );
    let allowed = senders
        .iter()
        .copied()
        .chain(routes.iter().map(|(p, _)| *p))
        .collect();
    let local = key.public().to_peer_id();
    let publisher_key = key.clone();
    let receiver_key = key.clone();
    let mut secure_state = None;
    let mut current_contact_path = None;
    let mut sync_task = None;
    if let Some(cfg) = secure {
        current_contact_path = Some(cfg.contact.clone());
        let secret = offline_crypto::load_secret(&cfg.secret)?;
        let contact = offline_crypto::Contact::read(&cfg.contact)?.verify(
            local,
            &scope,
            route_record::now_ms()?,
        )?;
        ensure!(
            senders.is_subset(&contact.senders),
            "Receiver allowlist must be authorized by its contact"
        );
        let db = Store::open(&cfg.db, local, "inbox")?;
        let sync_key = key.clone();
        let sync_ips = ips.clone();
        sync_task = Some(SyncTask(tokio::spawn(async move {
            // Sequential bounded polling: no overlapping sync; exponential
            // backoff on failure and a regular interval after success.
            let mut delay = 2;
            loop {
                match tokio::time::timeout(
                    Duration::from_secs(90),
                    offline_net::fetch(
                        sync_key.clone(),
                        sync_ips.clone(),
                        &cfg.db,
                        &cfg.contact,
                        &cfg.secret,
                    ),
                )
                .await
                {
                    Ok(Ok(())) => delay = 5,
                    _ => {
                        diag_eprintln!("AUTO_SYNC_INCOMPLETE");
                        delay = (delay * 2).min(60);
                    }
                }
                tokio::time::sleep(Duration::from_secs(delay)).await;
            }
        })));
        secure_state = Some((db, secret));
    }
    let _sync_task = sync_task;
    let mut swarm = build(
        key,
        &scope,
        &allowed,
        false,
        punch,
        nat_probe,
        secure_state.is_some(),
    )?;
    let direct_id = if let Some(addr) = listen {
        ensure!(
            scope.permits(&addr, true),
            "Direct listener outside approved lab scope"
        );
        Some(swarm.listen_on(addr)?)
    } else {
        None
    };
    let (updates, subscription) = tokio::sync::watch::channel(None::<RouteSet>);
    if !bootstrap.is_empty() {
        discovery::validate_bootstraps(&scope, local, &bootstrap)?;
        tokio::spawn(discovery::publish_routes(
            publisher_key,
            scope.clone(),
            bootstrap,
            subscription,
        ));
    }
    let mut ready: HashMap<ListenerId, Multiaddr> = HashMap::new();
    if let Some(nat) = swarm.behaviour_mut().nat.as_mut() {
        for addr in &relays {
            nat.add_server(peer_id(addr)?, Some(addr.clone()));
        }
    }
    let mut active = std::collections::HashMap::new();
    let mut retry = tokio::time::interval(Duration::from_secs(5));
    retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut seen = HashSet::new();
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => return Ok(()),
            _ = retry.tick() => {
                for (peer, addr) in &routes {
                    if !active.contains_key(peer) {
                        match swarm.listen_on(addr.clone()) {
                            Ok(id) => { active.insert(*peer, id); },
                            Err(e) => diag_eprintln!("RESERVE_ERROR peer={peer}: {e}"),
                        }
                    }
                }
            }
            event = swarm.select_next_some() => {
                observe(&mut swarm, &event, &scope);
                match event {
                    SwarmEvent::NewListenAddr { listener_id, address } => {
                        let relayed = address.iter().any(|p| matches!(p, Protocol::P2pCircuit));
                        let addr = address.with_p2p(local).map_err(|_| anyhow::anyhow!("listener identity mismatch"))?;
                        diag_println!("{} {addr}", if relayed { "RELAY_READY" } else { "DIRECT_READY" });
                        ready.insert(listener_id, addr);
                    }
                    SwarmEvent::ExpiredListenAddr { listener_id, address } => {
                        if ready.get(&listener_id).is_some_and(|a| a == &address || a.clone().with_p2p(local).ok() == address.clone().with_p2p(local).ok()) {
                            ready.remove(&listener_id);
                        }
                    }
                    SwarmEvent::ListenerClosed { listener_id, .. } => {
                        ready.remove(&listener_id);
                        active.retain(|_, id| *id != listener_id);
                        diag_println!("LISTENER_CLOSED {listener_id:?}");
                    }
                    SwarmEvent::ListenerError { listener_id, error, .. } => {
                        diag_eprintln!("LISTENER_ERROR {listener_id:?}: {error}");
                    }
                    SwarmEvent::Behaviour(BehaviourEvent::Client(relay::client::Event::ReservationReqAccepted { relay_peer_id, renewal, .. })) => {
                        diag_println!("RESERVED relay={relay_peer_id} renewal={renewal}");
                    }
                    SwarmEvent::Behaviour(BehaviourEvent::Chat(request_response::Event::Message {
                        peer, message: request_response::Message::Request { request, channel, .. }, ..
                    })) => {
                        let accepted = senders.contains(&peer) && request.valid();
                        if accepted {
                            if seen.len() >= 10_000 { seen.clear(); }
                            if seen.insert((peer, request.id)) {
                                diag_println!("RECEIVED peer={} id={} text={:?}", peer, request.id, request.text);
                            }
                        }
                        let _ = swarm.behaviour_mut().chat.as_mut().expect("receiver chat enabled")
                            .send_response(channel, Ack { id: request.id, accepted });
                    }
                    SwarmEvent::Behaviour(BehaviourEvent::Sealed(request_response::Event::Message {
                        peer, message: request_response::Message::Request { request, channel, .. }, ..
                    })) => {
                        let result=(|| -> Result<Receipt>{
                            ensure!(senders.contains(&peer),"Unauthorized sender");
                            let (db,secret)=secure_state.as_mut().context("Secure receiver disabled")?;
                            let packet=Packet::parse(request.as_bytes())?;
                            ensure!(packet.header().sender.parse::<PeerId>()?==peer,"Sender identity mismatch");
                            let now=route_record::now_ms()?;
                            let _guard=crate::friend_policy::guard()?;
                            ensure!(crate::friend_policy::authorized(current_contact_path.as_deref().context("Missing recipient policy")?,&scope,local,peer,packet.header().issued)?,"Sender authorization revoked");
                            let text=packet.open(&receiver_key,secret,&scope,now)?;
                            crate::file_wire::validate_message(&text,&packet,&scope)?;
                            let part=crate::attachment::part_index(&text)?;
                            let inserted=db.inbox_insert_part(&packet,now,part)?;
                            diag_println!("LIVE_INBOX_{} id={}",if inserted {"STORED"} else {"DUPLICATE"},packet.header().id);
                            Receipt::create(&receiver_key,&packet)
                        })();
                        let response=match result {
                            Ok(proof)=>SealedAck::Committed(proof),
                            Err(_)=>{diag_eprintln!("LIVE_REJECT peer={peer}");SealedAck::Rejected}
                        };
                        let _=swarm.behaviour_mut().sealed.as_mut().expect("secure receiver").send_response(channel,response);
                    }
                    _ => {}
                }
                let advertised = RouteSet {
                    direct: direct_id.and_then(|id| ready.get(&id).cloned()),
                    relays: relays.iter().filter_map(|addr| {
                        let peer = peer_id(addr).ok()?;
                        let id = active.get(&peer)?;
                        ready.contains_key(id).then(|| addr.clone())
                    }).collect(),
                };
                updates.send_if_modified(|previous| {
                    if previous.as_ref() == Some(&advertised) { return false; }
                    // Do not publish an empty record before the first listener is ready.
                    if previous.is_none() && advertised.direct.is_none() && advertised.relays.is_empty() { return false; }
                    *previous = Some(advertised);
                    true
                });
            }
        }
    }
}

async fn connect(
    swarm: &mut Swarm<Behaviour>,
    scope: &LabScope,
    target: PeerId,
    address: Multiaddr,
) -> Result<(bool, ConnectionId)> {
    let start = Instant::now();
    swarm.dial(address)?;
    let wait = async {
        loop {
            let event = swarm.select_next_some().await;
            observe(swarm, &event, scope);
            match event {
                SwarmEvent::ConnectionEstablished {
                    peer_id,
                    endpoint,
                    connection_id,
                    ..
                } if peer_id == target => {
                    diag_println!(
                        "CONNECTED peer={peer_id} path={} elapsed_ms={:.1}",
                        if endpoint.is_relayed() {
                            "relay"
                        } else {
                            "direct"
                        },
                        start.elapsed().as_secs_f64() * 1000.0
                    );
                    return Ok((endpoint.is_relayed(), connection_id));
                }
                SwarmEvent::OutgoingConnectionError {
                    peer_id: Some(p),
                    error,
                    ..
                } if p == target => bail!("Target connection failed: {error}"),
                _ => {}
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(7), wait)
        .await
        .context("Route connection deadline")?
}

pub async fn send(
    key: Keypair,
    ips: Vec<Ipv4Addr>,
    target: PeerId,
    direct: Option<Multiaddr>,
    relays: Vec<Multiaddr>,
    texts: Vec<String>,
    punch: bool,
) -> Result<()> {
    let scope = LabScope::new(ips)?;
    let relay_routes = routes(&scope, &relays)?;
    let allowed = std::iter::once(target)
        .chain(relay_routes.iter().map(|(p, _)| *p))
        .collect();
    let mut candidates = vec![];
    if let Some(addr) = direct {
        ensure!(
            scope.permits(&addr, false) && peer_id(&addr)? == target,
            "Direct address must match target and approved lab scope"
        );
        candidates.push(addr);
    }
    for (peer, route) in relay_routes {
        ensure!(peer != target, "Relay cannot be target");
        candidates.push(route.with(Protocol::P2p(target)));
    }
    ensure!(
        !candidates.is_empty(),
        "Require direct address or at least one relay"
    );
    ensure!(
        !texts.is_empty() && texts.len() <= 20,
        "M2 requires 1..=20 messages"
    );
    let messages: Vec<_> = texts.into_iter().map(Message::new).collect();
    ensure!(
        messages.iter().all(Message::valid),
        "Message must be 1..=4096 bytes"
    );
    let mut selected = None;
    for route in candidates {
        let mut swarm = build(key.clone(), &scope, &allowed, false, punch, false, false)?;
        // DCUtR optional: this controlled candidate is not proof of NAT penetration.
        if punch {
            // No wildcard binds, no unapproved automatic dials.
            let loopback: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse()?;
            if scope.permits(&loopback, true) {
                swarm.listen_on(loopback)?;
                tokio::time::timeout(Duration::from_secs(2), async {
                    loop {
                        let event = swarm.select_next_some().await;
                        observe(&mut swarm, &event, &scope);
                        if matches!(event, SwarmEvent::NewListenAddr { .. }) {
                            break;
                        }
                    }
                })
                .await
                .context("DCUtR listener deadline")?;
            }
        }
        match connect(&mut swarm, &scope, target, route.clone()).await {
            Ok((relayed, connection_id)) => {
                selected = Some((swarm, relayed, connection_id));
                break;
            }
            Err(e) => diag_eprintln!("ROUTE_FAILED {route}: {e:#}"),
        }
    }
    let (mut swarm, mut relayed, connection_id) =
        selected.context("All routes unavailable before sending")?;
    // Try the optional DCUtR negotiation before sending any application data.
    // If no authenticated direct connection appears, retain the original circuit.
    if punch && relayed {
        let upgrade = async {
            loop {
                let event = swarm.select_next_some().await;
                observe(&mut swarm, &event, &scope);
                match event {
                    SwarmEvent::ConnectionEstablished {
                        peer_id, endpoint, ..
                    } if peer_id == target && !endpoint.is_relayed() => {
                        return Ok::<_, anyhow::Error>(true)
                    }
                    SwarmEvent::Behaviour(BehaviourEvent::Punch(e))
                        if e.remote_peer_id == target && e.result.is_err() =>
                    {
                        return Ok(false)
                    }
                    SwarmEvent::ConnectionClosed {
                        peer_id,
                        num_established: 0,
                        ..
                    } if peer_id == target => bail!("Relay disconnected during DCUtR"),
                    _ => {}
                }
            }
        };
        match tokio::time::timeout(Duration::from_secs(3), upgrade).await {
            Ok(Ok(true)) => {
                swarm.close_connection(connection_id);
                tokio::time::timeout(Duration::from_secs(3), async {
                    loop {
                        let event = swarm.select_next_some().await;
                        observe(&mut swarm, &event, &scope);
                        match event {
                            SwarmEvent::ConnectionClosed {
                                connection_id: closed,
                                ..
                            } if closed == connection_id => return Ok::<_, anyhow::Error>(()),
                            SwarmEvent::ConnectionClosed {
                                peer_id,
                                num_established: 0,
                                ..
                            } if peer_id == target => {
                                bail!("Direct connection lost during upgrade")
                            }
                            _ => {}
                        }
                    }
                })
                .await
                .context("Relay close deadline")??;
                ensure!(
                    swarm.is_connected(&target),
                    "Direct connection lost during upgrade"
                );
                relayed = false;
                diag_println!("DIRECT_UPGRADE");
            }
            Ok(Ok(false)) | Err(_) => diag_println!("DCUTR_FALLBACK relay"),
            Ok(Err(e)) => return Err(e),
        }
    }
    // Deliberately do NOT replay an unacknowledged message across routes.
    // Durable retry with stable IDs and persistent dedup belongs to M3.
    diag_println!("SELECTED_PATH {}", if relayed { "relay" } else { "direct" });
    let count = messages.len();
    for message in messages {
        let id = message.id;
        let start = Instant::now();
        let request_id = swarm
            .behaviour_mut()
            .chat
            .as_mut()
            .expect("sender chat enabled")
            .send_request(&target, message);
        let wait = async {
            loop {
                let event = swarm.select_next_some().await;
                observe(&mut swarm, &event, &scope);
                match event {
                    SwarmEvent::Behaviour(BehaviourEvent::Chat(
                        request_response::Event::Message {
                            peer,
                            message:
                                request_response::Message::Response {
                                    request_id: rid,
                                    response,
                                },
                            ..
                        },
                    )) if peer == target && rid == request_id => {
                        ensure!(
                            response.id == id && response.accepted,
                            "Receiver rejected message or ACK mismatch"
                        );
                        diag_println!(
                            "ACK peer={target} id={id} rtt_ms={:.1}",
                            start.elapsed().as_secs_f64() * 1000.0
                        );
                        return Ok(());
                    }
                    SwarmEvent::Behaviour(BehaviourEvent::Chat(
                        request_response::Event::OutboundFailure {
                            peer,
                            request_id: rid,
                            error,
                            ..
                        },
                    )) if peer == target && rid == request_id => {
                        bail!("Delivery uncertain: {error}")
                    }
                    SwarmEvent::ConnectionClosed {
                        peer_id,
                        num_established: 0,
                        ..
                    } if peer_id == target => bail!("Delivery uncertain: target disconnected"),
                    _ => {}
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(7), wait)
            .await
            .context("Delivery uncertain: ACK deadline")??;
    }
    diag_println!("DELIVERED {count}/{count}");
    Ok(())
}

// The same encrypted packet is retried across routes, including after an
// uncertain response. Only a recipient-signed durable receipt is success.
pub(crate) async fn send_packet(
    key: Keypair,
    scope: &LabScope,
    packet: &Packet,
    route_set: RouteSet,
) -> Result<(Receipt, &'static str)> {
    let target: PeerId = packet.header().recipient.parse()?;
    ensure!(
        packet.header().sender.parse::<PeerId>()? == key.public().to_peer_id(),
        "Packet sender mismatch"
    );
    packet.verify_now(target, scope)?;
    let relay_routes = routes(scope, &route_set.relays)?;
    let allowed = std::iter::once(target)
        .chain(relay_routes.iter().map(|(p, _)| *p))
        .collect();
    let mut candidates = Vec::new();
    if let Some(addr) = route_set.direct {
        ensure!(
            scope.permits(&addr, false) && peer_id(&addr)? == target,
            "Invalid direct route"
        );
        candidates.push(addr);
    }
    for (peer, route) in relay_routes {
        ensure!(peer != target, "Relay cannot be target");
        candidates.push(route.with(Protocol::P2p(target)));
    }
    let data = String::from_utf8(packet.bytes()?)?;
    for route in candidates {
        let attempt = async {
            let mut swarm = build(key.clone(), scope, &allowed, false, false, false, true)?;
            let (relayed, _) = connect(&mut swarm, scope, target, route.clone()).await?;
            let id = swarm
                .behaviour_mut()
                .sealed
                .as_mut()
                .context("Sealed sender disabled")?
                .send_request(&target, data.clone());
            let proof = tokio::time::timeout(Duration::from_secs(7), async {
                loop {
                    match swarm.select_next_some().await {
                        SwarmEvent::Behaviour(BehaviourEvent::Sealed(
                            request_response::Event::Message {
                                peer,
                                message:
                                    request_response::Message::Response {
                                        request_id,
                                        response,
                                    },
                                ..
                            },
                        )) if peer == target && request_id == id => match response {
                            SealedAck::Committed(proof) => {
                                proof.verify(packet)?;
                                return Ok(proof);
                            }
                            SealedAck::Rejected => bail!("Recipient rejected encrypted packet"),
                        },
                        SwarmEvent::Behaviour(BehaviourEvent::Sealed(
                            request_response::Event::OutboundFailure {
                                peer,
                                request_id,
                                error,
                                ..
                            },
                        )) if peer == target && request_id == id => {
                            bail!("Uncertain delivery: {error}")
                        }
                        SwarmEvent::ConnectionClosed {
                            peer_id,
                            num_established: 0,
                            ..
                        } if peer_id == target => {
                            bail!("Uncertain delivery: recipient disconnected")
                        }
                        _ => {}
                    }
                }
            })
            .await
            .context("Sealed ACK deadline")??;
            Ok::<_, anyhow::Error>((proof, if relayed { "relay" } else { "direct" }))
        }
        .await;
        match attempt {
            Ok(delivered) => return Ok(delivered),
            Err(e) => diag_eprintln!("SEALED_ROUTE_FAILED {e:#}"),
        }
    }
    bail!("No online route returned a verified delivery receipt")
}
