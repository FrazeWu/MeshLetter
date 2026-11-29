use crate::protocol::{Ack, Message, PROTOCOL};
use anyhow::{bail, ensure, Result};
use futures::StreamExt;
use libp2p::{
    core::multiaddr::Protocol, identity::Keypair, noise, request_response, swarm::SwarmEvent, tcp,
    yamux, Multiaddr, PeerId, StreamProtocol, Swarm, SwarmBuilder,
};
use std::{
    collections::HashSet,
    time::{Duration, Instant},
};

type Behaviour = request_response::cbor::Behaviour<Message, Ack>;

fn build(key: Keypair) -> Result<Swarm<Behaviour>> {
    Ok(SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_tcp(
            tcp::Config::default().nodelay(true),
            noise::Config::new,
            yamux::Config::default,
        )?
        .with_quic()
        .with_behaviour(|_| {
            request_response::cbor::Behaviour::new(
                [(
                    StreamProtocol::new(PROTOCOL),
                    request_response::ProtocolSupport::Full,
                )],
                request_response::Config::default().with_request_timeout(Duration::from_secs(10)),
            )
        })?
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
        .build())
}

pub async fn serve(key: Keypair, listen: Multiaddr, allow: Vec<PeerId>) -> Result<()> {
    let mut swarm = build(key)?;
    let local = *swarm.local_peer_id();
    let allowed: HashSet<_> = allow.into_iter().collect();
    ensure!(
        !allowed.is_empty(),
        "Specify at least one trusted --allow PeerId"
    );
    swarm.listen_on(listen)?;
    let mut seen = HashSet::new();
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => return Ok(()),
            event = swarm.select_next_some() => match event {
                SwarmEvent::NewListenAddr { address, .. } => {
                    println!("LISTEN {}", address.with(Protocol::P2p(local)));
                }
                SwarmEvent::ListenerError { error, .. } => bail!("Listener error: {error}"),
                SwarmEvent::Behaviour(request_response::Event::Message {
                    peer, message: request_response::Message::Request { request, channel, .. }, ..
                }) => {
                    let accepted = allowed.contains(&peer) && request.valid();
                    if accepted {
                        // A bounded in-memory cache is sufficient only for this prototype.
                        if seen.len() >= 10_000 { seen.clear(); }
                        if seen.insert((peer, request.id)) {
                            println!("RECEIVED peer={} id={} text={:?}", peer, request.id, request.text);
                        }
                    }
                    let _ = swarm.behaviour_mut().send_response(channel, Ack { id: request.id, accepted });
                }
                SwarmEvent::Behaviour(request_response::Event::InboundFailure { peer, error, .. }) => {
                    eprintln!("INBOUND_FAILURE {peer}: {error}");
                }
                _ => {}
            }
        }
    }
}

pub async fn send(key: Keypair, address: Multiaddr, texts: Vec<String>) -> Result<()> {
    let mut swarm = build(key)?;
    let target = match address.iter().last() {
        Some(Protocol::P2p(peer)) => peer,
        _ => bail!("Target must include a trusted /p2p/<PeerId> suffix"),
    };
    ensure!(
        !texts.is_empty() && texts.len() <= 100,
        "Send requires 1..=100 messages"
    );
    let messages: Vec<_> = texts.into_iter().map(Message::new).collect();
    ensure!(
        messages.iter().all(Message::valid),
        "Message must be 1..=4096 UTF-8 bytes"
    );
    let count = messages.len();
    let mut remaining = messages.into_iter();
    let dial_started = Instant::now();
    swarm.dial(address)?;
    let operation = async {
        let mut pending: Option<(request_response::OutboundRequestId, uuid::Uuid, Instant)> = None;
        let mut acknowledged = 0;
        loop {
            match swarm.select_next_some().await {
                SwarmEvent::ConnectionEstablished { peer_id, .. }
                    if peer_id == target && pending.is_none() =>
                {
                    if let Some(message) = remaining.next() {
                        println!(
                            "CONNECTED peer={} elapsed_ms={:.1}",
                            peer_id,
                            dial_started.elapsed().as_secs_f64() * 1000.0
                        );
                        let id = message.id;
                        let started = Instant::now();
                        let request = swarm.behaviour_mut().send_request(&target, message);
                        pending = Some((request, id, started));
                    }
                }
                SwarmEvent::Behaviour(request_response::Event::Message {
                    peer,
                    message:
                        request_response::Message::Response {
                            request_id,
                            response,
                        },
                    ..
                }) if peer == target
                    && pending
                        .as_ref()
                        .is_some_and(|(request, _, _)| *request == request_id) =>
                {
                    let (_, id, started) = pending.take().expect("matched pending request");
                    ensure!(
                        response.id == id && response.accepted,
                        "Receiver rejected message or ACK mismatched"
                    );
                    acknowledged += 1;
                    println!(
                        "ACK peer={} id={} rtt_ms={:.1}",
                        peer,
                        id,
                        started.elapsed().as_secs_f64() * 1000.0
                    );
                    if let Some(message) = remaining.next() {
                        let id = message.id;
                        let started = Instant::now();
                        let request = swarm.behaviour_mut().send_request(&target, message);
                        pending = Some((request, id, started));
                    } else {
                        println!("DELIVERED {}/{}", acknowledged, count);
                        return Ok(());
                    }
                }
                SwarmEvent::Behaviour(request_response::Event::OutboundFailure {
                    peer,
                    request_id,
                    error,
                    ..
                }) if peer == target
                    && pending
                        .as_ref()
                        .is_some_and(|(request, _, _)| *request == request_id) =>
                {
                    bail!("Delivery failed after {acknowledged}/{count} ACKs: {error}")
                }
                SwarmEvent::OutgoingConnectionError { error, .. } => {
                    bail!("Connection failed: {error}")
                }
                SwarmEvent::ConnectionClosed {
                    peer_id,
                    num_established: 0,
                    ..
                } if peer_id == target => {
                    bail!("Connection closed after {acknowledged}/{count} ACKs")
                }
                _ => {}
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(20 + 10 * count as u64), operation).await?
}
