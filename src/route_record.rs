//! Owner-signed, short-lived routing metadata, not message content.
use crate::discovery::LabScope;
use anyhow::{ensure, Context, Result};
use libp2p::{
    core::multiaddr::Protocol,
    identity::{Keypair, PublicKey},
    kad, Multiaddr, PeerId,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const DOMAIN: &[u8] = b"p2pchat/signed-route/v1\0";
const KEY_PREFIX: &[u8] = b"p2pchat/route/v1/";
pub(crate) const MAX_RECORD_BYTES: usize = 4096;
const TTL_MS: u64 = 45_000;
const FUTURE_SKEW_MS: u64 = 5_000;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct RouteSet {
    pub direct: Option<Multiaddr>,
    pub relays: Vec<Multiaddr>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    version: u8,
    owner: String,
    issued_ms: u64,
    expires_ms: u64,
    direct: Option<String>,
    relays: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    body: Body,
    public_key: Vec<u8>,
    signature: Vec<u8>,
}

pub(crate) struct Verified {
    pub owner: PeerId,
    pub issued_ms: u64,
    pub expires_ms: u64,
    pub routes: RouteSet,
}

pub(crate) fn now_ms() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

pub(crate) fn key_for(owner: PeerId) -> kad::RecordKey {
    let mut bytes = KEY_PREFIX.to_vec();
    bytes.extend(owner.to_bytes());
    kad::RecordKey::new(&bytes)
}

fn signing_bytes(body: &Body) -> Result<Vec<u8>> {
    let mut data = DOMAIN.to_vec();
    data.extend(serde_json::to_vec(body)?);
    Ok(data)
}

fn endpoint(addr: &Multiaddr) -> Result<PeerId> {
    match addr.iter().last() {
        Some(Protocol::P2p(peer)) => Ok(peer),
        _ => anyhow::bail!("Route missing peer identity"),
    }
}

fn validate_routes(scope: &LabScope, owner: PeerId, routes: &RouteSet) -> Result<()> {
    ensure!(routes.relays.len() <= 8, "Too many relay routes");
    if let Some(addr) = &routes.direct {
        ensure!(
            scope.permits(addr, false) && endpoint(addr)? == owner,
            "Direct route outside scope or wrong owner"
        );
    }
    let mut seen = HashSet::new();
    for addr in &routes.relays {
        ensure!(scope.permits(addr, false), "Relay outside approved scope");
        let peer = endpoint(addr)?;
        ensure!(
            peer != owner && seen.insert(peer),
            "Duplicate or self relay"
        );
    }
    Ok(())
}

pub(crate) fn sign(
    key: &Keypair,
    routes: &RouteSet,
    scope: &LabScope,
    issued_ms: u64,
) -> Result<kad::Record> {
    let owner = key.public().to_peer_id();
    validate_routes(scope, owner, routes)?;
    let body = Body {
        version: 1,
        owner: owner.to_string(),
        issued_ms,
        expires_ms: issued_ms
            .checked_add(TTL_MS)
            .context("Timestamp overflow")?,
        direct: routes.direct.as_ref().map(ToString::to_string),
        relays: routes.relays.iter().map(ToString::to_string).collect(),
    };
    let signature = key.sign(&signing_bytes(&body)?)?;
    let envelope = Envelope {
        body,
        public_key: key.public().encode_protobuf(),
        signature,
    };
    let value = serde_json::to_vec(&envelope)?;
    ensure!(value.len() < MAX_RECORD_BYTES, "Route record too large");
    Ok(kad::Record {
        key: key_for(owner),
        value,
        publisher: Some(owner),
        expires: Some(Instant::now() + Duration::from_millis(TTL_MS)),
    })
}

pub(crate) fn verify(record: &kad::Record, scope: &LabScope, now: u64) -> Result<Verified> {
    ensure!(
        record.value.len() < MAX_RECORD_BYTES,
        "Route record too large"
    );
    let env: Envelope = serde_json::from_slice(&record.value)?;
    ensure!(env.body.version == 1, "Unsupported route record version");
    let owner: PeerId = env.body.owner.parse()?;
    let public = PublicKey::try_decode_protobuf(&env.public_key)?;
    ensure!(
        public.to_peer_id() == owner && record.key == key_for(owner),
        "Route owner/key mismatch"
    );
    ensure!(record.publisher == Some(owner), "Route publisher mismatch");
    ensure!(
        public.verify(&signing_bytes(&env.body)?, &env.signature),
        "Invalid route signature"
    );
    ensure!(
        env.body.issued_ms <= now.saturating_add(FUTURE_SKEW_MS)
            && env.body.expires_ms > now
            && env
                .body
                .expires_ms
                .checked_sub(env.body.issued_ms)
                .is_some_and(|ttl| ttl > 0 && ttl <= TTL_MS),
        "Expired or invalid route lifetime"
    );
    let routes = RouteSet {
        direct: env.body.direct.map(|a| a.parse()).transpose()?,
        relays: env
            .body
            .relays
            .into_iter()
            .map(|a| a.parse())
            .collect::<Result<Vec<_>, _>>()?,
    };
    validate_routes(scope, owner, &routes)?;
    Ok(Verified {
        owner,
        issued_ms: env.body.issued_ms,
        expires_ms: env.body.expires_ms,
        routes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (Keypair, LabScope, RouteSet) {
        let key = Keypair::generate_ed25519();
        let relay = Keypair::generate_ed25519().public().to_peer_id();
        let owner = key.public().to_peer_id();
        let routes = RouteSet {
            direct: Some(
                format!("/ip4/127.0.0.1/tcp/1234/p2p/{owner}")
                    .parse()
                    .unwrap(),
            ),
            relays: vec![format!("/ip4/127.0.0.1/tcp/2345/p2p/{relay}")
                .parse()
                .unwrap()],
        };
        (key, LabScope::new(vec![]).unwrap(), routes)
    }
    #[test]
    fn valid_signed_routes_round_trip() {
        let (key, scope, routes) = fixture();
        let record = sign(&key, &routes, &scope, 100_000).unwrap();
        let result = verify(&record, &scope, 100_001).unwrap();
        assert_eq!(result.owner, key.public().to_peer_id());
        assert_eq!(result.routes, routes);
    }
    #[test]
    fn tampering_and_wrong_owner_are_rejected() {
        let (key, scope, routes) = fixture();
        let mut record = sign(&key, &routes, &scope, 100_000).unwrap();
        let original = record.clone();
        let mut env: Envelope = serde_json::from_slice(&record.value).unwrap();
        env.body.direct = None;
        record.value = serde_json::to_vec(&env).unwrap();
        assert!(verify(&record, &scope, 100_001).is_err());
        let other = Keypair::generate_ed25519().public().to_peer_id();
        let mut wrong = original.clone();
        wrong.key = key_for(other);
        assert!(verify(&wrong, &scope, 100_001).is_err());
        let mut wrong = original;
        wrong.publisher = Some(other);
        assert!(verify(&wrong, &scope, 100_001).is_err());
    }
    #[test]
    fn expiry_and_scope_are_checked() {
        let (key, scope, mut routes) = fixture();
        let record = sign(&key, &routes, &scope, 100_000).unwrap();
        assert!(verify(&record, &scope, 145_000).is_err());
        assert!(verify(&record, &scope, 90_000).is_err());
        let private = LabScope::new(vec!["10.254.0.10".parse().unwrap()]).unwrap();
        assert!(verify(&record, &private, 100_001).is_err());
        routes.relays.push(routes.relays[0].clone());
        assert!(sign(&key, &routes, &scope, 100_000).is_err());
    }
    #[test]
    fn signed_withdrawal_is_valid() {
        let (key, scope, _) = fixture();
        let record = sign(&key, &RouteSet::default(), &scope, 100_000).unwrap();
        assert_eq!(
            verify(&record, &scope, 100_001).unwrap().routes,
            RouteSet::default()
        );
    }
}
