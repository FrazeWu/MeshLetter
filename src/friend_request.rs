//! Signed, recipient-bound friend requests. Transport is an explicit OOB
//! exchange in this checkpoint. Never auto-authorize an imported request.
use crate::{
    route_record::now_ms,
    social::{self, FriendCard, MAX_FRIEND_CARD},
};
use anyhow::{ensure, Result};
use base64::{engine::general_purpose::STANDARD_NO_PAD as B64, Engine};
use libp2p::{
    identity::{Keypair, PublicKey},
    PeerId,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
pub const MAX_REQUEST: usize = 16384;
pub const REQUEST_TTL: u64 = 7 * 24 * 3600 * 1000;
const REQUEST_DOMAIN: &[u8] = b"p2pchat/friend-request/v1\0";
const DECISION_DOMAIN: &[u8] = b"p2pchat/friend-decision/v1\0";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Signed<T> {
    body: T,
    public: String,
    signature: String,
}
fn signed_bytes<T: Serialize>(domain: &[u8], body: &T) -> Result<Vec<u8>> {
    let mut b = domain.to_vec();
    b.extend(serde_json::to_vec(body)?);
    Ok(b)
}
impl<T: Serialize> Signed<T> {
    fn new(key: &Keypair, domain: &[u8], body: T) -> Result<Self> {
        Ok(Self {
            signature: B64.encode(key.sign(&signed_bytes(domain, &body)?)?),
            public: B64.encode(key.public().encode_protobuf()),
            body,
        })
    }
    fn verify(&self, owner: PeerId, domain: &[u8]) -> Result<()> {
        ensure!(
            self.public.len() <= 192 && self.signature.len() <= 192,
            "Invalid signature size"
        );
        let public = PublicKey::try_decode_protobuf(&B64.decode(&self.public)?)?;
        ensure!(
            public.to_peer_id() == owner
                && public.verify(
                    &signed_bytes(domain, &self.body)?,
                    &B64.decode(&self.signature)?
                ),
            "Invalid friend event signature"
        );
        Ok(())
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestBody {
    version: u8,
    id: Uuid,
    sender: String,
    target: String,
    issued: u64,
    expires: u64,
    card: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct Request(Signed<RequestBody>);
impl Request {
    pub(crate) fn create(key: &Keypair, target: PeerId, card: String) -> Result<Self> {
        let now = now_ms()?;
        let body = RequestBody {
            version: 1,
            id: Uuid::new_v4(),
            sender: key.public().to_peer_id().to_string(),
            target: target.to_string(),
            issued: now,
            expires: now + REQUEST_TTL,
            card,
        };
        let request = Self(Signed::new(key, REQUEST_DOMAIN, body)?);
        request.verify(now)?;
        Ok(request)
    }
    pub(crate) fn verify(&self, now: u64) -> Result<()> {
        let b = &self.0.body;
        ensure!(
            b.version == 1 && b.id.get_version_num() == 4,
            "Invalid request version or ID"
        );
        ensure!(
            b.issued <= now.saturating_add(5000)
                && b.expires > now
                && b.expires
                    .checked_sub(b.issued)
                    .is_some_and(|n| n > 0 && n <= REQUEST_TTL),
            "Expired or invalid friend request"
        );
        ensure!(self.sender()? != self.target()?, "Self request");
        ensure!(b.card.len() <= MAX_FRIEND_CARD, "Friend card too large");
        self.0.verify(self.sender()?, REQUEST_DOMAIN)?;
        let card: FriendCard = serde_json::from_str(&b.card)?;
        card.verify(self.sender()?, None)?;
        Ok(())
    }
    pub(crate) fn parse(text: &str) -> Result<Self> {
        ensure!(text.len() <= MAX_REQUEST, "Request too large");
        Ok(serde_json::from_str(text)?)
    }
    pub(crate) fn id(&self) -> Uuid {
        self.0.body.id
    }
    pub(crate) fn sender(&self) -> Result<PeerId> {
        Ok(self.0.body.sender.parse()?)
    }
    pub(crate) fn target(&self) -> Result<PeerId> {
        Ok(self.0.body.target.parse()?)
    }
    pub(crate) fn issued(&self) -> u64 {
        self.0.body.issued
    }
    pub(crate) fn expires(&self) -> u64 {
        self.0.body.expires
    }
    pub(crate) fn card(&self) -> &str {
        &self.0.body.card
    }
    pub(crate) fn sender_handle(&self) -> Result<String> {
        let card: FriendCard = serde_json::from_str(self.card())?;
        Ok(social::handle(card.name(), self.sender()?))
    }
    pub(crate) fn digest(&self) -> Result<String> {
        Ok(B64.encode(Sha256::digest(serde_json::to_vec(self)?)))
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DecisionBody {
    version: u8,
    id: Uuid,
    request_hash: String,
    sender: String,
    target: String,
    issued: u64,
    accepted: bool,
    card: Option<String>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct Decision(Signed<DecisionBody>);
impl Decision {
    pub(crate) fn create(key: &Keypair, request: &Request, card: Option<String>) -> Result<Self> {
        let now = now_ms()?;
        request.verify(now)?;
        ensure!(
            key.public().to_peer_id() == request.target()?,
            "Only the target can decide"
        );
        let body = DecisionBody {
            version: 1,
            id: request.id(),
            request_hash: request.digest()?,
            sender: request.target()?.to_string(),
            target: request.sender()?.to_string(),
            issued: now,
            accepted: card.is_some(),
            card,
        };
        let d = Self(Signed::new(key, DECISION_DOMAIN, body)?);
        d.verify(request, now)?;
        Ok(d)
    }
    pub(crate) fn verify(&self, request: &Request, now: u64) -> Result<()> {
        request.verify(now)?;
        let b = &self.0.body;
        ensure!(
            b.version == 1
                && b.id == request.id()
                && b.request_hash == request.digest()?
                && b.sender == request.target()?.to_string()
                && b.target == request.sender()?.to_string(),
            "Decision not bound to this request"
        );
        ensure!(
            b.issued >= request.0.body.issued.saturating_sub(5000)
                && b.issued <= now.saturating_add(5000)
                && b.issued < request.expires(),
            "Invalid decision time"
        );
        ensure!(b.accepted == b.card.is_some(), "Invalid decision");
        self.0.verify(request.target()?, DECISION_DOMAIN)?;
        if let Some(card) = &b.card {
            ensure!(card.len() <= MAX_FRIEND_CARD, "Friend card too large");
            let card: FriendCard = serde_json::from_str(card)?;
            card.verify(request.target()?, None)?;
        }
        Ok(())
    }
    pub(crate) fn parse(text: &str) -> Result<Self> {
        ensure!(text.len() <= MAX_REQUEST, "Decision too large");
        Ok(serde_json::from_str(text)?)
    }
    pub(crate) fn id(&self) -> Uuid {
        self.0.body.id
    }
    pub(crate) fn accepted(&self) -> bool {
        self.0.body.accepted
    }
    pub(crate) fn card(&self) -> Option<&str> {
        self.0.body.card.as_deref()
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    pub request: Request,
    pub decision: Option<Decision>,
    pub applied: bool,
}
#[derive(Clone, Debug)]
pub struct RequestInfo {
    pub id: String,
    pub peer: String,
    pub outgoing: bool,
    pub state: String,
    pub expires_ms: u64,
}
impl Record {
    pub(crate) fn info(&self, owner: PeerId, now: u64) -> Result<RequestInfo> {
        let outgoing = self.request.sender()? == owner;
        ensure!(
            outgoing || self.request.target()? == owner,
            "Request belongs to another identity"
        );
        let peer = if outgoing {
            self.request.target()?.to_string()
        } else {
            self.request.sender_handle()?
        };
        let state = match &self.decision {
            Some(d) if self.applied => {
                if d.accepted() {
                    "accepted"
                } else {
                    "rejected"
                }
            }
            Some(_) => "decision_pending_apply",
            None if self.request.expires() <= now => "expired",
            None => "pending",
        };
        Ok(RequestInfo {
            id: self.request.id().to_string(),
            peer,
            outgoing,
            state: state.into(),
            expires_ms: self.request.expires(),
        })
    }
}
