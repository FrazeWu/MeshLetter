//! Versioned, bounded encrypted file offer. File keys exist only in the
//! authenticated chat offer, never in the spool's public signed ticket.
use crate::{discovery::LabScope, offline_crypto, route_record::now_ms};
use anyhow::{ensure, Result};
use base64::{engine::general_purpose::STANDARD_NO_PAD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use libp2p::{
    identity::{Keypair, PublicKey},
    PeerId,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub(crate) const CHUNK: usize = 65536;
pub const MAX_FILE: usize = 1024 * 1024;
const MAX_TTL: u64 = 7 * 24 * 3600 * 1000;
const PREFIX: &str = "\u{1e}p2pchat-file-offer-v1:";
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    version: u8,
    id: Uuid,
    sender: String,
    recipient: String,
    size: usize,
    issued: u64,
    expires: u64,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TicketBody {
    header: Header,
    hashes: Vec<String>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Ticket {
    body: TicketBody,
    public: String,
    signature: String,
}
fn sign_bytes<T: Serialize>(domain: &[u8], value: &T) -> Result<Vec<u8>> {
    let mut bytes = domain.to_vec();
    bytes.extend(serde_json::to_vec(value)?);
    Ok(bytes)
}
fn verify_signed<T: Serialize>(
    owner: PeerId,
    domain: &[u8],
    body: &T,
    public: &str,
    signature: &str,
) -> Result<()> {
    ensure!(
        public.len() <= 192 && signature.len() <= 192,
        "Oversized signature"
    );
    let pk = PublicKey::try_decode_protobuf(&B64.decode(public)?)?;
    ensure!(
        pk.to_peer_id() == owner && pk.verify(&sign_bytes(domain, body)?, &B64.decode(signature)?),
        "Invalid file signature"
    );
    Ok(())
}
impl Ticket {
    pub fn id(&self) -> Uuid {
        self.body.header.id
    }
    pub fn sender(&self) -> Result<PeerId> {
        Ok(self.body.header.sender.parse()?)
    }
    pub fn recipient(&self) -> Result<PeerId> {
        Ok(self.body.header.recipient.parse()?)
    }
    pub fn size(&self) -> usize {
        self.body.header.size
    }
    pub fn issued(&self) -> u64 {
        self.body.header.issued
    }
    pub fn expires(&self) -> u64 {
        self.body.header.expires
    }
    pub fn total(&self) -> usize {
        self.size().div_ceil(CHUNK)
    }
    pub fn verify(&self, now: u64) -> Result<()> {
        let h = &self.body.header;
        ensure!(
            h.version == 1
                && h.id.get_version_num() == 4
                && (1..=MAX_FILE).contains(&h.size)
                && self.sender()? != self.recipient()?,
            "Invalid file ticket"
        );
        ensure!(
            h.issued <= now.saturating_add(5000)
                && h.expires > now
                && h.expires
                    .checked_sub(h.issued)
                    .is_some_and(|v| v > 0 && v <= MAX_TTL),
            "Expired file ticket"
        );
        ensure!(
            self.body.hashes.len() == self.total()
                && self
                    .body
                    .hashes
                    .iter()
                    .all(|x| B64.decode(x).is_ok_and(|b| b.len() == 32)),
            "Invalid chunk hashes"
        );
        ensure!(
            serde_json::to_vec(self)?.len() <= 4096,
            "File ticket too large"
        );
        verify_signed(
            self.sender()?,
            b"p2pchat/file-ticket/v1\0",
            &self.body,
            &self.public,
            &self.signature,
        )
    }
    pub fn validate_chunk(&self, index: usize, bytes: &[u8]) -> Result<()> {
        ensure!(index < self.total(), "Invalid chunk index");
        let length = (self.size() - index * CHUNK).min(CHUNK) + 16;
        ensure!(
            bytes.len() == length && B64.encode(Sha256::digest(bytes)) == self.body.hashes[index],
            "Invalid encrypted chunk"
        );
        Ok(())
    }
    pub fn digest(&self) -> Result<String> {
        Ok(B64.encode(Sha256::digest(serde_json::to_vec(self)?)))
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Offer {
    pub ticket: Ticket,
    pub name: String,
    key: String,
    nonce: String,
    plain_hash: String,
    pub nodes: Vec<String>,
}
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\'])
        && !name.chars().any(char::is_control)
}
fn aad(header: &Header, index: usize) -> Result<Vec<u8>> {
    let mut bytes = sign_bytes(b"p2pchat/file-chunk/v1\0", header)?;
    bytes.extend((index as u64).to_be_bytes());
    Ok(bytes)
}
fn nonce(prefix: &[u8], index: usize) -> Result<[u8; 24]> {
    ensure!(prefix.len() == 16, "Invalid file nonce");
    let mut n = [0u8; 24];
    n[..16].copy_from_slice(prefix);
    n[16..].copy_from_slice(&(index as u64).to_be_bytes());
    Ok(n)
}
impl Offer {
    pub fn create(
        key: &Keypair,
        recipient: PeerId,
        name: &str,
        bytes: &[u8],
        nodes: Vec<String>,
        scope: &LabScope,
    ) -> Result<(Self, Vec<Vec<u8>>)> {
        ensure!(
            valid_name(name) && (1..=MAX_FILE).contains(&bytes.len()),
            "File exceeds bounds or invalid name"
        );
        let now = now_ms()?;
        let header = Header {
            version: 1,
            id: Uuid::new_v4(),
            sender: key.public().to_peer_id().to_string(),
            recipient: recipient.to_string(),
            size: bytes.len(),
            issued: now,
            expires: now + MAX_TTL,
        };
        let mut secret = [0u8; 32];
        let mut prefix = [0u8; 16];
        OsRng.fill_bytes(&mut secret);
        OsRng.fill_bytes(&mut prefix);
        let cipher = XChaCha20Poly1305::new_from_slice(&secret)
            .map_err(|_| anyhow::anyhow!("Invalid file key"))?;
        let mut chunks = Vec::new();
        for (i, plain) in bytes.chunks(CHUNK).enumerate() {
            chunks.push(
                cipher
                    .encrypt(
                        XNonce::from_slice(&nonce(&prefix, i)?),
                        Payload {
                            msg: plain,
                            aad: &aad(&header, i)?,
                        },
                    )
                    .map_err(|_| anyhow::anyhow!("File encryption failed"))?,
            );
        }
        let body = TicketBody {
            header,
            hashes: chunks
                .iter()
                .map(|b| B64.encode(Sha256::digest(b)))
                .collect(),
        };
        let ticket = Ticket {
            signature: B64.encode(key.sign(&sign_bytes(b"p2pchat/file-ticket/v1\0", &body)?)?),
            public: B64.encode(key.public().encode_protobuf()),
            body,
        };
        let offer = Self {
            ticket,
            name: name.to_owned(),
            key: B64.encode(secret),
            nonce: B64.encode(prefix),
            plain_hash: B64.encode(Sha256::digest(bytes)),
            nodes,
        };
        offer.verify(scope, now)?;
        offer.encode()?;
        Ok((offer, chunks))
    }
    pub fn verify(&self, scope: &LabScope, now: u64) -> Result<()> {
        self.ticket.verify(now)?;
        ensure!(
            valid_name(&self.name)
                && B64.decode(&self.key)?.len() == 32
                && B64.decode(&self.nonce)?.len() == 16
                && B64.decode(&self.plain_hash)?.len() == 32,
            "Invalid file offer"
        );
        ensure!(
            (1..=2).contains(&self.nodes.len()),
            "File requires 1 or 2 explicitly configured spools"
        );
        let mut seen = std::collections::HashSet::new();
        for a in &self.nodes {
            let addr = a.parse()?;
            let peer = offline_crypto::peer(&addr)?;
            ensure!(
                scope.permits(&addr, false)
                    && peer != self.ticket.sender()?
                    && peer != self.ticket.recipient()?
                    && seen.insert(peer),
                "Invalid spool route"
            );
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<String> {
        let text = format!("{PREFIX}{}", serde_json::to_string(self)?);
        ensure!(
            text.len() <= crate::protocol::MAX_TEXT_BYTES,
            "File offer too large"
        );
        Ok(text)
    }
    pub fn parse(text: &str) -> Result<Option<Self>> {
        let Some(raw) = text.strip_prefix(PREFIX) else {
            return Ok(None);
        };
        ensure!(
            text.len() <= crate::protocol::MAX_TEXT_BYTES,
            "File offer too large"
        );
        Ok(Some(serde_json::from_str(raw)?))
    }
    pub fn open_chunk(&self, index: usize, ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.ticket.validate_chunk(index, ciphertext)?;
        let cipher = XChaCha20Poly1305::new_from_slice(&B64.decode(&self.key)?)
            .map_err(|_| anyhow::anyhow!("Invalid file key"))?;
        cipher
            .decrypt(
                XNonce::from_slice(&nonce(&B64.decode(&self.nonce)?, index)?),
                Payload {
                    msg: ciphertext,
                    aad: &aad(&self.ticket.body.header, index)?,
                },
            )
            .map_err(|_| anyhow::anyhow!("File authentication failed"))
    }
    pub fn assemble(&self, chunks: &[Vec<u8>]) -> Result<Vec<u8>> {
        ensure!(chunks.len() == self.ticket.total(), "File incomplete");
        let mut result = Vec::with_capacity(self.ticket.size());
        for (i, chunk) in chunks.iter().enumerate() {
            result.extend(self.open_chunk(i, chunk)?);
        }
        ensure!(
            result.len() == self.ticket.size()
                && B64.encode(Sha256::digest(&result)) == self.plain_hash,
            "Whole file SHA-256 mismatch"
        );
        Ok(result)
    }
}
pub(crate) fn validate_message(
    text: &str,
    packet: &crate::offline_crypto::Packet,
    scope: &LabScope,
) -> Result<()> {
    if let Some(offer) = Offer::parse(text)? {
        offer.verify(scope, offer.ticket.issued())?;
        ensure!(
            offer.ticket.sender()?.to_string() == packet.header().sender
                && offer.ticket.recipient()?.to_string() == packet.header().recipient,
            "File ticket participant mismatch"
        );
    }
    Ok(())
}
pub(crate) fn reserved(text: &str) -> bool {
    text.starts_with(PREFIX)
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Completion {
    digest: String,
    public: String,
    signature: String,
}
impl Completion {
    pub fn create(key: &Keypair, ticket: &Ticket) -> Result<Self> {
        ensure!(
            key.public().to_peer_id() == ticket.recipient()?,
            "Completion recipient mismatch"
        );
        let digest = ticket.digest()?;
        Ok(Self {
            signature: B64.encode(key.sign(&sign_bytes(b"p2pchat/file-complete/v1\0", &digest)?)?),
            public: B64.encode(key.public().encode_protobuf()),
            digest,
        })
    }
    pub fn verify(&self, ticket: &Ticket) -> Result<()> {
        ensure!(
            self.digest == ticket.digest()?,
            "Completion ticket mismatch"
        );
        verify_signed(
            ticket.recipient()?,
            b"p2pchat/file-complete/v1\0",
            &self.digest,
            &self.public,
            &self.signature,
        )
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Cancellation {
    digest: String,
    signer: String,
    public: String,
    signature: String,
}
impl Cancellation {
    pub fn create(key: &Keypair, ticket: &Ticket) -> Result<Self> {
        let signer = key.public().to_peer_id();
        ensure!(
            signer == ticket.sender()? || signer == ticket.recipient()?,
            "Cancellation signer mismatch"
        );
        let digest = ticket.digest()?;
        let signature = B64.encode(key.sign(&sign_bytes(b"p2pchat/file-cancel/v1\0", &digest)?)?);
        Ok(Self {
            digest,
            signer: signer.to_string(),
            public: B64.encode(key.public().encode_protobuf()),
            signature,
        })
    }
    pub fn verify(&self, ticket: &Ticket) -> Result<()> {
        let signer: PeerId = self.signer.parse()?;
        ensure!(
            self.digest == ticket.digest()?
                && (signer == ticket.sender()? || signer == ticket.recipient()?),
            "Cancellation ticket mismatch"
        );
        verify_signed(
            signer,
            b"p2pchat/file-cancel/v1\0",
            &self.digest,
            &self.public,
            &self.signature,
        )
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn encrypted_one_mib_and_tamper() {
        let a = Keypair::generate_ed25519();
        let b = Keypair::generate_ed25519();
        let spool = Keypair::generate_ed25519().public().to_peer_id();
        let data = (0..MAX_FILE).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let (offer, mut chunks) = Offer::create(
            &a,
            b.public().to_peer_id(),
            "test.bin",
            &data,
            vec![format!("/ip4/127.0.0.1/tcp/1234/p2p/{spool}")],
            &LabScope::new(vec![]).unwrap(),
        )
        .unwrap();
        assert_eq!(chunks.len(), 16);
        assert_eq!(offer.assemble(&chunks).unwrap(), data);
        assert!(Completion::create(&a, &offer.ticket).is_err());
        assert!(Completion::create(&b, &offer.ticket)
            .unwrap()
            .verify(&offer.ticket)
            .is_ok());
        chunks[0][0] ^= 1;
        assert!(offer.assemble(&chunks).is_err());
    }
}
