//! M3 experimental HPKE envelope. No claim of forward secrecy or audited E2EE.
use crate::{discovery::LabScope, protocol::MAX_TEXT_BYTES, route_record::now_ms};
use anyhow::{anyhow, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD_NO_PAD as B64, Engine};
use hpke::{
    aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::X25519HkdfSha256 as X25519, Deserializable, Kem,
    OpModeR, OpModeS, Serializable,
};
use libp2p::{
    core::multiaddr::Protocol,
    identity::{Keypair, PublicKey},
    Multiaddr, PeerId,
};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::{
    collections::HashSet,
    fs,
    io::{Read, Write},
    path::Path,
};
use uuid::Uuid;

pub const MAX_PACKET: usize = 16 * 1024;
pub const MAX_CONTACT: usize = 4096;
pub const MAX_TTL: u64 = 30 * 24 * 3600 * 1000;
const SKEW: u64 = 5000;
const SUITE: &str = "HPKE-v1-X25519-HKDF-SHA256-ChaCha20Poly1305";
const INFO: &[u8] = b"p2pchat/offline/hpke/v1";
type Secret = <X25519 as Kem>::PrivateKey;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contact {
    body: ContactBody,
    public: String,
    signature: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContactBody {
    version: u8,
    owner: String,
    suite: String,
    key_id: String,
    encryption_key: String,
    issued: u64,
    expires: u64,
    mailboxes: Vec<String>,
    senders: Vec<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    version: u8,
    pub id: Uuid,
    pub sender: String,
    pub recipient: String,
    contact_digest: String,
    key_id: String,
    pub issued: u64,
    pub expires: u64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvelopeBody {
    header: Header,
    encapped: String,
    ciphertext: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Packet {
    pub contact: Contact,
    body: EnvelopeBody,
    public: String,
    signature: String,
}

pub struct VerifiedContact {
    pub owner: PeerId,
    pub mailboxes: Vec<Multiaddr>,
    pub senders: HashSet<PeerId>,
}

fn encoded<T: Serialize>(domain: &[u8], item: &T) -> Result<Vec<u8>> {
    let mut out = domain.to_vec();
    out.extend(serde_json::to_vec(item)?);
    Ok(out)
}

fn check_lifetime(issued: u64, expires: u64, now: u64) -> Result<()> {
    ensure!(
        issued <= now.saturating_add(SKEW)
            && expires > now
            && expires
                .checked_sub(issued)
                .is_some_and(|n| n > 0 && n <= MAX_TTL),
        "Expired or invalid lifetime"
    );
    Ok(())
}

pub fn peer(addr: &Multiaddr) -> Result<PeerId> {
    match addr.iter().last() {
        Some(Protocol::P2p(peer)) => Ok(peer),
        _ => Err(anyhow!("Mailbox must include PeerId")),
    }
}

fn check_signature<T: Serialize>(
    owner: PeerId,
    domain: &[u8],
    body: &T,
    public: &str,
    signature: &str,
) -> Result<()> {
    let pk = PublicKey::try_decode_protobuf(&B64.decode(public)?)?;
    ensure!(
        pk.to_peer_id() == owner && pk.verify(&encoded(domain, body)?, &B64.decode(signature)?),
        "Identity signature verification failed"
    );
    Ok(())
}

fn key_id(public: &[u8]) -> String {
    B64.encode(Sha256::digest(public))
}

fn check_secret_file(file: &fs::File) -> Result<()> {
    let meta = file.metadata()?;
    ensure!(meta.is_file(), "Secret path must be a regular file");
    #[cfg(unix)]
    ensure!(
        meta.permissions().mode() & 0o077 == 0,
        "Secret file must be private (0600)"
    );
    Ok(())
}

pub fn load_secret(path: &Path) -> Result<Secret> {
    if let Some(bytes) = crate::vault::key_for(path)? {
        return Secret::from_bytes(&bytes).map_err(|_| anyhow!("Invalid vault secret"));
    }
    let mut f = fs::File::open(path)?;
    check_secret_file(&f)?;
    let mut data = Vec::new();
    (&mut f).take(33).read_to_end(&mut data)?;
    ensure!(data.len() == 32, "Invalid X25519 secret length");
    Secret::from_bytes(&data).map_err(|_| anyhow!("Invalid encryption secret"))
}

pub fn create_or_load_secret(path: &Path) -> Result<Secret> {
    match load_secret(path) {
        Ok(key) => return Ok(key),
        Err(e)
            if e.downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) => {}
        Err(e) => return Err(e),
    }
    let (secret, _) = X25519::gen_keypair(&mut OsRng);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut f = options
        .open(path)
        .context("Create encryption key in existing private directory")?;
    f.write_all(&secret.to_bytes())?;
    f.sync_all()?;
    Ok(secret)
}

impl Contact {
    pub(crate) fn owner(&self) -> Result<PeerId> {
        Ok(self.body.owner.parse()?)
    }
    pub(crate) fn sender_ids(&self) -> Result<Vec<PeerId>> {
        self.body.senders.iter().map(|s| Ok(s.parse()?)).collect()
    }
    pub(crate) fn expires(&self) -> u64 {
        self.body.expires
    }
    pub(crate) fn issued(&self) -> u64 {
        self.body.issued
    }
    pub fn create(
        identity: &Keypair,
        secret: &Secret,
        mailboxes: Vec<Multiaddr>,
        senders: Vec<PeerId>,
        scope: &LabScope,
        now: u64,
        ttl: u64,
    ) -> Result<Self> {
        let public = X25519::sk_to_pk(secret).to_bytes();
        let body = ContactBody {
            version: 1,
            owner: identity.public().to_peer_id().to_string(),
            suite: SUITE.into(),
            key_id: key_id(&public),
            encryption_key: B64.encode(public),
            issued: now,
            expires: now.checked_add(ttl).context("Contact TTL overflow")?,
            mailboxes: mailboxes.iter().map(ToString::to_string).collect(),
            senders: senders.iter().map(ToString::to_string).collect(),
        };
        let signature = B64.encode(identity.sign(&encoded(b"p2pchat/contact/v1\0", &body)?)?);
        let contact = Self {
            body,
            public: B64.encode(identity.public().encode_protobuf()),
            signature,
        };
        contact.verify(identity.public().to_peer_id(), scope, now)?;
        Ok(contact)
    }

    pub fn verify(&self, expected: PeerId, scope: &LabScope, now: u64) -> Result<VerifiedContact> {
        ensure!(
            serde_json::to_vec(self)?.len() <= MAX_CONTACT,
            "Contact too large"
        );
        ensure!(
            self.body.version == 1 && self.body.suite == SUITE,
            "Unsupported contact suite"
        );
        let owner: PeerId = self.body.owner.parse()?;
        ensure!(owner == expected, "Unexpected recipient identity");
        check_signature(
            owner,
            b"p2pchat/contact/v1\0",
            &self.body,
            &self.public,
            &self.signature,
        )?;
        check_lifetime(self.body.issued, self.body.expires, now)?;
        let public = B64.decode(&self.body.encryption_key)?;
        ensure!(
            public.len() == 32 && key_id(&public) == self.body.key_id,
            "Encryption key mismatch"
        );
        <X25519 as Kem>::PublicKey::from_bytes(&public)
            .map_err(|_| anyhow!("Invalid public key"))?;
        ensure!(
            (1..=2).contains(&self.body.mailboxes.len()),
            "Require one or two mailbox replicas"
        );
        let mut mailbox_ids = HashSet::new();
        let mut mailboxes = Vec::new();
        for addr in &self.body.mailboxes {
            let addr: Multiaddr = addr.parse()?;
            let id = peer(&addr)?;
            ensure!(
                scope.permits(&addr, false) && id != owner && mailbox_ids.insert(id),
                "Invalid or duplicate mailbox"
            );
            mailboxes.push(addr);
        }
        ensure!(
            self.body.senders.len() <= 16,
            "At most 16 authorized senders"
        );
        let mut senders = HashSet::new();
        for sender in &self.body.senders {
            let sender: PeerId = sender.parse()?;
            ensure!(
                sender != owner && senders.insert(sender),
                "Duplicate or self sender"
            );
        }
        Ok(VerifiedContact {
            owner,
            mailboxes,
            senders,
        })
    }

    pub fn read(path: &Path) -> Result<Self> {
        let f = fs::File::open(path)?;
        let mut bytes = Vec::new();
        f.take((MAX_CONTACT + 1) as u64).read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= MAX_CONTACT, "Contact too large");
        Ok(serde_json::from_slice(&bytes)?)
    }
    pub fn write(&self, path: &Path) -> Result<()> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut f = options.open(path)?;
        f.write_all(&serde_json::to_vec(self)?)?;
        f.sync_all()?;
        Ok(())
    }
}

impl Packet {
    pub fn create(
        identity: &Keypair,
        contact: Contact,
        expected: PeerId,
        scope: &LabScope,
        text: &str,
        now: u64,
        ttl: u64,
    ) -> Result<Self> {
        let verified = contact.verify(expected, scope, now)?;
        let sender = identity.public().to_peer_id();
        ensure!(
            verified.senders.contains(&sender),
            "Sender not authorized by recipient"
        );
        ensure!(
            !text.is_empty() && text.len() <= MAX_TEXT_BYTES,
            "Invalid message size"
        );
        let header = Header {
            version: 1,
            id: Uuid::new_v4(),
            sender: sender.to_string(),
            recipient: expected.to_string(),
            contact_digest: B64.encode(Sha256::digest(serde_json::to_vec(&contact)?)),
            key_id: contact.body.key_id.clone(),
            issued: now,
            expires: now
                .checked_add(ttl)
                .context("Message TTL overflow")?
                .min(contact.body.expires),
        };
        check_lifetime(header.issued, header.expires, now)?;
        let public =
            <X25519 as Kem>::PublicKey::from_bytes(&B64.decode(&contact.body.encryption_key)?)
                .map_err(|_| anyhow!("Invalid encryption public key"))?;
        let (encapped, ciphertext) =
            hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, X25519, _>(
                &OpModeS::Base,
                &public,
                INFO,
                text.as_bytes(),
                &encoded(b"p2pchat/envelope-header/v1\0", &header)?,
                &mut OsRng,
            )
            .map_err(|_| anyhow!("HPKE sealing failed"))?;
        let body = EnvelopeBody {
            header,
            encapped: B64.encode(encapped.to_bytes()),
            ciphertext: B64.encode(ciphertext),
        };
        let signature = B64.encode(identity.sign(&encoded(b"p2pchat/envelope/v1\0", &body)?)?);
        let packet = Self {
            contact,
            body,
            public: B64.encode(identity.public().encode_protobuf()),
            signature,
        };
        packet.verify(expected, scope, now)?;
        Ok(packet)
    }
    pub fn header(&self) -> &Header {
        &self.body.header
    }
    pub fn bytes(&self) -> Result<Vec<u8>> {
        let bytes = serde_json::to_vec(self)?;
        ensure!(bytes.len() <= MAX_PACKET, "Packet too large");
        Ok(bytes)
    }
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() <= MAX_PACKET, "Packet too large");
        Ok(serde_json::from_slice(bytes)?)
    }
    pub fn verify(&self, recipient: PeerId, scope: &LabScope, now: u64) -> Result<VerifiedContact> {
        self.bytes()?;
        let h = self.header();
        ensure!(
            h.version == 1
                && h.recipient.parse::<PeerId>()? == recipient
                && h.id.get_version_num() == 4,
            "Invalid message recipient or version"
        );
        let verified = self.contact.verify(recipient, scope, now)?;
        let sender: PeerId = h.sender.parse()?;
        ensure!(
            verified.senders.contains(&sender),
            "Sender not authorized by recipient"
        );
        ensure!(
            h.contact_digest == B64.encode(Sha256::digest(serde_json::to_vec(&self.contact)?))
                && h.key_id == self.contact.body.key_id
                && h.issued >= self.contact.body.issued
                && h.expires <= self.contact.body.expires,
            "Envelope not bound to valid contact key/lifetime"
        );
        check_lifetime(h.issued, h.expires, now)?;
        check_signature(
            sender,
            b"p2pchat/envelope/v1\0",
            &self.body,
            &self.public,
            &self.signature,
        )?;
        ensure!(
            B64.decode(&self.body.encapped)?.len() == 32,
            "Invalid encapsulated key"
        );
        let ct = B64.decode(&self.body.ciphertext)?;
        ensure!(
            (17..=MAX_TEXT_BYTES + 16).contains(&ct.len()),
            "Invalid ciphertext size"
        );
        Ok(verified)
    }
    pub fn open(
        &self,
        identity: &Keypair,
        secret: &Secret,
        scope: &LabScope,
        now: u64,
    ) -> Result<String> {
        self.verify(identity.public().to_peer_id(), scope, now)?;
        ensure!(
            key_id(&X25519::sk_to_pk(secret).to_bytes()) == self.header().key_id,
            "Wrong recipient decryption key"
        );
        let encapped = <X25519 as Kem>::EncappedKey::from_bytes(&B64.decode(&self.body.encapped)?)
            .map_err(|_| anyhow!("Invalid encapsulation"))?;
        let plaintext = hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, X25519>(
            &OpModeR::Base,
            secret,
            &encapped,
            INFO,
            &B64.decode(&self.body.ciphertext)?,
            &encoded(b"p2pchat/envelope-header/v1\0", self.header())?,
        )
        .map_err(|_| anyhow!("HPKE opening failed"))?;
        ensure!(
            !plaintext.is_empty() && plaintext.len() <= MAX_TEXT_BYTES,
            "Invalid plaintext"
        );
        Ok(String::from_utf8(plaintext)?)
    }
    pub fn verify_now(&self, recipient: PeerId, scope: &LabScope) -> Result<VerifiedContact> {
        self.verify(recipient, scope, now_ms()?)
    }
}

// Independent device-local HPKE key, separate protocol context, packet digest
// as associated data. Only local ciphertext is stored beside the outbox.
const PREVIEW_INFO: &[u8] = b"p2pchat/local-outbox-preview/v1";
pub(crate) fn seal_preview(path: &Path, packet: &Packet, text: &str) -> Result<Vec<u8>> {
    ensure!(
        !text.is_empty() && text.len() <= MAX_TEXT_BYTES,
        "Invalid preview size"
    );
    let secret = create_or_load_secret(path)?;
    let public = X25519::sk_to_pk(&secret);
    let aad = Sha256::digest(packet.bytes()?);
    let (enc, ct) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, X25519, _>(
        &OpModeS::Base,
        &public,
        PREVIEW_INFO,
        text.as_bytes(),
        &aad,
        &mut OsRng,
    )
    .map_err(|_| anyhow!("Preview encryption failed"))?;
    let mut result = enc.to_bytes().to_vec();
    result.extend(ct);
    Ok(result)
}
pub(crate) fn open_preview(path: &Path, packet: &Packet, sealed: &[u8]) -> Result<String> {
    ensure!(
        (49..=32 + MAX_TEXT_BYTES + 16).contains(&sealed.len()),
        "Invalid sealed preview"
    );
    let secret = load_secret(path)?;
    let enc = <X25519 as Kem>::EncappedKey::from_bytes(&sealed[..32])
        .map_err(|_| anyhow!("Invalid preview encapsulation"))?;
    let aad = Sha256::digest(packet.bytes()?);
    let plaintext = hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, X25519>(
        &OpModeR::Base,
        &secret,
        &enc,
        PREVIEW_INFO,
        &sealed[32..],
        &aad,
    )
    .map_err(|_| anyhow!("Preview authentication failed"))?;
    Ok(String::from_utf8(plaintext)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hpke_roundtrip_and_tampering() {
        let alice = Keypair::generate_ed25519();
        let bob = Keypair::generate_ed25519();
        let eve = Keypair::generate_ed25519();
        let (secret, _) = X25519::gen_keypair(&mut OsRng);
        let (wrong, _) = X25519::gen_keypair(&mut OsRng);
        let mailbox = Keypair::generate_ed25519().public().to_peer_id();
        let scope = LabScope::new(vec![]).unwrap();
        let now = 100_000;
        let c = Contact::create(
            &bob,
            &secret,
            vec![format!("/ip4/127.0.0.1/tcp/2345/p2p/{mailbox}")
                .parse()
                .unwrap()],
            vec![alice.public().to_peer_id()],
            &scope,
            now,
            100_000,
        )
        .unwrap();
        let text = "secret-message";
        let p = Packet::create(
            &alice,
            c.clone(),
            bob.public().to_peer_id(),
            &scope,
            text,
            now,
            10_000,
        )
        .unwrap();
        assert!(!String::from_utf8(p.bytes().unwrap())
            .unwrap()
            .contains(text));
        assert_eq!(p.open(&bob, &secret, &scope, now + 1).unwrap(), text);
        assert!(p.open(&bob, &wrong, &scope, now + 1).is_err());
        assert!(p.open(&eve, &secret, &scope, now + 1).is_err());
        assert!(p.open(&bob, &secret, &scope, now + 10_000).is_err());
        assert!(Packet::create(
            &eve,
            c,
            bob.public().to_peer_id(),
            &scope,
            text,
            now,
            10_000
        )
        .is_err());
        let mut replaced = p.clone();
        replaced.contact = Contact::create(
            &bob,
            &secret,
            replaced
                .contact
                .verify(bob.public().to_peer_id(), &scope, now)
                .unwrap()
                .mailboxes,
            vec![alice.public().to_peer_id(), eve.public().to_peer_id()],
            &scope,
            now,
            100_000,
        )
        .unwrap();
        assert!(replaced.open(&bob, &secret, &scope, now + 1).is_err());
        let large = "x".repeat(MAX_TEXT_BYTES);
        let large_packet = Packet::create(
            &alice,
            p.contact.clone(),
            bob.public().to_peer_id(),
            &scope,
            &large,
            now,
            10_000,
        )
        .unwrap();
        assert!(large_packet.bytes().unwrap().len() <= MAX_PACKET);
        assert_eq!(
            large_packet.open(&bob, &secret, &scope, now + 1).unwrap(),
            large
        );
        assert!(Packet::create(
            &alice,
            p.contact.clone(),
            bob.public().to_peer_id(),
            &scope,
            &(large + "x"),
            now,
            10_000
        )
        .is_err());
        let mut changed = p.clone();
        changed.body.header.id = Uuid::new_v4();
        assert!(changed.open(&bob, &secret, &scope, now + 1).is_err());
        let mut changed = p;
        changed.body.ciphertext = B64.encode([42u8; 32]);
        assert!(changed.open(&bob, &secret, &scope, now + 1).is_err());
    }
}
