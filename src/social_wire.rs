//! Separate signed directory and encrypted control envelopes. Scoped lab only.
use crate::{friend_request::MAX_REQUEST, offline_crypto, route_record::now_ms, social};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD_NO_PAD as B64, Engine};
use hpke::{
    aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::X25519HkdfSha256 as X25519, Deserializable, Kem,
    OpModeR, OpModeS, Serializable,
};
use libp2p::{
    identity::{Keypair, PublicKey},
    PeerId,
};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use uuid::Uuid;

pub(crate) const MAX_PROFILE: usize = 1024;
pub(crate) const MAX_EVENT: usize = 24576;
const PROFILE_TTL: u64 = 24 * 3600 * 1000;
const EVENT_TTL: u64 = 7 * 24 * 3600 * 1000;
const PROFILE_DOMAIN: &[u8] = b"p2pchat/social-profile/v1\0";
const EVENT_DOMAIN: &[u8] = b"p2pchat/social-envelope/v1\0";
const HPKE_INFO: &[u8] = b"p2pchat/social-control/hpke/v1";
fn signed_bytes<T: Serialize>(domain: &[u8], body: &T) -> Result<Vec<u8>> {
    let mut b = domain.to_vec();
    b.extend(serde_json::to_vec(body)?);
    Ok(b)
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Signed<T> {
    body: T,
    public: String,
    signature: String,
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
        let pk = PublicKey::try_decode_protobuf(&B64.decode(&self.public)?)?;
        ensure!(
            pk.to_peer_id() == owner
                && pk.verify(
                    &signed_bytes(domain, &self.body)?,
                    &B64.decode(&self.signature)?
                ),
            "Invalid social signature"
        );
        Ok(())
    }
}
fn lifetime(issued: u64, expires: u64, now: u64, max: u64) -> Result<()> {
    ensure!(
        issued <= now.saturating_add(5000)
            && expires > now
            && expires
                .checked_sub(issued)
                .is_some_and(|n| n > 0 && n <= max),
        "Invalid or expired social event"
    );
    Ok(())
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileBody {
    version: u8,
    owner: String,
    username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    display_name: Option<String>,
    encryption_key: String,
    issued: u64,
    expires: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct Profile(Signed<ProfileBody>);
impl Profile {
    #[cfg(test)]
    pub fn create(key: &Keypair, name: &str, secret_path: &Path) -> Result<Self> {
        Self::create_with_display(key, name, None, secret_path)
    }
    pub fn create_with_display(
        key: &Keypair,
        name: &str,
        display_name: Option<String>,
        secret_path: &Path,
    ) -> Result<Self> {
        social::validate_name(name)?;
        if let Some(n) = &display_name {
            social::validate_display_name(n)?;
        }
        let secret = offline_crypto::create_or_load_secret(secret_path)?;
        let now = now_ms()?;
        let body = ProfileBody {
            version: if display_name.is_some() { 2 } else { 1 },
            owner: key.public().to_peer_id().to_string(),
            username: name.into(),
            display_name,
            encryption_key: B64.encode(X25519::sk_to_pk(&secret).to_bytes()),
            issued: now,
            expires: now + PROFILE_TTL,
        };
        let p = Self(Signed::new(key, PROFILE_DOMAIN, body)?);
        p.verify(now)?;
        Ok(p)
    }
    pub fn verify(&self, now: u64) -> Result<()> {
        ensure!(
            serde_json::to_vec(self)?.len() <= MAX_PROFILE
                && matches!(
                    (self.0.body.version, self.0.body.display_name.is_some()),
                    (1, false) | (2, true)
                ),
            "Invalid profile size/version"
        );
        social::validate_name(self.name())?;
        if let Some(n) = self.display_name() {
            social::validate_display_name(n)?;
        }
        lifetime(self.issued(), self.expires(), now, PROFILE_TTL)?;
        self.0.verify(self.owner()?, PROFILE_DOMAIN)?;
        self.public_key()?;
        Ok(())
    }
    fn public_key(&self) -> Result<<X25519 as Kem>::PublicKey> {
        let bytes = B64.decode(&self.0.body.encryption_key)?;
        <X25519 as Kem>::PublicKey::from_bytes(&bytes)
            .map_err(|_| anyhow::anyhow!("Invalid social encryption key"))
    }
    pub fn owner(&self) -> Result<PeerId> {
        Ok(self.0.body.owner.parse()?)
    }
    pub fn name(&self) -> &str {
        &self.0.body.username
    }
    pub fn display_name(&self) -> Option<&str> {
        self.0.body.display_name.as_deref()
    }
    pub fn issued(&self) -> u64 {
        self.0.body.issued
    }
    pub fn expires(&self) -> u64 {
        self.0.body.expires
    }
    pub fn handle(&self) -> Result<String> {
        Ok(social::handle(self.name(), self.owner()?))
    }
    pub fn matches(&self, query: &str) -> bool {
        self.handle().is_ok_and(|h| h == query)
            || self.0.body.owner == query
            || self.name() == query
            || self.display_name() == Some(query)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    version: u8,
    id: Uuid,
    sender: String,
    target: String,
    issued: u64,
    expires: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EventBody {
    header: Header,
    encapped: String,
    ciphertext: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct Envelope(Signed<EventBody>);
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Control {
    Request(String),
    Decision(String),
}
impl Envelope {
    pub fn seal(key: &Keypair, target: &Profile, event: &Control, expires: u64) -> Result<Self> {
        let now = now_ms()?;
        target.verify(now)?;
        let plain = serde_json::to_vec(event)?;
        ensure!(
            plain.len() <= MAX_REQUEST + 2048,
            "Social control payload too large"
        );
        let header = Header {
            version: 1,
            id: Uuid::new_v4(),
            sender: key.public().to_peer_id().to_string(),
            target: target.owner()?.to_string(),
            issued: now,
            expires: expires.min(now + EVENT_TTL),
        };
        let aad = signed_bytes(b"p2pchat/social-header/v1\0", &header)?;
        let (encapped, ciphertext) =
            hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, X25519, _>(
                &OpModeS::Base,
                &target.public_key()?,
                HPKE_INFO,
                &plain,
                &aad,
                &mut OsRng,
            )
            .map_err(|_| anyhow::anyhow!("Social sealing failed"))?;
        let body = EventBody {
            header,
            encapped: B64.encode(encapped.to_bytes()),
            ciphertext: B64.encode(ciphertext),
        };
        let envelope = Self(Signed::new(key, EVENT_DOMAIN, body)?);
        envelope.verify(now)?;
        Ok(envelope)
    }
    pub fn verify(&self, now: u64) -> Result<()> {
        let h = &self.0.body.header;
        ensure!(
            serde_json::to_vec(self)?.len() <= MAX_EVENT
                && h.version == 1
                && h.id.get_version_num() == 4,
            "Invalid social envelope"
        );
        ensure!(self.sender()? != self.target()?, "Self-directed event");
        lifetime(h.issued, h.expires, now, EVENT_TTL)?;
        ensure!(
            B64.decode(&self.0.body.encapped)?.len() == 32
                && B64.decode(&self.0.body.ciphertext)?.len() >= 16,
            "Invalid encrypted event"
        );
        self.0.verify(self.sender()?, EVENT_DOMAIN)
    }
    pub fn open(&self, owner: PeerId, secret_path: &Path) -> Result<Control> {
        self.verify(now_ms()?)?;
        ensure!(self.target()? == owner, "Wrong social recipient");
        let secret = offline_crypto::load_secret(secret_path)?;
        let encapsulated =
            <X25519 as Kem>::EncappedKey::from_bytes(&B64.decode(&self.0.body.encapped)?)
                .map_err(|_| anyhow::anyhow!("Invalid encapsulated key"))?;
        let plain = hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, X25519>(
            &OpModeR::Base,
            &secret,
            &encapsulated,
            HPKE_INFO,
            &B64.decode(&self.0.body.ciphertext)?,
            &signed_bytes(b"p2pchat/social-header/v1\0", &self.0.body.header)?,
        )
        .map_err(|_| anyhow::anyhow!("Social decryption failed"))?;
        ensure!(plain.len() <= MAX_REQUEST + 2048, "Oversized control event");
        serde_json::from_slice(&plain).context("Invalid social control")
    }
    pub fn id(&self) -> Uuid {
        self.0.body.header.id
    }
    pub fn sender(&self) -> Result<PeerId> {
        Ok(self.0.body.header.sender.parse()?)
    }
    pub fn target(&self) -> Result<PeerId> {
        Ok(self.0.body.header.target.parse()?)
    }
    pub fn expires(&self) -> u64 {
        self.0.body.header.expires
    }
    pub fn digest(&self) -> Result<Vec<u8>> {
        Ok(Sha256::digest(serde_json::to_vec(self)?).to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn display_name_profile_is_signed_and_searchable() {
        let key = Keypair::generate_ed25519();
        let dir = std::env::temp_dir().join(format!("p2pchat-display-{}", Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let secret = dir.join("social.key");
        let mut p =
            Profile::create_with_display(&key, "alice", Some("张三".into()), &secret).unwrap();
        p.verify(now_ms().unwrap()).unwrap();
        assert!(p.matches("张三") && p.matches("alice") && p.matches(&p.handle().unwrap()));
        p.0.body.display_name = Some("李四".into());
        assert!(p.verify(now_ms().unwrap()).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn profile_and_encrypted_event_tamper() {
        let dir = std::env::temp_dir().join(format!("p2pchat-social-{}", Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let a = Keypair::generate_ed25519();
        let b = Keypair::generate_ed25519();
        let secret = dir.join("social.key");
        let p = Profile::create(&b, "bob", &secret).unwrap();
        assert!(p.matches("bob") && p.matches(&p.handle().unwrap()));
        let mut tampered = p.clone();
        tampered.0.body.username = "mallory".into();
        assert!(tampered.verify(now_ms().unwrap()).is_err());
        let mut e = Envelope::seal(
            &a,
            &p,
            &Control::Request("private fixture".into()),
            now_ms().unwrap() + 10000,
        )
        .unwrap();
        assert!(!serde_json::to_string(&e)
            .unwrap()
            .contains("private fixture"));
        assert!(
            matches!(e.open(b.public().to_peer_id(),&secret).unwrap(),Control::Request(v) if v=="private fixture")
        );
        assert!(e.open(a.public().to_peer_id(), &secret).is_err());
        e.0.body.ciphertext.replace_range(0..1, "!");
        assert!(e.verify(now_ms().unwrap()).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
