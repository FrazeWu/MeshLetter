//! Self-certifying friend cards. A short name is a label, never a global registry.
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD_NO_PAD as B64, Engine};
use libp2p::{
    identity::{Keypair, PublicKey},
    PeerId,
};
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::{
    fs,
    io::{Read, Write},
    path::Path,
};
use uuid::Uuid;

pub const MAX_FRIEND_CARD: usize = 8192;
const DOMAIN: &[u8] = b"p2pchat/friend-card/v1\0";
pub fn validate_name(name: &str) -> Result<()> {
    ensure!(
        (3..=24).contains(&name.len())
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
            && name.as_bytes()[0].is_ascii_lowercase(),
        "Username: 3-24 lowercase letters/digits/_/-, starts with a letter"
    );
    Ok(())
}
/// A human-readable label, not a credential. Reject control and bidi override
/// characters; allow ordinary Unicode including CJK. Bound bytes as well as characters.
pub fn validate_display_name(name: &str) -> Result<()> {
    ensure!(!name.is_empty() && name.trim()==name && name.len()<=96 && name.chars().count()<=32
        && !name.chars().any(|c|c.is_control()||matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'|'\u{200e}'|'\u{200f}'|'\u{061c}'|'\u{2028}'|'\u{2029}')),
        "Display name: 1-32 characters, at most 96 UTF-8 bytes, no control or bidi override characters");
    Ok(())
}
pub fn local_display_name(path: &Path) -> Result<Option<String>> {
    match read_bounded(path, 96) {
        Ok(bytes) => {
            let name = String::from_utf8(bytes)?;
            validate_display_name(&name)?;
            Ok(Some(name))
        }
        Err(e)
            if e.downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}
pub fn handle(name: &str, peer: PeerId) -> String {
    format!("{name}#{peer}")
}
pub fn expected_identity(value: &str) -> Result<(Option<&str>, PeerId)> {
    if let Some((name, peer)) = value.split_once('#') {
        validate_name(name)?;
        Ok((Some(name), peer.parse()?))
    } else {
        Ok((None, value.parse()?))
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    version: u8,
    owner: String,
    username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    display_name: Option<String>,
    contact: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FriendCard {
    body: Body,
    public: String,
    signature: String,
}
fn bytes(body: &Body) -> Result<Vec<u8>> {
    let mut b = DOMAIN.to_vec();
    b.extend(serde_json::to_vec(body)?);
    Ok(b)
}
impl FriendCard {
    #[cfg(test)]
    pub fn create(key: &Keypair, name: &str, contact: String) -> Result<Self> {
        Self::create_with_display(key, name, None, contact)
    }
    pub fn create_with_display(
        key: &Keypair,
        name: &str,
        display_name: Option<String>,
        contact: String,
    ) -> Result<Self> {
        validate_name(name)?;
        if let Some(n) = &display_name {
            validate_display_name(n)?;
        }
        let body = Body {
            version: if display_name.is_some() { 2 } else { 1 },
            owner: key.public().to_peer_id().to_string(),
            username: name.into(),
            display_name,
            contact,
        };
        let card = Self {
            signature: B64.encode(key.sign(&bytes(&body)?)?),
            public: B64.encode(key.public().encode_protobuf()),
            body,
        };
        ensure!(
            serde_json::to_vec(&card)?.len() <= MAX_FRIEND_CARD,
            "Friend card too large"
        );
        Ok(card)
    }
    pub fn verify(&self, peer: PeerId, expected_name: Option<&str>) -> Result<()> {
        ensure!(
            matches!(
                (self.body.version, self.body.display_name.is_some()),
                (1, false) | (2, true)
            ) && self.body.owner == peer.to_string(),
            "Friend card identity mismatch"
        );
        validate_name(&self.body.username)?;
        if let Some(n) = &self.body.display_name {
            validate_display_name(n)?;
        }
        ensure!(
            expected_name.is_none_or(|name| name == self.body.username),
            "Username does not match signed card"
        );
        let key = PublicKey::try_decode_protobuf(&B64.decode(&self.public)?)?;
        ensure!(
            key.to_peer_id() == peer
                && key.verify(&bytes(&self.body)?, &B64.decode(&self.signature)?),
            "Invalid friend-card signature"
        );
        Ok(())
    }
    pub fn name(&self) -> &str {
        &self.body.username
    }
    pub fn display_name(&self) -> Option<&str> {
        self.body.display_name.as_deref()
    }
    pub fn contact(&self) -> &str {
        &self.body.contact
    }
}
pub fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = fs::File::open(path)?;
    ensure!(file.metadata()?.is_file(), "Expected regular file");
    let mut bytes = Vec::new();
    file.take((limit + 1) as u64).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, "File exceeds limit");
    Ok(bytes)
}
pub fn atomic_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension(format!("tmp-{}", Uuid::new_v4()));
    let result = (|| -> Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::rename(&tmp, path).context("Commit private metadata")?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}
pub fn local_name(path: &Path) -> Result<String> {
    match read_bounded(path, 24) {
        Ok(v) => {
            let n = String::from_utf8(v)?;
            validate_name(&n)?;
            Ok(n)
        }
        Err(e)
            if e.downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
        {
            Ok("user".into())
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unicode_display_name_is_signed_and_v1_stays_compatible() {
        let key = Keypair::generate_ed25519();
        let peer = key.public().to_peer_id();
        let old = FriendCard::create(&key, "alice", "contact".into()).unwrap();
        let old_json = serde_json::to_string(&old).unwrap();
        assert!(!old_json.contains("display_name"));
        let old2: FriendCard = serde_json::from_str(&old_json).unwrap();
        old2.verify(peer, Some("alice")).unwrap();
        let mut new =
            FriendCard::create_with_display(&key, "alice", Some("张三".into()), "contact".into())
                .unwrap();
        new.verify(peer, Some("alice")).unwrap();
        assert_eq!(new.display_name(), Some("张三"));
        new.body.display_name = Some("李四".into());
        assert!(new.verify(peer, None).is_err());
        assert!(validate_display_name("张三").is_ok());
        assert!(validate_display_name(" ").is_err());
        assert!(validate_display_name("a\n").is_err());
        assert!(validate_display_name("a\u{202e}b").is_err());
        assert!(validate_display_name(&"a".repeat(33)).is_err());
    }
    #[test]
    fn signed_names_and_tamper() {
        let key = Keypair::generate_ed25519();
        let peer = key.public().to_peer_id();
        let mut card = FriendCard::create(&key, "alice", "descriptor".into()).unwrap();
        card.verify(peer, Some("alice")).unwrap();
        assert!(card.verify(peer, Some("bob")).is_err());
        assert!(card
            .verify(Keypair::generate_ed25519().public().to_peer_id(), None)
            .is_err());
        card.body.username = "bob".into();
        assert!(card.verify(peer, None).is_err());
        assert_eq!(expected_identity(&handle("alice", peer)).unwrap().1, peer);
        assert!(validate_name("Alice").is_err());
    }
}
