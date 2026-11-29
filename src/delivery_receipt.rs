//! Recipient-signed durable delivery proof. No read-receipt semantics.
use crate::{offline_crypto::Packet, offline_store};
use anyhow::{ensure, Result};
use libp2p::{
    identity::{Keypair, PublicKey},
    PeerId,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    version: u8,
    recipient: String,
    sender: String,
    id: Uuid,
    digest: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Receipt {
    claim: Claim,
    public: Vec<u8>,
    signature: Vec<u8>,
}
fn bytes(claim: &Claim) -> Result<Vec<u8>> {
    let mut bytes = b"p2pchat/durable-delivery/v1\0".to_vec();
    bytes.extend(serde_json::to_vec(claim)?);
    Ok(bytes)
}
impl Receipt {
    // Call only after the recipient's authenticated inbox commit.
    pub(crate) fn create(key: &Keypair, packet: &Packet) -> Result<Self> {
        let h = packet.header();
        let owner = key.public().to_peer_id();
        ensure!(
            h.recipient.parse::<PeerId>()? == owner,
            "Receipt recipient mismatch"
        );
        let claim = Claim {
            version: 1,
            recipient: owner.to_string(),
            sender: h.sender.clone(),
            id: h.id,
            digest: offline_store::digest(packet)?,
        };
        Ok(Self {
            signature: key.sign(&bytes(&claim)?)?,
            public: key.public().encode_protobuf(),
            claim,
        })
    }
    pub(crate) fn verify_claim(
        &self,
        recipient: PeerId,
        sender: PeerId,
        id: Uuid,
        digest: &[u8],
    ) -> Result<()> {
        ensure!(
            self.claim.version == 1
                && self.claim.recipient == recipient.to_string()
                && self.claim.sender == sender.to_string()
                && self.claim.id == id
                && digest.len() == 32
                && self.claim.digest == digest
                && self.public.len() <= 128
                && self.signature.len() <= 128,
            "Receipt claim mismatch"
        );
        let public = PublicKey::try_decode_protobuf(&self.public)?;
        ensure!(
            public.to_peer_id() == recipient
                && public.verify(&bytes(&self.claim)?, &self.signature),
            "Invalid recipient signature"
        );
        Ok(())
    }
    pub(crate) fn verify(&self, packet: &Packet) -> Result<()> {
        let h = packet.header();
        self.verify_claim(
            h.recipient.parse()?,
            h.sender.parse()?,
            h.id,
            &offline_store::digest(packet)?,
        )
    }
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(self)?)
    }
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() <= 2048, "Receipt too large");
        Ok(serde_json::from_slice(bytes)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn claim_binds_sender_recipient_id_and_digest() {
        let bob = Keypair::generate_ed25519();
        let alice = Keypair::generate_ed25519().public().to_peer_id();
        let recipient = bob.public().to_peer_id();
        let id = Uuid::new_v4();
        let digest = vec![5; 32];
        let claim = Claim {
            version: 1,
            recipient: recipient.to_string(),
            sender: alice.to_string(),
            id,
            digest: digest.clone(),
        };
        let mut proof = Receipt {
            signature: bob.sign(&bytes(&claim).unwrap()).unwrap(),
            public: bob.public().encode_protobuf(),
            claim,
        };
        assert!(proof.verify_claim(recipient, alice, id, &digest).is_ok());
        assert!(proof
            .verify_claim(recipient, alice, Uuid::new_v4(), &digest)
            .is_err());
        assert!(proof.verify_claim(recipient, alice, id, &[6; 32]).is_err());
        proof.signature[0] ^= 1;
        assert!(proof.verify_claim(recipient, alice, id, &digest).is_err());
    }
}
