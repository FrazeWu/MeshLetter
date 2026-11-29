//! Shared typed delivery facade. Experimental, scoped and not production E2EE.
use crate::{
    discovery::{self, LabScope},
    identity,
    offline_crypto::{Contact, Packet, MAX_TTL},
    offline_net,
    offline_store::Store,
    relay_net,
    route_record::now_ms,
};
use anyhow::{ensure, Result};
use libp2p::{identity::Keypair, Multiaddr, PeerId};
use serde::{Deserialize, Serialize};
use std::{
    net::Ipv4Addr,
    path::{Path, PathBuf},
    time::Duration,
};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryState {
    Pending,
    PartialStorage,
    StoredAwaitingReceipt,
    Delivered,
    Expired,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DeliveryStatus {
    pub id: Uuid,
    pub state: DeliveryState,
    pub storage_receipts: usize,
    pub expected_replicas: usize,
}

pub struct DeliveryEngine {
    key: Keypair,
    db: PathBuf,
    ips: Vec<Ipv4Addr>,
}

impl DeliveryEngine {
    pub fn open(identity_path: &Path, outbox: PathBuf, ips: Vec<Ipv4Addr>) -> Result<Self> {
        Self::from_key(identity::load_or_create(identity_path)?, outbox, ips)
    }
    pub(crate) fn from_key(key: Keypair, db: PathBuf, ips: Vec<Ipv4Addr>) -> Result<Self> {
        LabScope::new(ips.clone())?;
        Store::open(&db, key.public().to_peer_id(), "outbox")?;
        Ok(Self { key, db, ips })
    }
    pub fn peer_id(&self) -> String {
        self.key.public().to_peer_id().to_string()
    }
    pub fn prepare(
        &self,
        recipient: &str,
        contact_path: &Path,
        text: &str,
        ttl_seconds: u64,
    ) -> Result<Uuid> {
        ensure!(
            (1..=MAX_TTL / 1000).contains(&ttl_seconds),
            "Invalid message TTL"
        );
        let scope = LabScope::new(self.ips.clone())?;
        let packet = Packet::create(
            &self.key,
            Contact::read(contact_path)?,
            recipient.parse()?,
            &scope,
            text,
            now_ms()?,
            ttl_seconds * 1000,
        )?;
        let mut db = Store::open(&self.db, self.key.public().to_peer_id(), "outbox")?;
        db.outbox_insert(&packet)?;
        Ok(packet.header().id)
    }
    fn packet(&self, id: Uuid) -> Result<Packet> {
        Store::open(&self.db, self.key.public().to_peer_id(), "outbox")?.outbox_get(id)
    }
    pub fn status(&self, id: Uuid) -> Result<DeliveryStatus> {
        let db = Store::open(&self.db, self.key.public().to_peer_id(), "outbox")?;
        let packet = db.outbox_get(id)?;
        let delivered = db.delivered(&packet)?;
        let receipts = db.replica_count(id)?;
        // Verify using original creation time for historical descriptor metadata.
        let scope = LabScope::new(self.ips.clone())?;
        let contact = packet.verify(
            packet.header().recipient.parse()?,
            &scope,
            packet.header().issued,
        )?;
        let total = contact.mailboxes.len();
        let state = if delivered {
            DeliveryState::Delivered
        } else if packet.header().expires <= now_ms()? {
            DeliveryState::Expired
        } else if receipts == total {
            DeliveryState::StoredAwaitingReceipt
        } else if receipts > 0 {
            DeliveryState::PartialStorage
        } else {
            DeliveryState::Pending
        };
        Ok(DeliveryStatus {
            id,
            state,
            storage_receipts: receipts,
            expected_replicas: total,
        })
    }
    pub async fn refresh_status(&self, id: Uuid) -> Result<DeliveryStatus> {
        let s = self.status(id)?;
        if s.storage_receipts > 0
            && !matches!(s.state, DeliveryState::Delivered | DeliveryState::Expired)
        {
            let _ = offline_net::query_delivery(self.key.clone(), self.ips.clone(), &self.db, id)
                .await?;
        }
        self.status(id)
    }
    // Recover a bounded set of outstanding message IDs from the durable
    // outbox after restart. Expired messages are not retried.
    pub fn outstanding(&self, limit: usize) -> Result<Vec<DeliveryStatus>> {
        ensure!((1..=100).contains(&limit), "Limit must be 1..=100");
        let db = Store::open(&self.db, self.key.public().to_peer_id(), "outbox")?;
        let mut result = Vec::new();
        for id in db.outstanding_ids()? {
            let status = self.status(id)?;
            if !matches!(
                status.state,
                DeliveryState::Delivered | DeliveryState::Expired
            ) {
                result.push(status);
                if result.len() == limit {
                    break;
                }
            }
        }
        Ok(result)
    }
    pub async fn dispatch(
        &self,
        id: Uuid,
        bootstrap: Vec<String>,
        attempts: u8,
    ) -> Result<DeliveryStatus> {
        ensure!((1..=5).contains(&attempts), "Attempts must be 1..=5");
        let bootstrap = bootstrap
            .iter()
            .map(|a| a.parse())
            .collect::<Result<Vec<Multiaddr>, _>>()?;
        let scope = LabScope::new(self.ips.clone())?;
        let packet = self.packet(id)?;
        let target: PeerId = packet.header().recipient.parse()?;
        if !bootstrap.is_empty() {
            discovery::validate_bootstraps(&scope, self.key.public().to_peer_id(), &bootstrap)?;
        }
        for attempt in 0..attempts {
            let state = self.refresh_status(id).await?;
            if matches!(
                state.state,
                DeliveryState::Delivered
                    | DeliveryState::Expired
                    | DeliveryState::StoredAwaitingReceipt
            ) {
                return Ok(state);
            }
            if !bootstrap.is_empty() {
                let online = async {
                    let routes = discovery::lookup_routes(
                        self.key.clone(),
                        target,
                        bootstrap.clone(),
                        self.ips.clone(),
                    )
                    .await?;
                    relay_net::send_packet(self.key.clone(), &scope, &packet, routes).await
                }
                .await;
                match online {
                    Ok((proof, path)) => {
                        let mut db =
                            Store::open(&self.db, self.key.public().to_peer_id(), "outbox")?;
                        db.record_delivery(&packet, &proof)?;
                        diag_println!("RECIPIENT_COMMITTED id={id} path={path}");
                        return self.status(id);
                    }
                    Err(e) => diag_eprintln!("ONLINE_UNAVAILABLE id={id}: {e:#}"),
                }
            }
            // All routes use the identical durable signed packet.
            if let Err(e) =
                offline_net::push(self.key.clone(), self.ips.clone(), &self.db, id).await
            {
                diag_eprintln!("OFFLINE_REPLICATION_PENDING id={id}: {e:#}");
            }
            let state = self.status(id)?;
            if matches!(
                state.state,
                DeliveryState::StoredAwaitingReceipt
                    | DeliveryState::Delivered
                    | DeliveryState::Expired
            ) {
                return Ok(state);
            }
            if attempt + 1 < attempts {
                let delay = 1u64 << attempt;
                diag_println!("RETRY id={id} delay_seconds={delay}");
                tokio::time::sleep(Duration::from_secs(delay)).await;
            }
        }
        self.status(id)
    }
}
