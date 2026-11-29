//! Durable state: encrypted packets only; mailbox acknowledgements are not delivery receipts.
use crate::{
    delivery_receipt::Receipt,
    offline_crypto::{Contact, Header, Packet},
    route_record::now_ms,
};
use anyhow::{ensure, Context, Result};
use libp2p::PeerId;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::{fs, path::Path, time::Duration};
use uuid::Uuid;

const MAX_RECIPIENT_ROWS: i64 = 200; // includes tombstones
const MAX_RECIPIENT_PENDING: i64 = 100;
const MAX_SENDER_PENDING: i64 = 50;
const MAX_RECIPIENT_BYTES: i64 = 1024 * 1024;
const MAX_GLOBAL_ROWS: i64 = 4096;
const MAX_GLOBAL_BYTES: i64 = 16 * 1024 * 1024;
const MAX_LOCAL_ROWS: i64 = 4096;
const MAX_LOCAL_BYTES: i64 = 32 * 1024 * 1024;
pub const PAGE: i64 = 8;

pub struct Store {
    conn: Connection,
}

fn ids(h: &Header) -> (&str, &str, String) {
    (&h.recipient, &h.sender, h.id.to_string())
}

impl Store {
    pub fn open(path: &Path, owner: PeerId, role: &str) -> Result<Self> {
        let mut options = fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        options.mode(0o600);
        let file = options
            .open(path)
            .context("Open DB in existing private directory")?;
        let meta = file.metadata()?;
        ensure!(meta.is_file(), "Database must be regular file");
        #[cfg(unix)]
        ensure!(
            meta.permissions().mode() & 0o077 == 0,
            "Database must be private (0600)"
        );
        drop(file);
        let mut conn = Connection::open(path)?;
        conn.busy_timeout(Duration::from_secs(3))?;
        conn.execute_batch(
            "PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;",
        )?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch("CREATE TABLE IF NOT EXISTS meta (singleton INTEGER PRIMARY KEY CHECK(singleton=1), owner TEXT NOT NULL, role TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS mailbox (
              recipient TEXT NOT NULL, sender TEXT NOT NULL, id TEXT NOT NULL, expires INTEGER NOT NULL,
              hash BLOB NOT NULL, packet BLOB,
              PRIMARY KEY(recipient,sender,id)
            );
            CREATE INDEX IF NOT EXISTS mailbox_expiry ON mailbox(expires);
            CREATE TABLE IF NOT EXISTS mailbox_policies (
              recipient TEXT PRIMARY KEY, issued INTEGER NOT NULL, contact BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS inbox (
              recipient TEXT NOT NULL, sender TEXT NOT NULL, id TEXT NOT NULL, packet BLOB NOT NULL,
              received INTEGER NOT NULL, PRIMARY KEY(recipient,sender,id)
            );
            CREATE TABLE IF NOT EXISTS outbox (
              id TEXT PRIMARY KEY, packet BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS replicas (
              id TEXT NOT NULL REFERENCES outbox(id) ON DELETE CASCADE, mailbox TEXT NOT NULL, stored INTEGER NOT NULL,
              PRIMARY KEY(id,mailbox)
            );
            CREATE TABLE IF NOT EXISTS mailbox_receipts (
              recipient TEXT NOT NULL, sender TEXT NOT NULL, id TEXT NOT NULL, proof BLOB NOT NULL,
              PRIMARY KEY(recipient,sender,id),
              FOREIGN KEY(recipient,sender,id) REFERENCES mailbox(recipient,sender,id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS delivery_receipts (
              id TEXT PRIMARY KEY REFERENCES outbox(id) ON DELETE CASCADE, proof BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS outbox_previews (
              id TEXT PRIMARY KEY REFERENCES outbox(id) ON DELETE CASCADE, sealed BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS outbox_file_parts (
              transfer TEXT NOT NULL, part INTEGER NOT NULL, id TEXT NOT NULL UNIQUE REFERENCES outbox(id) ON DELETE CASCADE,
              PRIMARY KEY(transfer,part)
            );
            CREATE TABLE IF NOT EXISTS inbox_file_parts (
              recipient TEXT NOT NULL, sender TEXT NOT NULL, transfer TEXT NOT NULL, part INTEGER NOT NULL, id TEXT NOT NULL,
              PRIMARY KEY(recipient,sender,transfer,part),
              UNIQUE(recipient,sender,id),
              FOREIGN KEY(recipient,sender,id) REFERENCES inbox(recipient,sender,id) ON DELETE CASCADE
            );")?;
        tx.execute(
            "INSERT OR IGNORE INTO meta VALUES(1,?1,?2)",
            params![owner.to_string(), role],
        )?;
        let bound: (String, String) =
            tx.query_row("SELECT owner,role FROM meta WHERE singleton=1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
        ensure!(
            bound == (owner.to_string(), role.to_string()),
            "Database belongs to a different identity or role"
        );
        tx.commit()?;
        Ok(Self { conn })
    }

    // Call only after verifying cryptographic authorization against the authenticated transport identity.
    pub fn put(&mut self, packet: &Packet, now: u64) -> Result<&'static str> {
        let h = packet.header();
        let (recipient, sender, id) = ids(h);
        ensure!(h.expires > now, "Message expired");
        let bytes = packet.bytes()?;
        let hash = Sha256::digest(&bytes).to_vec();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM mailbox WHERE expires<=?1", [now])?;
        let existing:Option<(Vec<u8>,bool)>=tx.query_row(
            "SELECT hash,packet IS NULL FROM mailbox WHERE recipient=?1 AND sender=?2 AND id=?3",
            params![recipient,sender,id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        if let Some((old, tombstone)) = existing {
            ensure!(old == hash, "Conflicting packet for same message ID");
            tx.commit()?;
            return Ok(if tombstone {
                "already-acked"
            } else {
                "duplicate"
            });
        }
        let (rows,pending,used):(i64,i64,i64)=tx.query_row(
            "SELECT count(*),count(packet),coalesce(sum(length(packet)),0) FROM mailbox WHERE recipient=?1",
            [recipient],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
        let sender_pending: i64 = tx.query_row(
            "SELECT count(packet) FROM mailbox WHERE recipient=?1 AND sender=?2",
            params![recipient, sender],
            |r| r.get(0),
        )?;
        let (global_rows, global_bytes): (i64, i64) = tx.query_row(
            "SELECT count(*),coalesce(sum(length(packet)),0) FROM mailbox",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let n = bytes.len() as i64;
        ensure!(
            rows < MAX_RECIPIENT_ROWS
                && pending < MAX_RECIPIENT_PENDING
                && sender_pending < MAX_SENDER_PENDING
                && used + n <= MAX_RECIPIENT_BYTES
                && global_rows < MAX_GLOBAL_ROWS
                && global_bytes + n <= MAX_GLOBAL_BYTES,
            "Mailbox quota exceeded"
        );
        tx.execute("INSERT INTO mailbox(recipient,sender,id,expires,hash,packet) VALUES(?1,?2,?3,?4,?5,?6)",
            params![recipient,sender,id,h.expires,hash,bytes])?;
        tx.commit()?;
        Ok("stored")
    }
    pub(crate) fn mailbox_policy(&self, recipient: PeerId) -> Result<Option<Contact>> {
        let body: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT contact FROM mailbox_policies WHERE recipient=?1",
                [recipient.to_string()],
                |r| r.get(0),
            )
            .optional()?;
        body.map(|b| Ok(serde_json::from_slice(&b)?)).transpose()
    }
    pub(crate) fn set_mailbox_policy(
        &mut self,
        recipient: PeerId,
        contact: &Contact,
    ) -> Result<()> {
        let body = serde_json::to_vec(contact)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let old: Option<(u64, Vec<u8>)> = tx
            .query_row(
                "SELECT issued,contact FROM mailbox_policies WHERE recipient=?1",
                [recipient.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((issued, old)) = old {
            ensure!(
                contact.issued() > issued || (contact.issued() == issued && body == old),
                "Stale or conflicting mailbox authorization"
            );
        }
        tx.execute("INSERT INTO mailbox_policies VALUES(?1,?2,?3) ON CONFLICT(recipient) DO UPDATE SET issued=excluded.issued,contact=excluded.contact",params![recipient.to_string(),contact.issued(),body])?;
        tx.commit()?;
        Ok(())
    }
    // Recipient-authenticated discard, distinct from a signed delivery receipt.
    // Retain the existing hash tombstone to prevent a retry resurrecting it.
    pub(crate) fn discard(
        &mut self,
        recipient: PeerId,
        sender: PeerId,
        id: Uuid,
        digest: &[u8],
        now: u64,
    ) -> Result<()> {
        ensure!(digest.len() == 32, "Invalid discard digest");
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM mailbox WHERE expires<=?1", [now])?;
        let n = tx.execute(
            "UPDATE mailbox SET packet=NULL WHERE recipient=?1 AND sender=?2 AND id=?3 AND hash=?4",
            params![
                recipient.to_string(),
                sender.to_string(),
                id.to_string(),
                digest
            ],
        )?;
        ensure!(n == 1, "Unknown discard");
        tx.commit()?;
        Ok(())
    }
    pub fn prune(&mut self, now: u64) -> Result<()> {
        self.conn
            .execute("DELETE FROM mailbox WHERE expires<=?1", [now])?;
        Ok(())
    }
    pub fn fetch(&mut self, recipient: PeerId, now: u64) -> Result<Vec<Packet>> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM mailbox WHERE expires<=?1", [now])?;
        let packets = {
            let mut stmt=tx.prepare("SELECT packet FROM mailbox WHERE recipient=?1 AND packet IS NOT NULL ORDER BY sender,id LIMIT ?2")?;
            let rows = stmt.query_map(params![recipient.to_string(), PAGE], |r| {
                r.get::<_, Vec<u8>>(0)
            })?;
            rows.map(|r| Packet::parse(&r?))
                .collect::<Result<Vec<_>>>()?
        };
        tx.commit()?;
        Ok(packets)
    }
    #[cfg(test)]
    pub fn acknowledge(
        &mut self,
        recipient: PeerId,
        sender: PeerId,
        id: Uuid,
        digest: &[u8],
        now: u64,
    ) -> Result<()> {
        ensure!(digest.len() == 32, "Invalid receipt digest");
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM mailbox WHERE expires<=?1", [now])?;
        let n = tx.execute(
            "UPDATE mailbox SET packet=NULL WHERE recipient=?1 AND sender=?2 AND id=?3 AND hash=?4",
            params![
                recipient.to_string(),
                sender.to_string(),
                id.to_string(),
                digest
            ],
        )?;
        ensure!(n == 1, "Unknown message or digest mismatch");
        tx.commit()?;
        Ok(())
    }
    pub(crate) fn acknowledge_proof(
        &mut self,
        recipient: PeerId,
        sender: PeerId,
        id: Uuid,
        digest: &[u8],
        proof: &Receipt,
        now: u64,
    ) -> Result<()> {
        proof.verify_claim(recipient, sender, id, digest)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM mailbox WHERE expires<=?1", [now])?;
        let n = tx.execute(
            "UPDATE mailbox SET packet=NULL WHERE recipient=?1 AND sender=?2 AND id=?3 AND hash=?4",
            params![
                recipient.to_string(),
                sender.to_string(),
                id.to_string(),
                digest
            ],
        )?;
        ensure!(n == 1, "Unknown message or digest mismatch");
        tx.execute("INSERT INTO mailbox_receipts VALUES(?1,?2,?3,?4) ON CONFLICT(recipient,sender,id) DO UPDATE SET proof=excluded.proof",
            params![recipient.to_string(),sender.to_string(),id.to_string(),proof.encode()?])?;
        tx.commit()?;
        Ok(())
    }
    pub(crate) fn mailbox_receipt(
        &mut self,
        recipient: PeerId,
        sender: PeerId,
        id: Uuid,
        digest: &[u8],
        now: u64,
    ) -> Result<Option<Receipt>> {
        self.prune(now)?;
        let bytes:Option<Vec<u8>>=self.conn.query_row(
            "SELECT r.proof FROM mailbox_receipts r JOIN mailbox m USING(recipient,sender,id) WHERE r.recipient=?1 AND r.sender=?2 AND r.id=?3 AND m.hash=?4",
            params![recipient.to_string(),sender.to_string(),id.to_string(),digest],|r|r.get(0)).optional()?;
        bytes.map(|b| Receipt::decode(&b)).transpose()
    }
    pub(crate) fn record_delivery(&mut self, packet: &Packet, proof: &Receipt) -> Result<()> {
        proof.verify(packet)?;
        let id = packet.header().id;
        ensure!(
            self.outbox_get(id)?.bytes()? == packet.bytes()?,
            "Outbox packet mismatch"
        );
        self.conn.execute(
            "INSERT OR IGNORE INTO delivery_receipts VALUES(?1,?2)",
            params![id.to_string(), proof.encode()?],
        )?;
        Ok(())
    }
    pub(crate) fn delivered(&self, packet: &Packet) -> Result<bool> {
        let bytes: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT proof FROM delivery_receipts WHERE id=?1",
                [packet.header().id.to_string()],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(bytes) = bytes {
            Receipt::decode(&bytes)?.verify(packet)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
    pub(crate) fn outstanding_ids(&self) -> Result<Vec<Uuid>> {
        let mut stmt=self.conn.prepare("SELECT o.id FROM outbox o LEFT JOIN delivery_receipts d ON o.id=d.id WHERE d.id IS NULL ORDER BY o.rowid LIMIT 4096")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        rows.map(|r| Ok(Uuid::parse_str(&r?)?)).collect()
    }
    pub(crate) fn replica_count(&self, id: Uuid) -> Result<usize> {
        Ok(self.conn.query_row(
            "SELECT count(*) FROM replicas WHERE id=?1",
            [id.to_string()],
            |r| r.get::<_, i64>(0),
        )? as usize)
    }
    #[cfg(test)]
    pub fn inbox_insert(&mut self, packet: &Packet, now: u64) -> Result<bool> {
        self.inbox_insert_part(packet, now, None)
    }
    pub(crate) fn inbox_insert_part(
        &mut self,
        packet: &Packet,
        now: u64,
        part: Option<(Uuid, usize)>,
    ) -> Result<bool> {
        let h = packet.header();
        let (recipient, sender, id) = ids(h);
        let bytes = packet.bytes()?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<Vec<u8>> = tx
            .query_row(
                "SELECT packet FROM inbox WHERE recipient=?1 AND sender=?2 AND id=?3",
                params![recipient, sender, id],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(old) = existing {
            ensure!(old == bytes, "Conflicting inbox message");
            tx.commit()?;
            return Ok(false);
        }
        let (rows, used): (i64, i64) = tx.query_row(
            "SELECT count(*),coalesce(sum(length(packet)),0) FROM inbox",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        ensure!(
            rows < MAX_LOCAL_ROWS && used + bytes.len() as i64 <= MAX_LOCAL_BYTES,
            "Inbox quota exceeded"
        );
        tx.execute(
            "INSERT INTO inbox VALUES(?1,?2,?3,?4,?5)",
            params![recipient, sender, id, bytes, now],
        )?;
        if let Some((transfer, index)) = part {
            ensure!(index < 32, "Invalid file part index");
            tx.execute(
                "INSERT INTO inbox_file_parts VALUES(?1,?2,?3,?4,?5)",
                params![recipient, sender, transfer.to_string(), index as i64, id],
            )?;
        }
        tx.commit()?;
        Ok(true)
    }
    pub fn inbox_get(&self, recipient: PeerId, sender: PeerId, id: Uuid) -> Result<Packet> {
        let bytes: Vec<u8> = self.conn.query_row(
            "SELECT packet FROM inbox WHERE recipient=?1 AND sender=?2 AND id=?3",
            params![recipient.to_string(), sender.to_string(), id.to_string()],
            |r| r.get(0),
        )?;
        Packet::parse(&bytes)
    }
    pub fn outbox_insert(&mut self, packet: &Packet) -> Result<()> {
        self.outbox_insert_preview(packet, None)
    }
    pub(crate) fn outbox_insert_preview(
        &mut self,
        packet: &Packet,
        preview: Option<&[u8]>,
    ) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let bytes = packet.bytes()?;
        let (rows, used): (i64, i64) = tx.query_row(
            "SELECT count(*),coalesce(sum(length(packet)),0) FROM outbox",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        ensure!(
            rows < MAX_LOCAL_ROWS && used + bytes.len() as i64 <= MAX_LOCAL_BYTES,
            "Outbox quota exceeded"
        );
        tx.execute(
            "INSERT INTO outbox VALUES(?1,?2)",
            params![packet.header().id.to_string(), bytes],
        )?;
        if let Some(preview) = preview {
            ensure!(preview.len() <= 8192, "Local preview too large");
            tx.execute(
                "INSERT INTO outbox_previews VALUES(?1,?2)",
                params![packet.header().id.to_string(), preview],
            )?;
        }
        tx.commit()?;
        Ok(())
    }
    /// The operation index and the immutable outgoing packet are committed
    /// together. Retries compare the decrypted local preview, not a public
    /// hash of message text. No deduplication window or expiry is implied.
    pub(crate) fn enqueue_device_text(
        &mut self,
        device: PeerId,
        operation: Uuid,
        recipient: PeerId,
        text: &str,
        preview_path: &Path,
        create: impl FnOnce() -> Result<(Packet, Vec<u8>)>,
    ) -> Result<(Uuid, bool)> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS outbox_device_ops (
          device TEXT NOT NULL, operation TEXT NOT NULL,
          id TEXT NOT NULL UNIQUE REFERENCES outbox(id) ON DELETE RESTRICT,
          PRIMARY KEY(device,operation));",
        )?;
        let previous:Option<(String,Vec<u8>,Vec<u8>)>=tx.query_row(
            "SELECT d.id,o.packet,p.sealed FROM outbox_device_ops d JOIN outbox o ON o.id=d.id JOIN outbox_previews p ON p.id=d.id WHERE d.device=?1 AND d.operation=?2",
            params![device.to_string(),operation.to_string()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
        if let Some((id, bytes, preview)) = previous {
            let packet = Packet::parse(&bytes)?;
            ensure!(
                packet.header().id.to_string() == id
                    && packet.header().recipient == recipient.to_string()
                    && crate::offline_crypto::open_preview(preview_path, &packet, &preview)?
                        == text,
                "Device operation already used with different content"
            );
            tx.commit()?;
            return Ok((id.parse()?, true));
        }
        let (packet, preview) = create()?;
        let bytes = packet.bytes()?;
        let (rows, used): (i64, i64) = tx.query_row(
            "SELECT count(*),coalesce(sum(length(packet)),0) FROM outbox",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        ensure!(
            rows < MAX_LOCAL_ROWS && used + bytes.len() as i64 <= MAX_LOCAL_BYTES,
            "Outbox quota exceeded"
        );
        ensure!(
            preview.len() <= 8192 && packet.header().recipient == recipient.to_string(),
            "Invalid device packet"
        );
        let id = packet.header().id;
        tx.execute(
            "INSERT INTO outbox VALUES(?1,?2)",
            params![id.to_string(), bytes],
        )?;
        tx.execute(
            "INSERT INTO outbox_previews VALUES(?1,?2)",
            params![id.to_string(), preview],
        )?;
        tx.execute(
            "INSERT INTO outbox_device_ops VALUES(?1,?2,?3)",
            params![device.to_string(), operation.to_string(), id.to_string()],
        )?;
        tx.commit()?;
        Ok((id, false))
    }
    // Entire file is committed in one transaction: never expose a partially
    // prepared batch to the sender worker. Only encrypted packets/previews.
    pub(crate) fn outbox_insert_file(
        &mut self,
        transfer: Uuid,
        items: &[(Packet, Vec<u8>)],
    ) -> Result<()> {
        ensure!((2..=32).contains(&items.len()), "Invalid file part count");
        let prepared = items
            .iter()
            .map(|(packet, preview)| {
                ensure!(preview.len() <= 8192, "Local preview too large");
                Ok((packet.header().id, packet.bytes()?, preview))
            })
            .collect::<Result<Vec<_>>>()?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (rows, used): (i64, i64) = tx.query_row(
            "SELECT count(*),coalesce(sum(length(packet)),0) FROM outbox",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let n = prepared
            .iter()
            .map(|(_, bytes, _)| bytes.len() as i64)
            .sum::<i64>();
        ensure!(
            rows + prepared.len() as i64 <= MAX_LOCAL_ROWS && used + n <= MAX_LOCAL_BYTES,
            "Outbox quota exceeded"
        );
        for (i, (id, bytes, preview)) in prepared.iter().enumerate() {
            let id = id.to_string();
            tx.execute("INSERT INTO outbox VALUES(?1,?2)", params![id, bytes])?;
            tx.execute(
                "INSERT INTO outbox_previews VALUES(?1,?2)",
                params![id, preview],
            )?;
            tx.execute(
                "INSERT INTO outbox_file_parts VALUES(?1,?2,?3)",
                params![transfer.to_string(), i as i64, id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }
    pub(crate) fn outgoing_file(&self, transfer: Uuid) -> Result<Vec<(Packet, Vec<u8>)>> {
        let mut stmt=self.conn.prepare("SELECT o.packet,p.sealed FROM outbox_file_parts f JOIN outbox o ON o.id=f.id JOIN outbox_previews p ON p.id=f.id WHERE f.transfer=?1 ORDER BY f.part LIMIT 33")?;
        let rows = stmt.query_map([transfer.to_string()], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?;
        rows.map(|r| {
            let (bytes, preview) = r?;
            Ok((Packet::parse(&bytes)?, preview))
        })
        .collect()
    }
    pub(crate) fn incoming_file(
        &self,
        owner: PeerId,
        sender: PeerId,
        transfer: Uuid,
    ) -> Result<Vec<Packet>> {
        let mut stmt=self.conn.prepare("SELECT i.packet FROM inbox_file_parts f JOIN inbox i USING(recipient,sender,id) WHERE f.recipient=?1 AND f.sender=?2 AND f.transfer=?3 ORDER BY f.part LIMIT 33")?;
        let rows = stmt.query_map(
            params![owner.to_string(), sender.to_string(), transfer.to_string()],
            |r| r.get::<_, Vec<u8>>(0),
        )?;
        rows.map(|r| Packet::parse(&r?)).collect()
    }
    pub(crate) fn outbox_preview(&self, id: Uuid) -> Result<Vec<u8>> {
        Ok(self.conn.query_row(
            "SELECT sealed FROM outbox_previews WHERE id=?1",
            [id.to_string()],
            |r| r.get(0),
        )?)
    }
    pub fn outbox_get(&self, id: Uuid) -> Result<Packet> {
        let bytes: Vec<u8> = self.conn.query_row(
            "SELECT packet FROM outbox WHERE id=?1",
            [id.to_string()],
            |r| r.get(0),
        )?;
        Packet::parse(&bytes)
    }
    pub(crate) fn previews_for(
        &self,
        recipient: PeerId,
        limit: usize,
    ) -> Result<Vec<(Packet, Option<Vec<u8>>)>> {
        let mut stmt=self.conn.prepare("SELECT o.packet,p.sealed FROM outbox o LEFT JOIN outbox_previews p ON p.id=o.id ORDER BY o.rowid DESC LIMIT 4096")?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Option<Vec<u8>>>(1)?))
        })?;
        let mut result = Vec::new();
        for row in rows {
            let (bytes, preview) = row?;
            let packet = Packet::parse(&bytes)?;
            if packet.header().recipient == recipient.to_string() {
                result.push((packet, preview));
                if result.len() >= limit {
                    break;
                }
            }
        }
        Ok(result)
    }
    pub(crate) fn incoming_for(&self, sender: PeerId, limit: usize) -> Result<Vec<Packet>> {
        let mut stmt = self.conn.prepare(
            "SELECT packet FROM inbox WHERE sender=?1 ORDER BY received DESC,id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![sender.to_string(), limit as i64], |r| {
            r.get::<_, Vec<u8>>(0)
        })?;
        rows.map(|r| Packet::parse(&r?)).collect()
    }
    pub(crate) fn incoming_peers(&self) -> Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT DISTINCT sender FROM inbox ORDER BY sender LIMIT 128")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }
    pub fn stored(&self, id: Uuid, mailbox: PeerId) -> Result<bool> {
        Ok(self
            .conn
            .query_row(
                "SELECT 1 FROM replicas WHERE id=?1 AND mailbox=?2",
                params![id.to_string(), mailbox.to_string()],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .is_some())
    }
    pub fn record_stored(&mut self, id: Uuid, mailbox: PeerId) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT OR IGNORE INTO replicas VALUES(?1,?2,?3)",
            params![id.to_string(), mailbox.to_string(), now_ms()?],
        )?;
        tx.commit()?;
        Ok(())
    }
}

pub fn digest(packet: &Packet) -> Result<Vec<u8>> {
    Ok(Sha256::digest(packet.bytes()?).to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{discovery::LabScope, offline_crypto::Contact};
    use libp2p::identity::Keypair;
    #[test]
    fn persists_and_deduplicates_after_restart() {
        let dir = std::env::temp_dir().join(format!("p2pchat-db-{}", Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let alice = Keypair::generate_ed25519();
        let bob = Keypair::generate_ed25519();
        let recipient = bob.public().to_peer_id();
        let sender = alice.public().to_peer_id();
        let mailbox = Keypair::generate_ed25519().public().to_peer_id();
        let scope = LabScope::new(vec![]).unwrap();
        let secret = crate::offline_crypto::create_or_load_secret(&dir.join("enc.key")).unwrap();
        let now = now_ms().unwrap();
        let contact = Contact::create(
            &bob,
            &secret,
            vec![format!("/ip4/127.0.0.1/tcp/2222/p2p/{mailbox}")
                .parse()
                .unwrap()],
            vec![sender],
            &scope,
            now,
            60_000,
        )
        .unwrap();
        let p = Packet::create(
            &alice,
            contact,
            recipient,
            &scope,
            "store-secret",
            now,
            30_000,
        )
        .unwrap();
        let path = dir.join("mail.db");
        {
            let mut db = Store::open(&path, mailbox, "mailbox").unwrap();
            assert_eq!(db.put(&p, now).unwrap(), "stored");
            assert_eq!(db.put(&p, now).unwrap(), "duplicate");
            let mut raw: serde_json::Value = serde_json::from_slice(&p.bytes().unwrap()).unwrap();
            raw["body"]["ciphertext"] = serde_json::Value::String("different-bytes".into());
            let conflicting = Packet::parse(&serde_json::to_vec(&raw).unwrap()).unwrap();
            assert!(db.put(&conflicting, now).is_err());
        }
        let mut db = Store::open(&path, mailbox, "mailbox").unwrap();
        assert_eq!(db.fetch(recipient, now).unwrap().len(), 1);
        assert!(db.fetch(sender, now).unwrap().is_empty());
        assert!(db
            .acknowledge(recipient, sender, p.header().id, &[0; 32], now)
            .is_err());
        db.acknowledge(recipient, sender, p.header().id, &digest(&p).unwrap(), now)
            .unwrap();
        assert!(db.fetch(recipient, now).unwrap().is_empty());
        drop(db);
        let mut db = Store::open(&path, mailbox, "mailbox").unwrap();
        assert_eq!(db.put(&p, now).unwrap(), "already-acked");
        assert!(db.fetch(recipient, now + 30_000).unwrap().is_empty());
        assert!(db.put(&p, now + 30_000).is_err());
        assert!(Store::open(&path, recipient, "mailbox").is_err());
        for i in 0..50 {
            let packet = Packet::create(
                &alice,
                p.contact.clone(),
                recipient,
                &scope,
                &format!("quota-{i}"),
                now,
                30_000,
            )
            .unwrap();
            assert_eq!(db.put(&packet, now).unwrap(), "stored");
        }
        let excess = Packet::create(
            &alice,
            p.contact.clone(),
            recipient,
            &scope,
            "excess",
            now,
            30_000,
        )
        .unwrap();
        assert!(db.put(&excess, now).is_err());
        db.prune(now + 30_000).unwrap();
        assert!(db.fetch(recipient, now + 30_000).unwrap().is_empty());
        let mut inbox = Store::open(&dir.join("inbox.db"), recipient, "inbox").unwrap();
        assert!(inbox.inbox_insert(&p, now).unwrap());
        assert!(!inbox.inbox_insert(&p, now).unwrap());
        assert_eq!(
            inbox
                .inbox_get(recipient, sender, p.header().id)
                .unwrap()
                .bytes()
                .unwrap(),
            p.bytes().unwrap()
        );
        drop(inbox);
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }
}
