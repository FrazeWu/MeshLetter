//! Durable client-side ciphertext spool. Offers and file keys are retrieved
//! from the authenticated encrypted chat message/preview, not this journal.
use super::*;
use crate::{
    file_net::{Request as FileRequest, Response as FileResponse, Session},
    file_wire::{Cancellation, Completion, Offer, Ticket, CHUNK},
};
use std::sync::Mutex;
static FILE_WRITE: Mutex<()> = Mutex::new(());
const META_LIMIT: usize = 16384;
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Local {
    ticket: Ticket,
    message: Uuid,
    outgoing: bool,
    cancelled: bool,
    cancel_proof: Option<Cancellation>,
    replicas: BTreeMap<String, BTreeSet<usize>>,
    notified: BTreeSet<String>,
    proof: Option<Completion>,
}
impl Local {
    fn new(ticket: Ticket, message: Uuid, outgoing: bool) -> Self {
        Self {
            ticket,
            message,
            outgoing,
            cancelled: false,
            cancel_proof: None,
            replicas: BTreeMap::new(),
            notified: BTreeSet::new(),
            proof: None,
        }
    }
}
fn lock() -> Result<std::sync::MutexGuard<'static, ()>> {
    FILE_WRITE
        .lock()
        .map_err(|_| anyhow::anyhow!("File journal lock poisoned"))
}
impl Client {
    fn file_dir(&self, ticket: &Ticket) -> Result<PathBuf> {
        Ok(self
            .root
            .join("files")
            .join(format!("{}-{}", ticket.sender()?, ticket.id())))
    }
    fn read_local(&self, ticket: &Ticket) -> Result<Option<Local>> {
        let p = self.file_dir(ticket)?.join("meta.json");
        if !p.exists() {
            return Ok(None);
        }
        let local: Local = serde_json::from_slice(&social::read_bounded(&p, META_LIMIT)?)?;
        ensure!(local.ticket == *ticket, "Conflicting local file ticket");
        Ok(Some(local))
    }
    fn save_local(&self, l: &Local) -> Result<()> {
        let dir = self.file_dir(&l.ticket)?;
        if !dir.exists() {
            ensure!(
                fs::read_dir(self.root.join("files"))?.count() < 16,
                "Local file transfer limit (16) reached"
            );
            private_dir(&dir)?;
        }
        social::atomic_private(&dir.join("meta.json"), &serde_json::to_vec(l)?)
    }
    fn chunk_path(&self, ticket: &Ticket, index: usize) -> Result<PathBuf> {
        ensure!(index < ticket.total(), "Invalid file part index");
        Ok(self.file_dir(ticket)?.join(format!("{index}.bin")))
    }
    fn chunk(&self, ticket: &Ticket, index: usize) -> Result<Option<Vec<u8>>> {
        let p = self.chunk_path(ticket, index)?;
        if !p.exists() {
            return Ok(None);
        }
        let bytes = social::read_bounded(&p, CHUNK + 16)?;
        ticket.validate_chunk(index, &bytes)?;
        Ok(Some(bytes))
    }
    fn chunk_count(&self, ticket: &Ticket) -> Result<usize> {
        let mut count = 0;
        for i in 0..ticket.total() {
            if self.chunk(ticket, i)?.is_some() {
                count += 1;
            }
        }
        Ok(count)
    }
    fn all_chunks(&self, ticket: &Ticket) -> Result<Vec<Vec<u8>>> {
        (0..ticket.total())
            .map(|i| self.chunk(ticket, i)?.context("Missing file chunk"))
            .collect()
    }
    pub(super) fn lookup_file_offer(
        &self,
        peer: PeerId,
        id: Uuid,
    ) -> Result<Option<(Offer, bool)>> {
        let inbox = self.inbox()?;
        let (text, outgoing, packet) = if let Ok(p) = inbox.inbox_get(self.owner(), peer, id) {
            let secret = offline_crypto::load_secret(&self.root.join("encryption.key"))?;
            let text = p.open(&self.key, &secret, &self.scope, p.header().issued)?;
            (text, false, p)
        } else {
            let db = Store::open(&self.root.join("outbox.db"), self.owner(), "outbox")?;
            let Ok(p) = db.outbox_get(id) else {
                return Ok(None);
            };
            ensure!(
                p.header().recipient == peer.to_string(),
                "Wrong file conversation"
            );
            let Ok(preview) = db.outbox_preview(id) else {
                return Ok(None);
            };
            let text = offline_crypto::open_preview(&self.root.join("preview.key"), &p, &preview)?;
            (text, true, p)
        };
        let Some(offer) = Offer::parse(&text)? else {
            return Ok(None);
        };
        offer.verify(&self.scope, offer.ticket.issued())?;
        ensure!(
            offer.ticket.sender()?.to_string() == packet.header().sender
                && offer.ticket.recipient()?.to_string() == packet.header().recipient,
            "File offer identity mismatch"
        );
        Ok(Some((offer, outgoing)))
    }
    pub(crate) fn file_nodes(&self, addresses: &[String]) -> Result<Vec<String>> {
        ensure!(
            (1..=2).contains(&addresses.len()),
            "Configure one or two file spools"
        );
        let mut seen = BTreeSet::new();
        for address in addresses {
            let a: Multiaddr = address.parse()?;
            let peer = offline_crypto::peer(&a)?;
            ensure!(
                self.scope.permits(&a, false) && peer != self.owner() && seen.insert(peer),
                "Invalid/duplicate file spool"
            );
        }
        Ok(addresses.to_vec())
    }
    pub fn prepare_large_file(
        &self,
        peer: &str,
        name: &str,
        bytes: &[u8],
        nodes: Vec<String>,
    ) -> Result<String> {
        self.require_legacy_transport()?;
        let _guard = lock()?;
        let peer: PeerId = peer.parse()?;
        self.ensure_friend_allowed(peer, None)?;
        let contact = Contact::read(&self.contact_path(peer))?;
        let (offer, chunks) = Offer::create(
            &self.key,
            peer,
            name,
            bytes,
            self.file_nodes(&nodes)?,
            &self.scope,
        )?;
        let text = offer.encode()?;
        let packet = Packet::create(
            &self.key,
            contact,
            peer,
            &self.scope,
            &text,
            now_ms()?,
            MAX_TTL,
        )?;
        let preview = offline_crypto::seal_preview(&self.root.join("preview.key"), &packet, &text)?;
        let id = packet.header().id;
        let local = Local::new(offer.ticket.clone(), id, true);
        ensure!(!self.file_dir(&offer.ticket)?.exists(), "File ID collision");
        ensure!(
            fs::read_dir(self.root.join("files"))?.count() < 16,
            "Local file transfer limit reached"
        );
        let dir = self.file_dir(&offer.ticket)?;
        private_dir(&dir)?;
        for (i, bytes) in chunks.iter().enumerate() {
            social::atomic_private(&self.chunk_path(&offer.ticket, i)?, bytes)?;
        }
        self.save_local(&local)?;
        // The encrypted offer is queued only after its entire local spool exists.
        // An interrupted pre-offer preparation is inert and never uploaded.
        let mut db = Store::open(&self.root.join("outbox.db"), self.owner(), "outbox")?;
        db.outbox_insert_preview(&packet, Some(&preview))?;
        Ok(id.to_string())
    }
    pub fn accept_large_file(&self, peer: &str, message: &str, allowed: Vec<String>) -> Result<()> {
        let _guard = lock()?;
        let peer: PeerId = peer.parse()?;
        let message: Uuid = message.parse()?;
        let (offer, outgoing) = self
            .lookup_file_offer(peer, message)?
            .context("No independent file offer")?;
        ensure!(!outgoing, "Cannot accept own file");
        offer.verify(&self.scope, now_ms()?)?;
        self.ensure_friend_allowed(peer, Some(offer.ticket.issued()))?;
        ensure!(
            crate::friend_policy::authorized(
                &self.root.join("self.contact"),
                &self.scope,
                self.owner(),
                peer,
                offer.ticket.issued()
            )?,
            "Sender no longer authorized"
        );
        let allowed = self.file_nodes(&allowed)?;
        ensure!(
            offer.nodes.iter().any(|a| allowed.contains(a)),
            "No offer spool is explicitly configured"
        );
        if let Some(local) = self.read_local(&offer.ticket)? {
            ensure!(!local.cancelled, "File was cancelled");
            return Ok(());
        }
        self.save_local(&Local::new(offer.ticket, message, false))
    }
    pub fn cancel_large_file(&self, peer: &str, message: &str) -> Result<()> {
        let _guard = lock()?;
        let peer: PeerId = peer.parse()?;
        let id: Uuid = message.parse()?;
        let (offer, outgoing) = self
            .lookup_file_offer(peer, id)?
            .context("No independent file offer")?;
        let mut local = self
            .read_local(&offer.ticket)?
            .unwrap_or_else(|| Local::new(offer.ticket.clone(), id, outgoing));
        ensure!(local.proof.is_none(), "File already completed");
        local.cancelled = true;
        local.cancel_proof = Some(Cancellation::create(&self.key, &offer.ticket)?);
        local.notified.clear();
        self.save_local(&local)?;
        // Only owned encrypted temporary chunks, never exported files.
        for i in 0..offer.ticket.total() {
            let path = self.chunk_path(&offer.ticket, i)?;
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }
    pub(super) fn read_completed_file(
        &self,
        offer: &Offer,
        id: Uuid,
        outgoing: bool,
    ) -> Result<Vec<u8>> {
        let local = self
            .read_local(&offer.ticket)?
            .context("Accept the file and complete transfer first")?;
        ensure!(
            local.message == id
                && local.outgoing == outgoing
                && !local.cancelled
                && (outgoing || local.proof.is_some()),
            "File incomplete or cancelled"
        );
        offer.assemble(&self.all_chunks(&offer.ticket)?)
    }
    pub(super) fn file_message(
        &self,
        offer: &Offer,
        id: Uuid,
        outgoing: bool,
        timestamp: u64,
    ) -> Result<ChatMessage> {
        let peer = if outgoing {
            offer.ticket.recipient()?
        } else {
            offer.ticket.sender()?
        };
        ensure!(
            if outgoing {
                offer.ticket.sender()? == self.owner()
            } else {
                offer.ticket.recipient()? == self.owner()
            },
            "File offer not addressed to local identity"
        );
        offer.verify(&self.scope, offer.ticket.issued())?;
        let local = self.read_local(&offer.ticket)?;
        let total = offer.ticket.total();
        let mut done = 0;
        let state = if crate::friend_policy::denies(&self.root, peer, Some(offer.ticket.issued()))?
        {
            "file_revoked"
        } else if let Some(l) = local {
            ensure!(
                l.message == id && l.outgoing == outgoing,
                "File journal mismatch"
            );
            if l.cancelled {
                "file_cancelled"
            } else if let Some(proof) = l.proof {
                proof.verify(&offer.ticket)?;
                done = total;
                if outgoing {
                    "file_delivered"
                } else {
                    "file_received"
                }
            } else if offer.ticket.expires() <= now_ms()? {
                "file_expired"
            } else if outgoing {
                done = l.replicas.values().map(BTreeSet::len).max().unwrap_or(0);
                if done == total {
                    "file_waiting_accept"
                } else {
                    "file_uploading"
                }
            } else {
                done = self.chunk_count(&offer.ticket)?;
                "file_receiving"
            }
        } else if offer.ticket.expires() <= now_ms()? {
            "file_expired"
        } else {
            "file_offered"
        };
        Ok(ChatMessage {
            id: id.to_string(),
            outgoing,
            text: None,
            file_name: Some(offer.name.clone()),
            file_size: offer.ticket.size(),
            file_parts_done: done,
            file_parts_total: total,
            timestamp_ms: timestamp,
            state: state.into(),
            storage_receipts: 0,
            expected_replicas: offer.nodes.len(),
        })
    }
    fn update_local(
        &self,
        ticket: &Ticket,
        update: impl FnOnce(&mut Local) -> Result<()>,
    ) -> Result<()> {
        let _guard = lock()?;
        let mut l = self.read_local(ticket)?.context("Missing file state")?;
        update(&mut l)?;
        self.save_local(&l)
    }
    async fn file_step(&self, local: Local, allowed: &[String]) -> Result<()> {
        let ticket = local.ticket;
        let peer = if local.outgoing {
            ticket.recipient()?
        } else {
            ticket.sender()?
        };
        let (offer, outgoing) = self
            .lookup_file_offer(peer, local.message)?
            .context("No committed file offer")?;
        ensure!(
            offer.ticket == ticket && local.outgoing == outgoing,
            "File journal/offer mismatch"
        );
        if ticket.expires() <= now_ms()? {
            return Ok(());
        }
        let revoked = crate::friend_policy::denies(&self.root, peer, Some(ticket.issued()))?;
        if revoked && !local.cancelled && local.proof.is_none() {
            self.update_local(&ticket, |l| {
                l.cancelled = true;
                l.cancel_proof = Some(Cancellation::create(&self.key, &ticket)?);
                l.notified.clear();
                Ok(())
            })?;
        }
        if !local.outgoing && !revoked && !local.cancelled && local.proof.is_none() {
            ensure!(
                crate::friend_policy::authorized(
                    &self.root.join("self.contact"),
                    &self.scope,
                    self.owner(),
                    peer,
                    ticket.issued()
                )?,
                "Sender no longer authorized"
            );
        }
        // Two chunks per node/cycle. Chat sender uses its own task and socket.
        for address in offer.nodes.iter().filter(|a| allowed.contains(a)) {
            let attempt = async {
                let mut s =
                    Session::connect(self.key.clone(), &self.scope, address.parse()?).await?;
                let node = s.target.to_string();
                let mut l = self.read_local(&ticket)?.context("Missing file state")?;
                if l.cancelled {
                    if !l.notified.contains(&node) {
                        let proof = l
                            .cancel_proof
                            .clone()
                            .context("Missing signed cancellation")?;
                        if let FileResponse::Cancelled(remote) = s
                            .call(FileRequest::Cancel {
                                ticket: ticket.clone(),
                                proof,
                            })
                            .await?
                        {
                            remote.verify(&ticket)?;
                            self.update_local(&ticket, |l| {
                                l.notified.insert(node.clone());
                                Ok(())
                            })?;
                        }
                    }
                    return Ok::<_, anyhow::Error>(());
                }
                if let Some(proof) = l.proof.clone() {
                    if !outgoing && !l.notified.contains(&node) {
                        if let FileResponse::Completed(remote) = s
                            .call(FileRequest::Complete {
                                ticket: ticket.clone(),
                                proof,
                            })
                            .await?
                        {
                            remote.verify(&ticket)?;
                            self.update_local(&ticket, |l| {
                                l.notified.insert(node.clone());
                                Ok(())
                            })?;
                        }
                    }
                    return Ok(());
                }
                if outgoing {
                    match s
                        .call(FileRequest::Status {
                            ticket: ticket.clone(),
                        })
                        .await?
                    {
                        FileResponse::Completed(proof) => {
                            proof.verify(&ticket)?;
                            self.update_local(&ticket, |l| {
                                if !l.cancelled {
                                    l.proof = Some(proof);
                                }
                                Ok(())
                            })?;
                            return Ok(());
                        }
                        FileResponse::Cancelled(proof) => {
                            proof.verify(&ticket)?;
                            self.update_local(&ticket, |l| {
                                l.cancelled = true;
                                l.cancel_proof = Some(proof);
                                Ok(())
                            })?;
                            return Ok(());
                        }
                        _ => {}
                    }
                    let mut sent = 0;
                    for i in 0..ticket.total() {
                        l = self.read_local(&ticket)?.context("Missing file state")?;
                        if l.cancelled
                            || crate::friend_policy::denies(
                                &self.root,
                                peer,
                                Some(ticket.issued()),
                            )?
                        {
                            break;
                        }
                        if l.replicas.get(&node).is_some_and(|p| p.contains(&i)) {
                            continue;
                        }
                        let bytes = self
                            .chunk(&ticket, i)?
                            .context("Missing local file chunk")?;
                        match s
                            .call(FileRequest::Put {
                                ticket: ticket.clone(),
                                index: i,
                                bytes,
                            })
                            .await?
                        {
                            FileResponse::Stored(index) if index == i => {
                                self.update_local(&ticket, |l| {
                                    if !l.cancelled {
                                        l.replicas.entry(node.clone()).or_default().insert(i);
                                    }
                                    Ok(())
                                })?;
                            }
                            FileResponse::Completed(proof) => {
                                proof.verify(&ticket)?;
                                self.update_local(&ticket, |l| {
                                    if !l.cancelled {
                                        l.proof = Some(proof);
                                    }
                                    Ok(())
                                })?;
                                break;
                            }
                            FileResponse::Cancelled(proof) => {
                                proof.verify(&ticket)?;
                                self.update_local(&ticket, |l| {
                                    l.cancelled = true;
                                    l.cancel_proof = Some(proof);
                                    Ok(())
                                })?;
                                break;
                            }
                            _ => break,
                        }
                        sent += 1;
                        if sent >= 2 {
                            break;
                        }
                    }
                } else {
                    let mut downloaded = 0;
                    for i in 0..ticket.total() {
                        if self
                            .read_local(&ticket)?
                            .context("Missing file state")?
                            .cancelled
                            || crate::friend_policy::denies(
                                &self.root,
                                peer,
                                Some(ticket.issued()),
                            )?
                        {
                            break;
                        }
                        if self.chunk(&ticket, i)?.is_some() {
                            continue;
                        }
                        match s
                            .call(FileRequest::Get {
                                ticket: ticket.clone(),
                                index: i,
                            })
                            .await?
                        {
                            FileResponse::Chunk(bytes) => {
                                offer.open_chunk(i, &bytes)?;
                                let _guard = lock()?;
                                let _acl = crate::friend_policy::guard()?;
                                let l = self.read_local(&ticket)?.context("Missing file state")?;
                                if !l.cancelled
                                    && !crate::friend_policy::denies(
                                        &self.root,
                                        peer,
                                        Some(ticket.issued()),
                                    )?
                                {
                                    social::atomic_private(&self.chunk_path(&ticket, i)?, &bytes)?;
                                }
                            }
                            FileResponse::Cancelled(proof) => {
                                proof.verify(&ticket)?;
                                self.update_local(&ticket, |l| {
                                    l.cancelled = true;
                                    l.cancel_proof = Some(proof);
                                    Ok(())
                                })?;
                                break;
                            }
                            _ => break,
                        }
                        downloaded += 1;
                        if downloaded >= 2 {
                            break;
                        }
                    }
                    if self.chunk_count(&ticket)? == ticket.total() {
                        // Final proof is generated only after every verified
                        // ciphertext chunk is durably committed and hash matches.
                        let _guard = lock()?;
                        let _acl = crate::friend_policy::guard()?;
                        let mut l = self.read_local(&ticket)?.context("Missing file state")?;
                        if !l.cancelled
                            && !crate::friend_policy::denies(
                                &self.root,
                                peer,
                                Some(ticket.issued()),
                            )?
                        {
                            offer.assemble(&self.all_chunks(&ticket)?)?;
                            l.proof = Some(Completion::create(&self.key, &ticket)?);
                            self.save_local(&l)?;
                        }
                    }
                }
                Ok(())
            }
            .await;
            if let Err(e) = attempt {
                diag_eprintln!("FILE_STEP_RETRY {}", e);
            }
        }
        Ok(())
    }
    pub(crate) async fn file_cycle(&self, allowed: &[String]) -> Result<()> {
        let allowed = self.file_nodes(allowed)?;
        let mut work = Vec::new();
        for entry in fs::read_dir(self.root.join("files"))?.take(16) {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let path = entry.path().join("meta.json");
            if !path.exists() {
                continue;
            }
            let local: Local = serde_json::from_slice(&social::read_bounded(&path, META_LIMIT)?)?;
            if local.ticket.expires() <= now_ms()? {
                continue;
            }
            if local.outgoing && local.proof.is_some() {
                continue;
            }
            if (local.cancelled || local.proof.is_some()) && local.notified.len() >= allowed.len() {
                continue;
            }
            work.push(local);
        }
        // All 16 journals can be queued, at most two in progress per cycle.
        // Round-robin fairness via deterministic offset from current time.
        work.sort_by_key(|l| l.ticket.id());
        if !work.is_empty() {
            let n = work.len();
            work.rotate_left((now_ms()? / 1000) as usize % n);
        }
        for l in work.into_iter().take(2) {
            if let Err(e) = self.file_step(l, &allowed).await {
                diag_eprintln!("FILE_RETRY {e}");
            }
        }
        Ok(())
    }
}
