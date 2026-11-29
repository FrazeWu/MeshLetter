//! First reusable local client API. No account service; scoped lab only.
pub use crate::friend_request::RequestInfo;
#[path = "file_transfer.rs"]
mod file_transfer;
use crate::{
    attachment,
    delivery::{DeliveryEngine, DeliveryState, DeliveryStatus},
    discovery::LabScope,
    friend_policy,
    friend_request::{Decision, Record, Request, MAX_REQUEST},
    identity,
    offline_crypto::{self, Contact, Packet, MAX_CONTACT, MAX_TTL},
    offline_net,
    offline_store::Store,
    relay_net,
    route_record::now_ms,
    social::{self, FriendCard, MAX_FRIEND_CARD},
    social_net::{
        self, Request as SocialRequest, Response as SocialResponse, Session as SocialSession,
    },
    social_wire::{Control, Envelope, Profile, MAX_EVENT},
};
use anyhow::{ensure, Context, Result};
use libp2p::{identity::Keypair, Multiaddr, PeerId};
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::Mutex,
};
use uuid::Uuid;
static FRIEND_WRITE: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug)]
pub struct Conversation {
    pub peer: String,
    pub username: Option<String>,
    pub display_name: Option<String>,
    pub can_send: bool,
}
#[derive(Clone, Debug)]
pub struct ChatMessage {
    pub id: String,
    pub outgoing: bool,
    pub text: Option<String>,
    pub file_name: Option<String>,
    pub file_size: usize,
    pub file_parts_done: usize,
    pub file_parts_total: usize,
    pub timestamp_ms: u64,
    pub state: String,
    pub storage_receipts: usize,
    pub expected_replicas: usize,
}
#[derive(Clone, Debug)]
pub struct UserSearch {
    pub handle: String,
    pub peer: String,
    pub username: String,
    pub display_name: Option<String>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SocialQueue {
    id: Uuid,
    decision: bool,
    target: String,
    expires: u64,
    control: Control,
    envelope: Option<Envelope>,
    stored: BTreeSet<String>,
}
#[derive(Clone)]
pub struct Client {
    root: PathBuf,
    ips: Vec<Ipv4Addr>,
    scope: LabScope,
    key: Keypair,
}
fn private_dir(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    builder.mode(0o700);
    builder.create(path)?;
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_dir() && !metadata.file_type().is_symlink(),
        "Client directory must be a real directory"
    );
    #[cfg(unix)]
    ensure!(
        metadata.permissions().mode() & 0o077 == 0,
        "Client directory must be private (0700)"
    );
    Ok(())
}
fn replace_contact(contact: &Contact, path: &Path) -> Result<()> {
    let temp = path.with_extension(format!("tmp-{}", Uuid::new_v4()));
    contact.write(&temp)?;
    if let Err(e) = fs::rename(&temp, path) {
        let _ = fs::remove_file(temp);
        return Err(e.into());
    }
    Ok(())
}
impl Client {
    pub fn open(root: PathBuf, ips: Vec<String>) -> Result<Self> {
        // A deleted/missing identity in an existing profile must never silently
        // generate a replacement and bind the old history to a new identity.
        ensure!(
            !crate::device::is_device_profile(&root),
            "This is a separate device pairing profile; multi-device chat transport is not enabled"
        );
        let info = crate::vault::info(&root)?;
        ensure!(
            info.state != "locked",
            "Profile is locked; unlock the local key vault"
        );
        let ips = ips
            .iter()
            .map(|s| s.parse())
            .collect::<Result<Vec<Ipv4Addr>, _>>()?;
        let scope = LabScope::new(ips.clone())?;
        private_dir(&root)?;
        private_dir(&root.join("contacts"))?;
        private_dir(&root.join("friend-cards"))?;
        private_dir(&root.join("friend-requests"))?;
        private_dir(&root.join("social-queue"))?;
        private_dir(&root.join("friend-policy"))?;
        private_dir(&root.join("revoked-contacts"))?;
        private_dir(&root.join("files"))?;
        let key = identity::load_or_create(&root.join("identity.key"))?;
        let client = Self {
            root,
            ips,
            scope,
            key,
        };
        client.engine()?;
        client.inbox()?;
        Ok(client)
    }
    fn owner(&self) -> PeerId {
        self.key.public().to_peer_id()
    }
    pub(crate) fn require_legacy_transport(&self) -> Result<()> {
        ensure!(
            !crate::device::root_authority_only(&self.root),
            "Root is in authority-only mode; use an independent device for chat"
        );
        Ok(())
    }
    pub fn peer_id(&self) -> String {
        self.owner().to_string()
    }
    pub fn username(&self) -> Result<String> {
        social::local_name(&self.root.join("username"))
    }
    pub fn handle(&self) -> Result<String> {
        Ok(social::handle(&self.username()?, self.owner()))
    }
    pub fn set_username(&self, name: &str) -> Result<String> {
        social::validate_name(name)?;
        social::atomic_private(&self.root.join("username"), name.as_bytes())?;
        self.handle()
    }
    pub fn display_name(&self) -> Result<Option<String>> {
        social::local_display_name(&self.root.join("display-name"))
    }
    pub fn set_display_name(&self, name: &str) -> Result<String> {
        social::validate_display_name(name)?;
        social::atomic_private(&self.root.join("display-name"), name.as_bytes())?;
        Ok(name.to_owned())
    }
    pub fn friend_card(&self) -> Result<String> {
        let card = FriendCard::create_with_display(
            &self.key,
            &self.username()?,
            self.display_name()?,
            self.export_contact()?,
        )?;
        Ok(serde_json::to_string(&card)?)
    }
    fn friend_path(&self, peer: PeerId) -> PathBuf {
        self.root.join("friend-cards").join(format!("{peer}.json"))
    }
    fn friend_names(&self, peer: PeerId) -> Option<(String, Option<String>)> {
        let card: FriendCard = serde_json::from_slice(
            &social::read_bounded(&self.friend_path(peer), MAX_FRIEND_CARD).ok()?,
        )
        .ok()?;
        card.verify(peer, None).ok()?;
        Some((
            card.name().to_owned(),
            card.display_name().map(str::to_owned),
        ))
    }
    pub fn friend_policy(&self) -> Result<Vec<(String, String)>> {
        let mut result = Vec::new();
        for e in fs::read_dir(self.root.join("friend-policy"))?.take(256) {
            let e = e?;
            if let Some(peer) = e
                .path()
                .file_stem()
                .and_then(|s| s.to_str())
                .and_then(|s| s.parse::<PeerId>().ok())
            {
                if let Some(rule) = friend_policy::rule(&self.root, peer)? {
                    result.push((peer.to_string(), rule.state));
                }
            }
        }
        result.sort();
        Ok(result)
    }
    pub fn revoke_friend(&self, target: &str, block: bool) -> Result<String> {
        let _friend = FRIEND_WRITE
            .lock()
            .map_err(|_| anyhow::anyhow!("Friend state lock poisoned"))?;
        let _commit = friend_policy::guard()?;
        let (_, peer) = social::expected_identity(target)?;
        ensure!(peer != self.owner(), "Cannot revoke yourself");
        let current = Contact::read(&self.root.join("self.contact"))?.verify(
            self.owner(),
            &self.scope,
            now_ms()?,
        )?;
        let state = if block { "blocked" } else { "removed" };
        // Persist deny fence first; fail closed even if rewriting the ACL fails.
        friend_policy::set(&self.root, peer, state)?;
        let mut senders: Vec<String> = current
            .senders
            .into_iter()
            .filter(|p| *p != peer)
            .map(|p| p.to_string())
            .collect();
        senders.sort();
        self.create_contact(
            current
                .mailboxes
                .into_iter()
                .map(|a| a.to_string())
                .collect(),
            senders,
        )?;
        let path = self.contact_path(peer);
        if path.exists() {
            fs::rename(
                &path,
                self.root
                    .join("revoked-contacts")
                    .join(format!("{peer}-{}.json", Uuid::new_v4())),
            )?;
        }
        Ok(peer.to_string())
    }
    pub fn reopen_friend(&self, target: &str) -> Result<String> {
        let _friend = FRIEND_WRITE
            .lock()
            .map_err(|_| anyhow::anyhow!("Friend state lock poisoned"))?;
        let _commit = friend_policy::guard()?;
        let (_, peer) = social::expected_identity(target)?;
        // Never lift a deny fence until the old active descriptor/ACL are gone.
        let current = Contact::read(&self.root.join("self.contact"))?.verify(
            self.owner(),
            &self.scope,
            now_ms()?,
        )?;
        ensure!(
            !current.senders.contains(&peer) && !self.contact_path(peer).exists(),
            "Complete removal before reopening"
        );
        friend_policy::set(&self.root, peer, "reopened")?;
        Ok(peer.to_string())
    }
    fn ensure_friend_allowed(&self, peer: PeerId, issued: Option<u64>) -> Result<()> {
        ensure!(
            !friend_policy::denies(&self.root, peer, issued)?,
            "Friend authorization removed or blocked; reopen and establish a fresh relationship"
        );
        Ok(())
    }
    pub fn authorize_friend(&self, expected: &str) -> Result<String> {
        let (_, peer) = social::expected_identity(expected)?;
        ensure!(peer != self.owner(), "Cannot authorize own identity");
        self.ensure_friend_allowed(peer, None)?;
        let current = Contact::read(&self.root.join("self.contact"))?.verify(
            self.owner(),
            &self.scope,
            now_ms()?,
        )?;
        let mut senders: Vec<String> = current.senders.iter().map(ToString::to_string).collect();
        if !current.senders.contains(&peer) {
            senders.push(peer.to_string());
        }
        senders.sort();
        self.create_contact(
            current.mailboxes.iter().map(ToString::to_string).collect(),
            senders,
        )?;
        self.friend_card()
    }
    // Targeted offer only. Creating a request does not modify self.contact
    // or import the other party. Applicant explicitly offers consent to target.
    fn targeted_card(&self, peer: PeerId) -> Result<String> {
        let current = Contact::read(&self.root.join("self.contact"))?.verify(
            self.owner(),
            &self.scope,
            now_ms()?,
        )?;
        let secret = offline_crypto::load_secret(&self.root.join("encryption.key"))?;
        let descriptor = Contact::create(
            &self.key,
            &secret,
            current.mailboxes,
            vec![peer],
            &self.scope,
            now_ms()?,
            MAX_TTL,
        )?;
        Ok(serde_json::to_string(&FriendCard::create_with_display(
            &self.key,
            &self.username()?,
            self.display_name()?,
            serde_json::to_string(&descriptor)?,
        )?)?)
    }
    fn verify_offer(&self, owner: PeerId, target: PeerId, card: &str) -> Result<()> {
        let card: FriendCard = serde_json::from_str(card)?;
        card.verify(owner, None)?;
        let descriptor: Contact = serde_json::from_str(card.contact())?;
        let verified = descriptor.verify(owner, &self.scope, now_ms()?)?;
        ensure!(
            verified.senders.len() == 1 && verified.senders.contains(&target),
            "Friend offer must be targeted"
        );
        Ok(())
    }
    fn request_path(&self, id: Uuid) -> PathBuf {
        self.root.join("friend-requests").join(format!("{id}.json"))
    }
    fn request_record(&self, id: Uuid) -> Result<Record> {
        let path = self.request_path(id);
        let r: Record = serde_json::from_slice(&social::read_bounded(&path, MAX_REQUEST * 3)?)?;
        ensure!(r.request.id() == id, "Request record ID mismatch");
        r.info(self.owner(), now_ms()?)?;
        Ok(r)
    }
    fn save_request(&self, r: &Record) -> Result<()> {
        let path = self.request_path(r.request.id());
        if !path.exists() {
            ensure!(
                fs::read_dir(self.root.join("friend-requests"))?.count() < 128,
                "Friend request journal limit reached"
            );
        }
        social::atomic_private(&path, &serde_json::to_vec(r)?)
    }
    pub fn create_friend_request(&self, target: &str) -> Result<String> {
        let _guard = FRIEND_WRITE
            .lock()
            .map_err(|_| anyhow::anyhow!("Friend state lock poisoned"))?;
        let (_, peer) = social::expected_identity(target)?;
        ensure!(peer != self.owner(), "Cannot add yourself");
        self.ensure_friend_allowed(peer, None)?;
        ensure!(
            !self.contact_path(peer).exists(),
            "Already an imported friend"
        );
        // One active outgoing request per peer. Re-export rather than
        // create conflicting requests on retry.
        for info in self.friend_requests()? {
            if info.outgoing && info.peer == peer.to_string() && info.state == "pending" {
                let old = self.request_record(info.id.parse()?)?;
                if !friend_policy::denies(&self.root, peer, Some(old.request.issued()))? {
                    return self.export_friend_event(&info.id);
                }
            }
        }
        let req = Request::create(&self.key, peer, self.targeted_card(peer)?)?;
        self.save_request(&Record {
            request: req.clone(),
            decision: None,
            applied: false,
        })?;
        Ok(serde_json::to_string(&req)?)
    }
    pub fn receive_friend_request(&self, expected: &str, text: &str) -> Result<String> {
        let _guard = FRIEND_WRITE
            .lock()
            .map_err(|_| anyhow::anyhow!("Friend state lock poisoned"))?;
        let (name, peer) = social::expected_identity(expected)?;
        let request = Request::parse(text)?;
        request.verify(now_ms()?)?;
        self.ensure_friend_allowed(peer, Some(request.issued()))?;
        ensure!(
            request.target()? == self.owner() && request.sender()? == peer,
            "Unexpected request identity"
        );
        let card: FriendCard = serde_json::from_str(request.card())?;
        card.verify(peer, name)?;
        self.verify_offer(peer, self.owner(), request.card())?;
        let id = request.id();
        if self.request_path(id).exists() {
            let previous = self.request_record(id)?;
            ensure!(
                previous.request.digest()? == request.digest()?,
                "Conflicting request ID"
            );
        } else {
            self.save_request(&Record {
                request,
                decision: None,
                applied: false,
            })?;
        }
        Ok(id.to_string())
    }
    fn apply_request_decision(&self, r: &mut Record) -> Result<()> {
        let d = r.decision.as_ref().context("No decision")?;
        d.verify(&r.request, now_ms()?)?;
        let remote = if r.request.sender()? == self.owner() {
            r.request.target()?
        } else {
            r.request.sender()?
        };
        self.ensure_friend_allowed(remote, Some(r.request.issued()))?;
        if r.applied {
            return Ok(());
        }
        if d.accepted() {
            let (peer, card) = if r.request.sender()? == self.owner() {
                (
                    r.request.target()?,
                    d.card().context("Missing approval card")?,
                )
            } else {
                ensure!(r.request.target()? == self.owner(), "Wrong request owner");
                (r.request.sender()?, r.request.card())
            };
            self.verify_offer(peer, self.owner(), card)?;
            // Idempotent journal: record decision before side effects and
            // retry if application was interrupted. Only explicit approval.
            self.authorize_friend(&peer.to_string())?;
            self.import_contact(&peer.to_string(), card)?;
        }
        r.applied = true;
        self.save_request(r)
    }
    pub fn decide_friend_request(&self, id: &str, accept: bool) -> Result<String> {
        let _guard = FRIEND_WRITE
            .lock()
            .map_err(|_| anyhow::anyhow!("Friend state lock poisoned"))?;
        let mut r = self.request_record(id.parse()?)?;
        ensure!(
            r.request.target()? == self.owner(),
            "Only incoming requests can be decided"
        );
        r.request.verify(now_ms()?)?;
        self.ensure_friend_allowed(r.request.sender()?, Some(r.request.issued()))?;
        if let Some(d) = &r.decision {
            ensure!(d.accepted() == accept, "Request has already been decided");
        } else {
            let card = if accept {
                Some(self.targeted_card(r.request.sender()?)?)
            } else {
                None
            };
            r.decision = Some(Decision::create(&self.key, &r.request, card)?);
            self.save_request(&r)?;
        }
        self.apply_request_decision(&mut r)?;
        Ok(serde_json::to_string(&r.decision)?)
    }
    pub fn receive_friend_decision(&self, text: &str) -> Result<String> {
        let _guard = FRIEND_WRITE
            .lock()
            .map_err(|_| anyhow::anyhow!("Friend state lock poisoned"))?;
        let d = Decision::parse(text)?;
        let mut r = self.request_record(d.id())?;
        ensure!(
            r.request.sender()? == self.owner(),
            "Not an outgoing request"
        );
        d.verify(&r.request, now_ms()?)?;
        self.ensure_friend_allowed(r.request.target()?, Some(r.request.issued()))?;
        if let Some(previous) = &r.decision {
            ensure!(
                serde_json::to_vec(previous)? == serde_json::to_vec(&d)?,
                "Conflicting decision"
            );
        } else {
            r.decision = Some(d);
            self.save_request(&r)?;
        }
        self.apply_request_decision(&mut r)?;
        Ok(r.request.id().to_string())
    }
    pub fn friend_requests(&self) -> Result<Vec<RequestInfo>> {
        let mut result = Vec::new();
        for entry in fs::read_dir(self.root.join("friend-requests"))?.take(128) {
            let entry = entry?;
            if !entry.file_type()?.is_file() || entry.path().extension().is_none_or(|e| e != "json")
            {
                continue;
            }
            let id = entry
                .path()
                .file_stem()
                .and_then(|s| s.to_str())
                .and_then(|s| s.parse::<Uuid>().ok());
            if let Some(id) = id {
                let r = self.request_record(id)?;
                let mut info = r.info(self.owner(), now_ms()?)?;
                let peer = if info.outgoing {
                    r.request.target()?
                } else {
                    r.request.sender()?
                };
                if friend_policy::denies(&self.root, peer, Some(r.request.issued()))? {
                    info.state = "revoked".into();
                }
                result.push(info);
            }
        }
        result.sort_by(|a, b| {
            b.expires_ms
                .cmp(&a.expires_ms)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(result)
    }
    pub fn export_friend_event(&self, id: &str) -> Result<String> {
        let r = self.request_record(id.parse()?)?;
        r.request.verify(now_ms()?)?;
        let peer = if r.request.sender()? == self.owner() {
            r.request.target()?
        } else {
            r.request.sender()?
        };
        self.ensure_friend_allowed(peer, Some(r.request.issued()))?;
        if r.request.sender()? == self.owner() {
            ensure!(r.decision.is_none(), "Outgoing request already decided");
            Ok(serde_json::to_string(&r.request)?)
        } else {
            ensure!(r.applied, "Decide and apply the incoming request first");
            let decision = r.decision.context("No decision")?;
            decision.verify(&r.request, now_ms()?)?;
            Ok(serde_json::to_string(&decision)?)
        }
    }
    pub(crate) fn social_nodes(&self, addresses: &[String]) -> Result<Vec<Multiaddr>> {
        social_net::nodes(&self.scope, self.owner(), addresses)
    }
    fn social_profile(&self) -> Result<Profile> {
        Profile::create_with_display(
            &self.key,
            &self.username()?,
            self.display_name()?,
            &self.root.join("social.key"),
        )
    }
    async fn profiles(&self, nodes: &[Multiaddr], query: &str) -> Result<Vec<Profile>> {
        ensure!(
            !query.is_empty() && query.len() <= 160,
            "Invalid user search"
        );
        // Concurrent bounded lookups, with verification and deduplication
        // of signed owner records; never treat a bare name as identity.
        let jobs = nodes.iter().cloned().map(|address| async move {
            let mut s = SocialSession::connect(self.key.clone(), &self.scope, address).await?;
            match s.call(SocialRequest::Find(query.to_owned())).await? {
                SocialResponse::Profiles(records) => Ok(records),
                _ => anyhow::bail!("Social lookup rejected"),
            }
        });
        let mut profiles = BTreeMap::<PeerId, Profile>::new();
        let mut successful = 0;
        let now = now_ms()?;
        for result in futures::future::join_all(jobs).await {
            let Ok(records) = result else { continue };
            if records.len() > 32 {
                continue;
            }
            successful += 1;
            for p in records {
                if p.verify(now).is_err() || !p.matches(query) {
                    continue;
                }
                let owner = p.owner()?;
                if owner == self.owner() {
                    continue;
                }
                if profiles
                    .get(&owner)
                    .is_none_or(|old| p.issued() > old.issued())
                {
                    profiles.insert(owner, p);
                }
            }
        }
        ensure!(successful > 0, "No configured social node reachable");
        Ok(profiles.into_values().collect())
    }
    pub async fn find_users(&self, addresses: Vec<String>, query: &str) -> Result<Vec<UserSearch>> {
        let nodes = self.social_nodes(&addresses)?;
        self.profiles(&nodes, query)
            .await?
            .into_iter()
            .map(|p| {
                Ok(UserSearch {
                    handle: p.handle()?,
                    peer: p.owner()?.to_string(),
                    username: p.name().to_owned(),
                    display_name: p.display_name().map(str::to_owned),
                })
            })
            .collect::<Result<Vec<_>>>()
    }
    fn queue_path(&self, id: Uuid, decision: bool) -> PathBuf {
        self.root.join("social-queue").join(format!(
            "{id}-{}.json",
            if decision { "decision" } else { "request" }
        ))
    }
    fn save_queue(&self, q: &SocialQueue) -> Result<()> {
        let path = self.queue_path(q.id, q.decision);
        if !path.exists() {
            ensure!(
                fs::read_dir(self.root.join("social-queue"))?.count() < 128,
                "Social queue limit reached"
            );
        }
        social::atomic_private(&path, &serde_json::to_vec(q)?)
    }
    fn read_queue(&self, path: &Path) -> Result<SocialQueue> {
        Ok(serde_json::from_slice(&social::read_bounded(
            path,
            MAX_EVENT + MAX_REQUEST * 3,
        )?)?)
    }
    fn queue_control(
        &self,
        id: Uuid,
        decision: bool,
        target: PeerId,
        expires: u64,
        control: Control,
        profile: Option<&Profile>,
    ) -> Result<()> {
        let path = self.queue_path(id, decision);
        if path.exists() {
            return Ok(());
        }
        let envelope = profile
            .map(|p| Envelope::seal(&self.key, p, &control, expires))
            .transpose()?;
        self.save_queue(&SocialQueue {
            id,
            decision,
            target: target.to_string(),
            expires,
            control,
            envelope,
            stored: BTreeSet::new(),
        })
    }
    pub async fn network_friend_request(
        &self,
        addresses: Vec<String>,
        target: &str,
    ) -> Result<String> {
        let (_, peer) = social::expected_identity(target)
            .context("Use /find first, then select a full handle or PeerID")?;
        let nodes = self.social_nodes(&addresses)?;
        let profiles = self.profiles(&nodes, target).await?;
        let profile = profiles
            .into_iter()
            .find(|p| p.owner().ok() == Some(peer))
            .context("Verified recipient profile not found")?;
        let event = self.create_friend_request(target)?;
        let request = Request::parse(&event)?;
        self.queue_control(
            request.id(),
            false,
            peer,
            request.expires(),
            Control::Request(event),
            Some(&profile),
        )?;
        Ok(request.id().to_string())
    }
    pub fn network_friend_decision(&self, id: &str, accept: bool) -> Result<String> {
        let uuid: Uuid = id.parse()?;
        let record = self.request_record(uuid)?;
        let event = self.decide_friend_request(id, accept)?;
        self.queue_control(
            uuid,
            true,
            record.request.sender()?,
            record.request.expires(),
            Control::Decision(event),
            None,
        )?;
        Ok(id.to_owned())
    }
    fn apply_network_control(&self, envelope: &Envelope) -> Result<()> {
        let sender = envelope.sender()?;
        match envelope.open(self.owner(), &self.root.join("social.key"))? {
            Control::Request(text) => {
                self.receive_friend_request(&sender.to_string(), &text)?;
            }
            Control::Decision(text) => {
                let d = Decision::parse(&text)?;
                let record = self.request_record(d.id())?;
                ensure!(
                    record.request.target()? == sender && record.request.sender()? == self.owner(),
                    "Approval envelope sender mismatch"
                );
                self.receive_friend_decision(&text)?;
            }
        }
        Ok(())
    }
    pub(crate) async fn social_cycle(&self, nodes: &[Multiaddr]) -> Result<()> {
        let profile = self.social_profile()?;
        let now = now_ms()?;
        // Nodes are independently contacted. Errors on one do not suppress
        // attempts at another. Payloads are never logged.
        let mut reachable = 0;
        for address in nodes {
            let attempt=async{
                let mut session=SocialSession::connect(self.key.clone(),&self.scope,address.clone()).await?;
                ensure!(matches!(session.call(SocialRequest::Publish(profile.clone())).await?,SocialResponse::Published),"Profile rejected");
                let node=session.target.to_string();
                let mut sent=0;
                for entry in fs::read_dir(self.root.join("social-queue"))?.take(128){
                    let entry=entry?;
                    if !entry.file_type()?.is_file()||entry.path().extension().is_none_or(|e|e!="json"){continue;}
                    let mut q=self.read_queue(&entry.path())?;
                    if q.expires<=now||q.stored.contains(&node){continue;}
                    let record=self.request_record(q.id)?;
                    if friend_policy::denies(&self.root,q.target.parse()?,Some(record.request.issued()))?{continue;}
                    if q.envelope.is_none(){
                        let target:PeerId=q.target.parse()?;
                        let profiles=match session.call(SocialRequest::Find(q.target.clone())).await?{SocialResponse::Profiles(v) if v.len()<=32=>v,_=>vec![]};
                        let Some(p)=profiles.into_iter().filter(|p|p.verify(now).is_ok()&&p.owner().ok()==Some(target)).max_by_key(Profile::issued) else{continue};
                        q.envelope=Some(Envelope::seal(&self.key,&p,&q.control,q.expires)?);
                        // Persist ciphertext before first send, preserving identical
                        // bytes and event ID across retries and process restarts.
                        self.save_queue(&q)?;
                    }
                    let envelope=q.envelope.clone().context("Missing queued envelope")?;
                    if matches!(session.call(SocialRequest::Put(envelope.clone())).await?,
                        SocialResponse::Stored{id,digest} if id==envelope.id()&&digest==envelope.digest()?){
                        q.stored.insert(node.clone());
                        self.save_queue(&q)?;
                    }
                    sent+=1;if sent>=4{break;}
                }
                for _ in 0..2{
                    let events=match session.call(SocialRequest::Fetch).await?{SocialResponse::Page(events) if events.len()<=4=>events,_=>anyhow::bail!("Invalid social page")};
                    if events.is_empty(){break;}
                    for event in events{
                        if event.verify(now_ms()?).is_err()||event.target().ok()!=Some(self.owner()){continue;}
                        // Only acknowledge after valid local journal commit.
                        let denied=friend_policy::denies(&self.root,event.sender()?,None)?;
                        if denied||self.apply_network_control(&event).is_ok(){
                            let ack=session.call(SocialRequest::Ack{sender:event.sender()?.to_string(),id:event.id(),digest:event.digest()?}).await?;
                            ensure!(matches!(ack,SocialResponse::Acked(id) if id==event.id()),"Invalid social ack");
                        }
                    }
                }
                Ok::<_,anyhow::Error>(())
            }.await;
            if attempt.is_ok() {
                reachable += 1;
            }
        }
        ensure!(reachable > 0, "Social synchronization incomplete");
        Ok(())
    }
    fn engine(&self) -> Result<DeliveryEngine> {
        DeliveryEngine::from_key(
            self.key.clone(),
            self.root.join("outbox.db"),
            self.ips.clone(),
        )
    }
    fn inbox(&self) -> Result<Store> {
        Store::open(&self.root.join("inbox.db"), self.owner(), "inbox")
    }
    fn contact_path(&self, peer: PeerId) -> PathBuf {
        self.root.join("contacts").join(format!("{peer}.json"))
    }
    pub fn create_contact(&self, mailboxes: Vec<String>, senders: Vec<String>) -> Result<String> {
        let mailboxes = mailboxes
            .iter()
            .map(|a| a.parse())
            .collect::<Result<Vec<_>, _>>()?;
        let senders = senders
            .iter()
            .map(|p| p.parse())
            .collect::<Result<Vec<_>, _>>()?;
        for peer in &senders {
            self.ensure_friend_allowed(*peer, None)?;
        }
        let secret = offline_crypto::create_or_load_secret(&self.root.join("encryption.key"))?;
        let now = now_ms()?;
        let issued = Contact::read(&self.root.join("self.contact"))
            .ok()
            .map_or(now, |c| now.max(c.issued().saturating_add(1)));
        let descriptor = Contact::create(
            &self.key,
            &secret,
            mailboxes,
            senders,
            &self.scope,
            issued,
            MAX_TTL,
        )?;
        replace_contact(&descriptor, &self.root.join("self.contact"))?;
        Ok(serde_json::to_string(&descriptor)?)
    }
    pub fn export_contact(&self) -> Result<String> {
        let descriptor = Contact::read(&self.root.join("self.contact"))?;
        descriptor.verify(self.owner(), &self.scope, now_ms()?)?;
        Ok(serde_json::to_string(&descriptor)?)
    }
    pub fn import_contact(&self, expected: &str, json: &str) -> Result<String> {
        ensure!(json.len() <= MAX_FRIEND_CARD, "Friend descriptor too large");
        let (expected_name, peer) = social::expected_identity(expected)?;
        ensure!(peer != self.owner(), "Cannot import own identity");
        self.ensure_friend_allowed(peer, None)?;
        let card = serde_json::from_str::<FriendCard>(json).ok();
        let descriptor = if let Some(card) = &card {
            card.verify(peer, expected_name)?;
            card.contact()
        } else {
            ensure!(
                expected_name.is_none(),
                "A qualified username requires a signed friend card"
            );
            json
        };
        ensure!(descriptor.len() <= MAX_CONTACT, "Contact too large");
        let contact: Contact = serde_json::from_str(descriptor)?;
        let verified = contact.verify(peer, &self.scope, now_ms()?)?;
        ensure!(
            verified.senders.contains(&self.owner()),
            "Contact has not authorized this device"
        );
        let path = self.contact_path(peer);
        ensure!(
            path.exists() || fs::read_dir(self.root.join("contacts"))?.count() < 128,
            "Contact limit exceeded"
        );
        replace_contact(&contact, &path)?;
        if let Some(card) = card {
            social::atomic_private(&self.friend_path(peer), &serde_json::to_vec(&card)?)?;
        }
        Ok(peer.to_string())
    }
    pub fn conversations(&self) -> Result<Vec<Conversation>> {
        let mut peers = BTreeSet::new();
        for entry in fs::read_dir(self.root.join("contacts"))? {
            let entry = entry?;
            if entry.file_type()?.is_file() && entry.path().extension().is_some_and(|e| e == "json")
            {
                if let Some(peer) = entry
                    .path()
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .and_then(|s| s.parse::<PeerId>().ok())
                {
                    peers.insert(peer.to_string());
                }
            }
        }
        peers.extend(self.inbox()?.incoming_peers()?);
        let mut visible = BTreeSet::new();
        for peer in peers {
            let p: PeerId = peer.parse()?;
            if friend_policy::denies(&self.root, p, None)? {
                continue;
            }
            if friend_policy::rule(&self.root, p)?.is_some() && !self.contact_path(p).exists() {
                continue;
            }
            visible.insert(peer);
        }
        let peers = visible;
        let now = now_ms()?;
        Ok(peers
            .into_iter()
            .take(128)
            .map(|peer| {
                let can_send = peer
                    .parse::<PeerId>()
                    .ok()
                    .and_then(|p| {
                        Contact::read(&self.contact_path(p))
                            .ok()
                            .and_then(|c| c.verify(p, &self.scope, now).ok())
                    })
                    .is_some_and(|c| c.senders.contains(&self.owner()));
                let (username, display_name) = peer
                    .parse::<PeerId>()
                    .ok()
                    .and_then(|p| self.friend_names(p))
                    .map_or((None, None), |(u, d)| (Some(u), d));
                Conversation {
                    peer,
                    username,
                    display_name,
                    can_send,
                }
            })
            .collect())
    }
    /// Require both directions of the existing verified friend relationship
    /// before issuing a separate, time-limited independent-device grant.
    pub(crate) fn check_direct_friend(&self, peer: PeerId) -> Result<()> {
        let _guard = FRIEND_WRITE
            .lock()
            .map_err(|_| anyhow::anyhow!("Friend policy lock poisoned"))?;
        self.ensure_friend_allowed(peer, None)?;
        ensure!(peer != self.owner(), "Cannot grant own account as a friend");
        let now = now_ms()?;
        let other = Contact::read(&self.contact_path(peer))?.verify(peer, &self.scope, now)?;
        let own = Contact::read(&self.root.join("self.contact"))?.verify(
            self.owner(),
            &self.scope,
            now,
        )?;
        ensure!(
            other.senders.contains(&self.owner()) && own.senders.contains(&peer),
            "Mutual verified friend relationship required"
        );
        Ok(())
    }
    pub fn prepare(&self, peer: &str, text: &str) -> Result<String> {
        self.require_legacy_transport()?;
        ensure!(
            !attachment::is_reserved(text) && !crate::file_wire::reserved(text),
            "Reserved attachment prefix"
        );
        self.prepare_payload(peer, text)
    }
    /// Queue an authenticated secondary device's text in the existing
    /// root outbox without changing the root account's wire identity.
    pub(crate) fn prepare_device_text(
        &self,
        device: PeerId,
        operation: Uuid,
        peer: &str,
        text: &str,
    ) -> Result<(Uuid, bool)> {
        self.require_legacy_transport()?;
        ensure!(
            device != self.owner() && operation.get_version_num() == 4,
            "Invalid device operation"
        );
        ensure!(
            !text.is_empty()
                && text.len() <= crate::protocol::MAX_TEXT_BYTES
                && !attachment::is_reserved(text)
                && !crate::file_wire::reserved(text),
            "Invalid text message"
        );
        let target: PeerId = peer.parse()?;
        // Same in-process friendship write fence used by other friend actions.
        let _guard = FRIEND_WRITE
            .lock()
            .map_err(|_| anyhow::anyhow!("Friend policy lock poisoned"))?;
        self.ensure_friend_allowed(target, None)?;
        ensure!(
            target != self.owner() && self.contact_path(target).is_file(),
            "No verified friend contact"
        );
        let path = self.root.join("preview.key");
        let mut db = Store::open(&self.root.join("outbox.db"), self.owner(), "outbox")?;
        db.enqueue_device_text(device, operation, target, text, &path, || {
            let contact = Contact::read(&self.contact_path(target))?;
            let packet = Packet::create(
                &self.key,
                contact,
                target,
                &self.scope,
                text,
                now_ms()?,
                MAX_TTL,
            )?;
            let preview = offline_crypto::seal_preview(&path, &packet, text)?;
            Ok((packet, preview))
        })
    }
    pub fn prepare_file(&self, peer: &str, name: &str, bytes: &[u8]) -> Result<String> {
        self.require_legacy_transport()?;
        if bytes.len() <= attachment::MAX_INLINE_FILE {
            return self.prepare_payload(peer, &attachment::encode(name, bytes)?);
        }
        let (transfer, payloads) = attachment::encode_parts(name, bytes)?;
        let peer: PeerId = peer.parse()?;
        self.ensure_friend_allowed(peer, None)?;
        let contact = Contact::read(&self.contact_path(peer))
            .context("Import verified recipient contact first")?;
        let now = now_ms()?;
        let mut items = Vec::with_capacity(payloads.len());
        for text in payloads {
            let packet = Packet::create(
                &self.key,
                contact.clone(),
                peer,
                &self.scope,
                &text,
                now,
                MAX_TTL,
            )?;
            let preview =
                offline_crypto::seal_preview(&self.root.join("preview.key"), &packet, &text)?;
            items.push((packet, preview));
        }
        let mut db = Store::open(&self.root.join("outbox.db"), self.owner(), "outbox")?;
        db.outbox_insert_file(transfer, &items)?;
        Ok(transfer.to_string())
    }
    pub fn read_file(&self, path: &Path) -> Result<(String, Vec<u8>)> {
        let canonical = fs::canonicalize(path)?;
        ensure!(
            !canonical.starts_with(fs::canonicalize(&self.root)?),
            "Cannot attach private profile files"
        );
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .context("Invalid filename")?
            .to_owned();
        let bytes = social::read_bounded(&canonical, crate::file_wire::MAX_FILE)?;
        if bytes.len() <= attachment::MAX_INLINE_FILE {
            attachment::encode(&name, &bytes)?;
        } else if bytes.len() <= attachment::MAX_CHUNKED_FILE {
            attachment::encode_parts(&name, &bytes)?;
        }
        Ok((name, bytes))
    }
    fn prepare_payload(&self, peer: &str, text: &str) -> Result<String> {
        let peer: PeerId = peer.parse()?;
        self.ensure_friend_allowed(peer, None)?;
        let contact = Contact::read(&self.contact_path(peer))
            .context("Import verified recipient contact first")?;
        let packet = Packet::create(
            &self.key,
            contact,
            peer,
            &self.scope,
            text,
            now_ms()?,
            MAX_TTL,
        )?;
        let preview = offline_crypto::seal_preview(&self.root.join("preview.key"), &packet, text)?;
        let mut db = Store::open(&self.root.join("outbox.db"), self.owner(), "outbox")?;
        db.outbox_insert_preview(&packet, Some(&preview))?;
        Ok(packet.header().id.to_string())
    }
    fn outgoing_file_ids(&self, id: Uuid) -> Result<Vec<Uuid>> {
        let db = Store::open(&self.root.join("outbox.db"), self.owner(), "outbox")?;
        Ok(db
            .outgoing_file(id)?
            .into_iter()
            .map(|(p, _)| p.header().id)
            .collect())
    }
    fn aggregate_file_status(id: Uuid, items: &[DeliveryStatus]) -> DeliveryStatus {
        use DeliveryState::*;
        let state = if items.iter().all(|s| s.state == Delivered) {
            Delivered
        } else if items.iter().any(|s| s.state == Expired) {
            Expired
        } else if items
            .iter()
            .all(|s| matches!(s.state, Delivered | StoredAwaitingReceipt))
        {
            StoredAwaitingReceipt
        } else if items.iter().any(|s| s.state != Pending) {
            PartialStorage
        } else {
            Pending
        };
        DeliveryStatus {
            id,
            state,
            storage_receipts: items.iter().map(|s| s.storage_receipts).sum(),
            expected_replicas: items.iter().map(|s| s.expected_replicas).sum(),
        }
    }
    fn can_dispatch(&self, id: Uuid) -> Result<bool> {
        let db = Store::open(&self.root.join("outbox.db"), self.owner(), "outbox")?;
        let packet = db.outbox_get(id)?;
        let peer: PeerId = packet.header().recipient.parse()?;
        Ok(!friend_policy::denies(
            &self.root,
            peer,
            Some(packet.header().issued),
        )?)
    }
    pub async fn dispatch(&self, id: &str, bootstrap: Vec<String>) -> Result<DeliveryStatus> {
        self.require_legacy_transport()?;
        let id: Uuid = id.parse()?;
        let ids = self.outgoing_file_ids(id)?;
        let engine = self.engine()?;
        if ids.is_empty() {
            ensure!(
                self.can_dispatch(id)?,
                "Sending stopped by local friend revocation"
            );
            return engine.dispatch(id, bootstrap, 1).await;
        }
        let mut states = Vec::new();
        for part in ids {
            ensure!(
                self.can_dispatch(part)?,
                "Sending stopped by local friend revocation"
            );
            states.push(engine.dispatch(part, bootstrap.clone(), 1).await?);
        }
        Ok(Self::aggregate_file_status(id, &states))
    }
    pub async fn refresh(&self, id: &str) -> Result<DeliveryStatus> {
        let id: Uuid = id.parse()?;
        let ids = self.outgoing_file_ids(id)?;
        let engine = self.engine()?;
        if ids.is_empty() {
            return engine.refresh_status(id).await;
        }
        let mut states = Vec::new();
        for part in ids {
            states.push(engine.refresh_status(part).await?);
        }
        Ok(Self::aggregate_file_status(id, &states))
    }
    pub(crate) fn pending(&self, limit: usize) -> Result<Vec<DeliveryStatus>> {
        ensure!((1..=100).contains(&limit), "Invalid pending limit");
        let db = Store::open(&self.root.join("outbox.db"), self.owner(), "outbox")?;
        let engine = self.engine()?;
        let mut result = Vec::new();
        for id in db.outstanding_ids()? {
            let packet = db.outbox_get(id)?;
            if friend_policy::denies(
                &self.root,
                packet.header().recipient.parse()?,
                Some(packet.header().issued),
            )? {
                continue;
            }
            let item = engine.status(id)?;
            if !matches!(
                item.state,
                DeliveryState::Delivered | DeliveryState::Expired
            ) {
                result.push(item);
                if result.len() >= limit {
                    break;
                }
            }
        }
        Ok(result)
    }
    pub(crate) async fn receive(
        &self,
        listen: Option<Multiaddr>,
        relays: Vec<Multiaddr>,
        bootstrap: Vec<Multiaddr>,
    ) -> Result<()> {
        let contact = Contact::read(&self.root.join("self.contact"))?.verify(
            self.owner(),
            &self.scope,
            now_ms()?,
        )?;
        relay_net::receive(
            self.key.clone(),
            relay_net::ReceiveConfig {
                ips: self.ips.clone(),
                listen,
                relays,
                bootstrap,
                senders: contact.senders.into_iter().collect(),
                punch: false,
                nat_probe: false,
                secure: Some(relay_net::SecureReceive {
                    db: self.root.join("inbox.db"),
                    secret: self.root.join("encryption.key"),
                    contact: self.root.join("self.contact"),
                }),
            },
        )
        .await
    }
    pub async fn sync(&self) -> Result<()> {
        self.require_legacy_transport()?;
        offline_net::fetch(
            self.key.clone(),
            self.ips.clone(),
            &self.root.join("inbox.db"),
            &self.root.join("self.contact"),
            &self.root.join("encryption.key"),
        )
        .await
    }
    fn decode_outgoing_file(
        &self,
        items: &[(Packet, Vec<u8>)],
        peer: PeerId,
        transfer: Uuid,
    ) -> Result<attachment::FileParts> {
        let mut parts = Vec::new();
        for (packet, preview) in items {
            ensure!(
                packet.header().recipient == peer.to_string(),
                "File belongs to a different conversation"
            );
            let text =
                offline_crypto::open_preview(&self.root.join("preview.key"), packet, preview)?;
            let part = attachment::decode_part(&text)?.context("Invalid file part")?;
            ensure!(part.meta.transfer == transfer, "File index mismatch");
            parts.push(part);
        }
        attachment::FileParts::from_parts(parts)
    }
    fn decode_incoming_file(
        &self,
        items: &[Packet],
        peer: PeerId,
        transfer: Uuid,
    ) -> Result<attachment::FileParts> {
        let secret = offline_crypto::load_secret(&self.root.join("encryption.key"))?;
        let mut parts = Vec::new();
        for packet in items {
            ensure!(
                packet.header().sender == peer.to_string(),
                "File belongs to a different sender"
            );
            let text = packet.open(&self.key, &secret, &self.scope, packet.header().issued)?;
            let part = attachment::decode_part(&text)?.context("Invalid file part")?;
            ensure!(part.meta.transfer == transfer, "File index mismatch");
            parts.push(part);
        }
        attachment::FileParts::from_parts(parts)
    }
    pub fn attachment_bytes(&self, peer: &str, id: &str) -> Result<Vec<u8>> {
        let peer: PeerId = peer.parse()?;
        let uuid: Uuid = id.parse()?;
        if let Some((offer, outgoing)) = self.lookup_file_offer(peer, uuid)? {
            return self.read_completed_file(&offer, uuid, outgoing);
        }
        let inbox = self.inbox()?;
        let incoming = inbox.incoming_file(self.owner(), peer, uuid)?;
        let outbox = Store::open(&self.root.join("outbox.db"), self.owner(), "outbox")?;
        let outgoing = outbox.outgoing_file(uuid)?;
        ensure!(
            incoming.is_empty() || outgoing.is_empty(),
            "Ambiguous file identity"
        );
        if !incoming.is_empty() {
            return self.decode_incoming_file(&incoming, peer, uuid)?.assemble();
        }
        if !outgoing.is_empty() {
            return self.decode_outgoing_file(&outgoing, peer, uuid)?.assemble();
        }
        let text = if let Ok(packet) = inbox.inbox_get(self.owner(), peer, uuid) {
            let secret = offline_crypto::load_secret(&self.root.join("encryption.key"))?;
            packet.open(&self.key, &secret, &self.scope, packet.header().issued)?
        } else {
            let outbox = Store::open(&self.root.join("outbox.db"), self.owner(), "outbox")?;
            let (packet, preview) = outbox
                .previews_for(peer, 100)?
                .into_iter()
                .find(|(p, _)| p.header().id == uuid)
                .context("Message not in recent conversation")?;
            offline_crypto::open_preview(
                &self.root.join("preview.key"),
                &packet,
                &preview.context("No local file preview")?,
            )?
        };
        Ok(attachment::decode(&text)
            .context("Message is not an attachment")?
            .bytes)
    }
    pub fn save_attachment(&self, peer: &str, id: &str, path: &Path) -> Result<()> {
        let bytes = self.attachment_bytes(peer, id)?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        ensure!(
            !fs::canonicalize(parent)?.starts_with(fs::canonicalize(&self.root)?),
            "Cannot save inside private profile"
        );
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options.open(path)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        Ok(())
    }
    pub fn history(&self, peer: &str) -> Result<Vec<ChatMessage>> {
        let peer: PeerId = peer.parse()?;
        let engine = self.engine()?;
        let mut messages = Vec::new();
        let mut file_groups = BTreeSet::new();
        let outbox = Store::open(&self.root.join("outbox.db"), self.owner(), "outbox")?;
        for (packet, preview) in outbox.previews_for(peer, 128)? {
            let text = preview
                .as_ref()
                .map(|p| offline_crypto::open_preview(&self.root.join("preview.key"), &packet, p))
                .transpose()?;
            if let Some(offer) = text
                .as_deref()
                .map(crate::file_wire::Offer::parse)
                .transpose()?
                .flatten()
            {
                messages.push(self.file_message(
                    &offer,
                    packet.header().id,
                    true,
                    packet.header().issued,
                )?);
                continue;
            }
            if let Some(part) = text
                .as_deref()
                .map(attachment::decode_part)
                .transpose()?
                .flatten()
            {
                let transfer = part.meta.transfer;
                if !file_groups.insert(transfer) {
                    continue;
                }
                let items = outbox.outgoing_file(transfer)?;
                let group = self.decode_outgoing_file(&items, peer, transfer)?;
                group.assemble()?;
                let states = items
                    .iter()
                    .map(|(p, _)| engine.status(p.header().id))
                    .collect::<Result<Vec<_>>>()?;
                let status = Self::aggregate_file_status(transfer, &states);
                let delivered = states
                    .iter()
                    .filter(|s| s.state == DeliveryState::Delivered)
                    .count();
                messages.push(ChatMessage {
                    id: transfer.to_string(),
                    outgoing: true,
                    text: None,
                    file_name: Some(group.meta.name.clone()),
                    file_size: group.meta.size,
                    file_parts_done: delivered,
                    file_parts_total: group.meta.total(),
                    timestamp_ms: items
                        .iter()
                        .map(|(p, _)| p.header().issued)
                        .min()
                        .unwrap_or(packet.header().issued),
                    state: serde_json::to_value(status.state)?
                        .as_str()
                        .context("State encoding")?
                        .into(),
                    storage_receipts: status.storage_receipts,
                    expected_replicas: status.expected_replicas,
                });
                continue;
            }
            let status = engine.status(packet.header().id)?;
            let inline = text.as_deref().and_then(attachment::decode);
            messages.push(ChatMessage {
                id: packet.header().id.to_string(),
                outgoing: true,
                file_name: inline.as_ref().map(|a| a.name.clone()),
                file_size: inline.as_ref().map_or(0, |a| a.bytes.len()),
                file_parts_total: usize::from(inline.is_some()),
                file_parts_done: usize::from(
                    inline.is_some() && status.state == DeliveryState::Delivered,
                ),
                text: if inline.is_some() { None } else { text },
                timestamp_ms: packet.header().issued,
                state: serde_json::to_value(status.state)?
                    .as_str()
                    .context("State encoding")?
                    .into(),
                storage_receipts: status.storage_receipts,
                expected_replicas: status.expected_replicas,
            });
        }
        let inbox = self.inbox()?;
        let incoming = inbox.incoming_for(peer, 128)?;
        file_groups.clear();
        if !incoming.is_empty() {
            let secret = offline_crypto::load_secret(&self.root.join("encryption.key"))?;
            for packet in incoming {
                let text = packet.open(&self.key, &secret, &self.scope, packet.header().issued)?;
                if let Some(offer) = crate::file_wire::Offer::parse(&text)? {
                    messages.push(self.file_message(
                        &offer,
                        packet.header().id,
                        false,
                        packet.header().issued,
                    )?);
                    continue;
                }
                if let Some(part) = attachment::decode_part(&text)? {
                    let transfer = part.meta.transfer;
                    if !file_groups.insert(transfer) {
                        continue;
                    }
                    let items = inbox.incoming_file(self.owner(), peer, transfer)?;
                    let group = self.decode_incoming_file(&items, peer, transfer);
                    let (state, done, total, name, size) = match group {
                        Ok(group) => {
                            let state = if !group.complete() {
                                "receiving"
                            } else if group.assemble().is_ok() {
                                "received"
                            } else {
                                "invalid_file"
                            };
                            (
                                state,
                                group.count(),
                                group.meta.total(),
                                group.meta.name.clone(),
                                group.meta.size,
                            )
                        }
                        Err(_) => (
                            "invalid_file",
                            0,
                            part.meta.total(),
                            part.meta.name,
                            part.meta.size,
                        ),
                    };
                    messages.push(ChatMessage {
                        id: transfer.to_string(),
                        outgoing: false,
                        text: None,
                        file_name: Some(name),
                        file_size: size,
                        file_parts_done: done,
                        file_parts_total: total,
                        timestamp_ms: items
                            .iter()
                            .map(|p| p.header().issued)
                            .min()
                            .unwrap_or(packet.header().issued),
                        state: state.into(),
                        storage_receipts: 0,
                        expected_replicas: 0,
                    });
                    continue;
                }
                let inline = attachment::decode(&text);
                messages.push(ChatMessage {
                    id: packet.header().id.to_string(),
                    outgoing: false,
                    file_name: inline.as_ref().map(|a| a.name.clone()),
                    file_size: inline.as_ref().map_or(0, |a| a.bytes.len()),
                    file_parts_done: usize::from(inline.is_some()),
                    file_parts_total: usize::from(inline.is_some()),
                    text: if inline.is_some() { None } else { Some(text) },
                    timestamp_ms: packet.header().issued,
                    state: "received".into(),
                    storage_receipts: 0,
                    expected_replicas: 0,
                });
            }
        }
        messages.sort_by(|a, b| {
            (a.timestamp_ms, &a.id, a.outgoing).cmp(&(b.timestamp_ms, &b.id, b.outgoing))
        });
        if messages.len() > 100 {
            messages.drain(..messages.len() - 100);
        }
        Ok(messages)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn contacts_and_encrypted_sender_history_survive_restart() {
        let root = std::env::temp_dir().join(format!("p2pchat-client-{}", Uuid::new_v4()));
        let alice = Client::open(root.join("alice"), vec![]).unwrap();
        let bob = Client::open(root.join("bob"), vec![]).unwrap();
        let alice_id = alice.peer_id();
        let bob_id = bob.peer_id();
        let mailbox = Keypair::generate_ed25519().public().to_peer_id();
        let descriptor = bob
            .create_contact(
                vec![format!("/ip4/127.0.0.1/tcp/2345/p2p/{mailbox}")],
                vec![alice_id.clone()],
            )
            .unwrap();
        assert!(alice.import_contact(&alice_id, &descriptor).is_err());
        assert_eq!(alice.import_contact(&bob_id, &descriptor).unwrap(), bob_id);
        let text = "client-encrypted-preview-fixture";
        let id = alice.prepare(&bob_id, text).unwrap();
        assert!(alice.conversations().unwrap()[0].can_send);
        drop(alice);
        let alice = Client::open(root.join("alice"), vec![]).unwrap();
        assert_eq!(alice.peer_id(), alice_id);
        let history = alice.history(&bob_id).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].id, id);
        assert_eq!(history[0].text.as_deref(), Some(text));
        assert_eq!(history[0].state, "pending");
        let file = fs::read(root.join("alice/outbox.db")).unwrap();
        assert!(!file.windows(text.len()).any(|s| s == text.as_bytes()));
        let bob_handle = bob.set_username("bob").unwrap();
        alice
            .import_contact(&bob_handle, &bob.friend_card().unwrap())
            .unwrap();
        assert_eq!(
            alice.conversations().unwrap()[0].username.as_deref(),
            Some("bob")
        );
        assert!(alice
            .import_contact(
                &bob_handle.replacen("bob#", "eve#", 1),
                &bob.friend_card().unwrap()
            )
            .is_err());
        let attachment_id = alice
            .prepare_file(&bob_id, "notes.txt", b"encrypted-test-file")
            .unwrap();
        let attachment = alice
            .history(&bob_id)
            .unwrap()
            .into_iter()
            .find(|m| m.id == attachment_id)
            .unwrap();
        assert_eq!(attachment.file_name.as_deref(), Some("notes.txt"));
        assert_eq!(attachment.file_size, 19);
        assert_eq!(
            alice.attachment_bytes(&bob_id, &attachment_id).unwrap(),
            b"encrypted-test-file"
        );
        let dest = root.join("saved.txt");
        alice
            .save_attachment(&bob_id, &attachment_id, &dest)
            .unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"encrypted-test-file");
        assert!(alice
            .save_attachment(&bob_id, &attachment_id, &dest)
            .is_err());
        assert!(alice.read_file(&root.join("alice/identity.key")).is_err());

        drop(alice);
        drop(bob);
        fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
mod friend_request_tests {
    use super::*;
    #[test]
    fn approval_rejection_replay_and_wrong_recipient() {
        let root = std::env::temp_dir().join(format!("p2pchat-friends-{}", Uuid::new_v4()));
        let alice = Client::open(root.join("alice"), vec![]).unwrap();
        let bob = Client::open(root.join("bob"), vec![]).unwrap();
        let charlie = Client::open(root.join("charlie"), vec![]).unwrap();
        let dummy = Keypair::generate_ed25519()
            .public()
            .to_peer_id()
            .to_string();
        let mailbox = Keypair::generate_ed25519().public().to_peer_id();
        let mail = vec![format!("/ip4/127.0.0.1/tcp/2345/p2p/{mailbox}")];
        for c in [&alice, &bob, &charlie] {
            c.create_contact(mail.clone(), vec![dummy.clone()]).unwrap();
        }
        alice.set_username("alice").unwrap();
        bob.set_username("bob").unwrap();
        let offer = alice.create_friend_request(&bob.handle().unwrap()).unwrap();
        assert_eq!(offer, alice.create_friend_request(&bob.peer_id()).unwrap());
        assert!(alice.conversations().unwrap().is_empty());
        let a_contact = Contact::read(&alice.root.join("self.contact"))
            .unwrap()
            .verify(alice.owner(), &alice.scope, now_ms().unwrap())
            .unwrap();
        assert!(!a_contact.senders.contains(&bob.owner()));
        assert!(charlie
            .receive_friend_request(&alice.handle().unwrap(), &offer)
            .is_err());
        let id = bob
            .receive_friend_request(&alice.handle().unwrap(), &offer)
            .unwrap();
        assert_eq!(
            bob.receive_friend_request(&alice.peer_id(), &offer)
                .unwrap(),
            id
        );
        assert!(bob.conversations().unwrap().is_empty());
        let rejected = bob.decide_friend_request(&id, false).unwrap();
        assert!(bob.decide_friend_request(&id, true).is_err());
        alice.receive_friend_decision(&rejected).unwrap();
        assert_eq!(alice.friend_requests().unwrap()[0].state, "rejected");
        assert!(alice.conversations().unwrap().is_empty());
        assert!(bob.conversations().unwrap().is_empty());

        let offer = alice.create_friend_request(&bob.peer_id()).unwrap();
        let id = bob
            .receive_friend_request(&alice.peer_id(), &offer)
            .unwrap();
        let approved = bob.decide_friend_request(&id, true).unwrap();
        let mut forged: serde_json::Value = serde_json::from_str(&approved).unwrap();
        forged["body"]["accepted"] = serde_json::Value::Bool(false);
        assert!(alice.receive_friend_decision(&forged.to_string()).is_err());
        alice.receive_friend_decision(&approved).unwrap();
        alice.receive_friend_decision(&approved).unwrap();
        let alice = Client::open(root.join("alice"), vec![]).unwrap();
        assert_eq!(
            alice.conversations().unwrap()[0].username.as_deref(),
            Some("bob")
        );
        assert_eq!(
            bob.conversations().unwrap()[0].username.as_deref(),
            Some("alice")
        );
        assert!(alice.prepare(&bob.peer_id(), "approved chat").is_ok());
        assert!(bob.prepare(&alice.peer_id(), "approved reply").is_ok());
        assert!(alice
            .friend_requests()
            .unwrap()
            .iter()
            .any(|r| r.state == "accepted"));
        fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
mod chunked_file_tests {
    use super::*;
    #[test]
    fn atomic_file_batch_and_partial_reassembly_survive_restart() {
        let root = std::env::temp_dir().join(format!("p2pchat-file-{}", Uuid::new_v4()));
        let alice = Client::open(root.join("alice"), vec![]).unwrap();
        let bob = Client::open(root.join("bob"), vec![]).unwrap();
        let mailbox = Keypair::generate_ed25519().public().to_peer_id();
        let desc = bob
            .create_contact(
                vec![format!("/ip4/127.0.0.1/tcp/2345/p2p/{mailbox}")],
                vec![alice.peer_id()],
            )
            .unwrap();
        alice.import_contact(&bob.peer_id(), &desc).unwrap();
        let bytes: Vec<u8> = (0..attachment::MAX_CHUNKED_FILE)
            .map(|i| (i % 251) as u8)
            .collect();
        let transfer = alice
            .prepare_file(&bob.peer_id(), "full-size.bin", &bytes)
            .unwrap();
        let id: Uuid = transfer.parse().unwrap();
        let out = Store::open(&alice.root.join("outbox.db"), alice.owner(), "outbox").unwrap();
        let items = out.outgoing_file(id).unwrap();
        assert_eq!(items.len(), 32);
        assert_eq!(alice.pending(100).unwrap().len(), 32);
        assert_eq!(alice.history(&bob.peer_id()).unwrap().len(), 1);
        assert_eq!(
            alice.attachment_bytes(&bob.peer_id(), &transfer).unwrap(),
            bytes
        );
        let secret = offline_crypto::load_secret(&bob.root.join("encryption.key")).unwrap();
        let commit = |c: &Client, i: usize| {
            let packet = &items[i].0;
            let text = packet
                .open(&c.key, &secret, &c.scope, now_ms().unwrap())
                .unwrap();
            c.inbox()
                .unwrap()
                .inbox_insert_part(
                    packet,
                    now_ms().unwrap(),
                    attachment::part_index(&text).unwrap(),
                )
                .unwrap()
        };
        assert!(commit(&bob, 31));
        assert!(commit(&bob, 2));
        assert!(!commit(&bob, 2));
        let partial = bob.history(&alice.peer_id()).unwrap();
        assert_eq!(partial.len(), 1);
        assert_eq!(partial[0].state, "receiving");
        assert_eq!(partial[0].file_parts_done, 2);
        assert!(bob.attachment_bytes(&alice.peer_id(), &transfer).is_err());
        drop(bob);
        let bob = Client::open(root.join("bob"), vec![]).unwrap();
        for i in (0..32).rev() {
            let _ = commit(&bob, i);
        }
        let complete = bob.history(&alice.peer_id()).unwrap();
        assert_eq!(complete.len(), 1);
        assert_eq!(complete[0].state, "received");
        assert_eq!(complete[0].file_parts_done, 32);
        assert_eq!(
            bob.attachment_bytes(&alice.peer_id(), &transfer).unwrap(),
            bytes
        );
        let save = root.join("received.bin");
        bob.save_attachment(&alice.peer_id(), &transfer, &save)
            .unwrap();
        assert_eq!(fs::read(save).unwrap(), bytes);
        assert!(alice
            .prepare_file(&bob.peer_id(), "too-big.bin", &vec![0; 65537])
            .is_err());
        assert_eq!(alice.pending(100).unwrap().len(), 32);
        fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
mod revocation_tests {
    use super::*;
    #[test]
    fn fence_survives_restart_and_old_approval_cannot_reactivate() {
        let root = std::env::temp_dir().join(format!("p2pchat-revoke-{}", Uuid::new_v4()));
        let alice = Client::open(root.join("alice"), vec![]).unwrap();
        let bob = Client::open(root.join("bob"), vec![]).unwrap();
        let spool = Keypair::generate_ed25519().public().to_peer_id();
        let mb = vec![format!("/ip4/127.0.0.1/tcp/2345/p2p/{spool}")];
        alice.create_contact(mb.clone(), vec![]).unwrap();
        bob.create_contact(mb.clone(), vec![]).unwrap();
        let request = alice.create_friend_request(&bob.peer_id()).unwrap();
        let id = bob
            .receive_friend_request(&alice.peer_id(), &request)
            .unwrap();
        let decision = bob.decide_friend_request(&id, true).unwrap();
        alice.receive_friend_decision(&decision).unwrap();
        let queued = alice.prepare(&bob.peer_id(), "old pending").unwrap();
        let old_contact = bob.friend_card().unwrap();
        alice.revoke_friend(&bob.peer_id(), true).unwrap();
        let alice = Client::open(root.join("alice"), vec![]).unwrap();
        assert!(alice.conversations().unwrap().is_empty());
        assert!(alice.pending(100).unwrap().is_empty());
        assert!(!alice.can_dispatch(queued.parse().unwrap()).unwrap());
        assert!(alice.prepare(&bob.peer_id(), "blocked").is_err());
        assert!(alice.import_contact(&bob.peer_id(), &old_contact).is_err());
        assert!(alice.receive_friend_decision(&decision).is_err());
        assert!(alice.authorize_friend(&bob.peer_id()).is_err());
        assert!(!Contact::read(&alice.root.join("self.contact"))
            .unwrap()
            .verify(alice.owner(), &alice.scope, now_ms().unwrap())
            .unwrap()
            .senders
            .contains(&bob.owner()));
        alice.reopen_friend(&bob.peer_id()).unwrap();
        assert!(alice.conversations().unwrap().is_empty());
        assert!(alice.receive_friend_decision(&decision).is_err());
        assert!(!alice.can_dispatch(queued.parse().unwrap()).unwrap());
        assert!(alice.prepare(&bob.peer_id(), "not yet friends").is_err());
        std::fs::remove_dir_all(root).unwrap();
    }
}
