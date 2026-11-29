//! Shared foreground lifecycle for native UI clients and terminal sender queue.
use crate::{
    client::Client,
    delivery::DeliveryState,
    discovery::{self, LabScope},
    offline_crypto::Contact,
};
use anyhow::{ensure, Result};
use libp2p::{Multiaddr, PeerId};
use std::{
    collections::HashMap,
    net::Ipv4Addr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{sync::mpsc, task::JoinHandle};
pub(crate) async fn sender_worker(
    client: Client,
    seeds: Vec<String>,
    mut wake: mpsc::Receiver<()>,
) {
    let mut next: HashMap<String, (Instant, u64)> = HashMap::new();
    loop {
        let pending = match client.pending(100) {
            Ok(p) => p,
            Err(e) => {
                diag_eprintln!("QUEUE_ERROR {e:#}");
                vec![]
            }
        };
        let now = Instant::now();
        next.retain(|id, _| pending.iter().any(|p| p.id.to_string() == *id));
        if let Some(item) = pending
            .into_iter()
            .find(|p| next.get(&p.id.to_string()).is_none_or(|(t, _)| *t <= now))
        {
            let id = item.id.to_string();
            let previous = next.get(&id).map(|(_, d)| *d).unwrap_or(1);
            let operation = async {
                if item.state == DeliveryState::StoredAwaitingReceipt {
                    client.refresh(&id).await
                } else {
                    client.dispatch(&id, seeds.clone()).await
                }
            };
            let delay = match tokio::time::timeout(Duration::from_secs(90), operation).await {
                Ok(Ok(s)) => {
                    if s.state != item.state || s.storage_receipts != item.storage_receipts {
                        diag_println!(
                            "STATUS {} {} replicas={}/{}",
                            s.id,
                            serde_json::to_value(s.state)
                                .ok()
                                .and_then(|v| v.as_str().map(str::to_owned))
                                .unwrap_or_default(),
                            s.storage_receipts,
                            s.expected_replicas
                        );
                    }
                    match s.state {
                        DeliveryState::Delivered | DeliveryState::Expired => 1,
                        DeliveryState::StoredAwaitingReceipt => 5,
                        _ => (previous * 2).min(60),
                    }
                }
                Ok(Err(e)) => {
                    diag_eprintln!("SEND_RETRY {id}: {e:#}");
                    (previous * 2).min(60)
                }
                Err(_) => {
                    diag_eprintln!("SEND_DEADLINE {id}");
                    (previous * 2).min(60)
                }
            };
            next.insert(id, (Instant::now() + Duration::from_secs(delay), delay));
            continue;
        }
        tokio::select! {
            _=tokio::time::sleep(Duration::from_secs(1))=>{},
            v=wake.recv()=>if v.is_none(){return;}else{
                // Explicit retry accelerates pending messages, not receipt
                // polling. Rate remains bounded by sequential dispatch.
                next.retain(|_,(t,_)|*t<=Instant::now());
            }
        }
    }
}

pub(crate) async fn social_worker(client: Client, nodes: Vec<Multiaddr>) {
    loop {
        let _ = tokio::time::timeout(Duration::from_secs(90), client.social_cycle(&nodes)).await;
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}
pub(crate) async fn file_worker(client: Client, nodes: Vec<String>) {
    loop {
        let _ = tokio::time::timeout(Duration::from_secs(90), client.file_cycle(&nodes)).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}
pub struct ClientRuntime {
    receiver: JoinHandle<()>,
    sender: JoinHandle<()>,
    social: Option<JoinHandle<()>>,
    file: Option<JoinHandle<()>>,
    wake: mpsc::Sender<()>,
    state: Arc<Mutex<String>>,
}
impl ClientRuntime {
    // Called inside an existing Tokio runtime (CLI or FRB).
    pub fn start(
        client: Client,
        ips: Vec<String>,
        bootstrap: Vec<String>,
        relays: Vec<String>,
    ) -> Result<Self> {
        Self::start_with_social(client, ips, bootstrap, relays, vec![])
    }
    pub fn start_with_social(
        client: Client,
        ips: Vec<String>,
        bootstrap: Vec<String>,
        relays: Vec<String>,
        social_nodes: Vec<String>,
    ) -> Result<Self> {
        Self::start_full(client, ips, bootstrap, relays, social_nodes, vec![])
    }
    pub fn start_full(
        client: Client,
        ips: Vec<String>,
        bootstrap: Vec<String>,
        relays: Vec<String>,
        social_nodes: Vec<String>,
        file_nodes: Vec<String>,
    ) -> Result<Self> {
        client.require_legacy_transport()?;
        let file_nodes = if file_nodes.is_empty() {
            vec![]
        } else {
            client.file_nodes(&file_nodes)?
        };
        let social_addresses = if social_nodes.is_empty() {
            vec![]
        } else {
            client.social_nodes(&social_nodes)?
        };
        ensure!(
            bootstrap.len() <= 8 && relays.len() <= 8,
            "Too many seeds or relays"
        );
        let scope = LabScope::new(
            ips.iter()
                .map(|x| x.parse())
                .collect::<Result<Vec<Ipv4Addr>, _>>()?,
        )?;
        let local: PeerId = client.peer_id().parse()?;
        let seeds = bootstrap
            .iter()
            .map(|x| x.parse())
            .collect::<Result<Vec<Multiaddr>, _>>()?;
        if !seeds.is_empty() {
            discovery::validate_bootstraps(&scope, local, &seeds)?;
        }
        let routes = relays
            .iter()
            .map(|x| x.parse())
            .collect::<Result<Vec<Multiaddr>, _>>()?;
        for addr in &routes {
            ensure!(
                scope.permits(addr, false) && crate::offline_crypto::peer(addr)? != local,
                "Invalid scoped relay"
            );
        }
        let _: Contact = serde_json::from_str(&client.export_contact()?)?;
        let state = Arc::new(Mutex::new("starting".into()));
        let receive_state = state.clone();
        let receiving = client.clone();
        let receiver = tokio::spawn(async move {
            if routes.is_empty() {
                let mut delay = 1;
                loop {
                    let result =
                        tokio::time::timeout(Duration::from_secs(90), receiving.sync()).await;
                    let text = if matches!(result, Ok(Ok(()))) {
                        delay = 3;
                        "mailbox_sync"
                    } else {
                        delay = (delay * 2).min(60);
                        "sync_retry"
                    };
                    *receive_state.lock().expect("state mutex") = text.into();
                    tokio::time::sleep(Duration::from_secs(delay)).await;
                }
            } else {
                loop {
                    let revision = receiving.export_contact();
                    *receive_state.lock().expect("state mutex") = "receiving".into();
                    let operation = receiving.receive(None, routes.clone(), seeds.clone());
                    tokio::pin!(operation);
                    let mut check = tokio::time::interval(Duration::from_secs(2));
                    check.tick().await;
                    let result = loop {
                        tokio::select! {
                            result=&mut operation=>break Some(result),
                            _=check.tick()=>{
                                if receiving.export_contact().ok()!=revision.as_ref().ok().cloned(){break None;}
                            }
                        }
                    };
                    if let Some(result) = result {
                        *receive_state.lock().expect("state mutex") = match result {
                            Ok(()) => "receiver_stopped".into(),
                            Err(e) => format!("receiver_error: {e:#}"),
                        };
                        tokio::time::sleep(Duration::from_secs(3)).await;
                    }
                }
            }
        });
        let (wake, rx) = mpsc::channel(1);
        let social = if social_addresses.is_empty() {
            None
        } else {
            Some(tokio::spawn(social_worker(
                client.clone(),
                social_addresses,
            )))
        };
        let file = if file_nodes.is_empty() {
            None
        } else {
            Some(tokio::spawn(file_worker(client.clone(), file_nodes)))
        };
        let sender = tokio::spawn(sender_worker(client, bootstrap, rx));
        Ok(Self {
            receiver,
            sender,
            social,
            file,
            wake,
            state,
        })
    }
    pub async fn quiesce(mut self) {
        self.receiver.abort();
        self.sender.abort();
        if let Some(t) = &self.social {
            t.abort();
        }
        if let Some(t) = &self.file {
            t.abort();
        }
        let _ = (&mut self.receiver).await;
        let _ = (&mut self.sender).await;
        if let Some(t) = &mut self.social {
            let _ = t.await;
        }
        if let Some(t) = &mut self.file {
            let _ = t.await;
        }
    }
    pub fn state(&self) -> String {
        self.state.lock().expect("state mutex").clone()
    }
    pub fn wake(&self) {
        let _ = self.wake.try_send(());
    }
}
impl Drop for ClientRuntime {
    fn drop(&mut self) {
        self.receiver.abort();
        self.sender.abort();
        if let Some(task) = &self.file {
            task.abort();
        }
        if let Some(task) = &self.social {
            task.abort();
        }
    }
}
pub fn quiet_client_diagnostics() {
    crate::diagnostics::set_enabled(false);
}
