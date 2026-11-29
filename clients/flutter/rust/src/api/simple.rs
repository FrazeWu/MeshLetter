//! Thin typed adapter: no secrets, storage or protocol logic implemented in Dart.
use anyhow::Result;
use p2pchat::{client::Client,delivery::DeliveryStatus,runtime::ClientRuntime};
use std::{collections::HashMap,sync::{Mutex,OnceLock}};
use std::path::PathBuf;

pub struct ConversationDto {
    pub peer: String,
    pub username: Option<String>,
    pub display_name: Option<String>,
    pub can_send: bool,
}

pub struct MessageDto {
    pub id: String,
    pub outgoing: bool,
    pub text: Option<String>,
    pub file_name: Option<String>,
    pub file_size: u32,
    pub file_parts_done: u32,
    pub file_parts_total: u32,
    pub timestamp_ms: String,
    pub state: String,
    pub storage_receipts: u32,
    pub expected_replicas: u32,
}

pub struct StatusDto {
    pub id: String,
    pub state: String,
    pub storage_receipts: u32,
    pub expected_replicas: u32,
}
fn client(root: String, lab_ips: Vec<String>) -> Result<Client> {
    Client::open(PathBuf::from(root), lab_ips)
}
fn status(s:DeliveryStatus)->StatusDto{
    use p2pchat::delivery::DeliveryState::*;
    let state=match s.state{
        Pending=>"pending",PartialStorage=>"partial_storage",StoredAwaitingReceipt=>"stored_awaiting_receipt",Delivered=>"delivered",Expired=>"expired"
    };
    StatusDto{id:s.id.to_string(),state:state.into(),storage_receipts:s.storage_receipts as u32,expected_replicas:s.expected_replicas as u32}
}
pub fn local_peer(root:String,lab_ips:Vec<String>)->Result<String>{
    Ok(client(root,lab_ips)?.peer_id())
}
pub fn create_descriptor(root:String,lab_ips:Vec<String>,mailboxes:Vec<String>,senders:Vec<String>)->Result<String>{
    client(root,lab_ips)?.create_contact(mailboxes,senders)
}
pub fn export_descriptor(root:String,lab_ips:Vec<String>)->Result<String>{
    client(root,lab_ips)?.export_contact()
}
pub fn import_descriptor(root:String,lab_ips:Vec<String>,expected_peer:String,descriptor:String)->Result<String>{
    client(root,lab_ips)?.import_contact(&expected_peer,&descriptor)
}
pub fn conversations(root:String,lab_ips:Vec<String>)->Result<Vec<ConversationDto>>{
    Ok(client(root,lab_ips)?.conversations()?.into_iter().map(|c|ConversationDto{peer:c.peer,username:c.username,display_name:c.display_name,can_send:c.can_send}).collect())
}
pub fn prepare_message(root:String,lab_ips:Vec<String>,peer:String,text:String)->Result<String>{
    client(root,lab_ips)?.prepare(&peer,&text)
}
pub async fn dispatch_message(root:String,lab_ips:Vec<String>,id:String,bootstrap:Vec<String>)->Result<StatusDto>{
    Ok(status(client(root,lab_ips)?.dispatch(&id,bootstrap).await?))
}
pub async fn refresh_message(root:String,lab_ips:Vec<String>,id:String)->Result<StatusDto>{
    Ok(status(client(root,lab_ips)?.refresh(&id).await?))
}
pub async fn sync_inbox(root:String,lab_ips:Vec<String>)->Result<()>{
    client(root,lab_ips)?.sync().await
}
pub fn history(root:String,lab_ips:Vec<String>,peer:String)->Result<Vec<MessageDto>>{
    Ok(client(root,lab_ips)?.history(&peer)?.into_iter().map(|m|MessageDto{
        id:m.id,outgoing:m.outgoing,text:m.text,file_name:m.file_name,file_size:m.file_size as u32,file_parts_done:m.file_parts_done as u32,file_parts_total:m.file_parts_total as u32,timestamp_ms:m.timestamp_ms.to_string(),state:m.state,
        storage_receipts:m.storage_receipts as u32,expected_replicas:m.expected_replicas as u32
    }).collect())
}
#[flutter_rust_bridge::frb(init)]
pub fn init_app() {
    flutter_rust_bridge::setup_default_user_utils();
    p2pchat::runtime::quiet_client_diagnostics();
}

pub fn local_handle(root:String,lab_ips:Vec<String>)->Result<String>{
    client(root,lab_ips)?.handle()
}
pub fn set_username(root:String,lab_ips:Vec<String>,username:String)->Result<String>{
    client(root,lab_ips)?.set_username(&username)
}
pub fn friend_card(root:String,lab_ips:Vec<String>)->Result<String>{
    client(root,lab_ips)?.friend_card()
}
pub fn authorize_friend(root:String,lab_ips:Vec<String>,peer:String)->Result<String>{
    client(root,lab_ips)?.authorize_friend(&peer)
}
pub fn prepare_file(root:String,lab_ips:Vec<String>,peer:String,name:String,bytes:Vec<u8>)->Result<String>{
    client(root,lab_ips)?.prepare_file(&peer,&name,&bytes)
}
pub fn attachment_bytes(root:String,lab_ips:Vec<String>,peer:String,id:String)->Result<Vec<u8>>{
    client(root,lab_ips)?.attachment_bytes(&peer,&id)
}
fn sessions()->&'static Mutex<HashMap<String,ClientRuntime>>{
    static SESSIONS:OnceLock<Mutex<HashMap<String,ClientRuntime>>>=OnceLock::new();
    SESSIONS.get_or_init(||Mutex::new(HashMap::new()))
}
pub async fn start_session(root:String,lab_ips:Vec<String>,bootstrap:Vec<String>,relays:Vec<String>)->Result<String>{
    let c=client(root.clone(),lab_ips.clone())?;
    let mut map=sessions().lock().map_err(|_|anyhow::anyhow!("Session state poisoned"))?;
    anyhow::ensure!(map.contains_key(&root)||map.len()<4,"Too many local sessions");
    map.remove(&root);
    let session=ClientRuntime::start(c,lab_ips,bootstrap,relays)?;
    let state=session.state();
    map.insert(root,session);
    Ok(state)
}
pub fn stop_session(root:String)->Result<()>{
    device_link_stop(root.clone())?;
    sessions().lock().map_err(|_|anyhow::anyhow!("Session state poisoned"))?.remove(&root);
    Ok(())
}
pub fn session_state(root:String)->Result<String>{
    Ok(sessions().lock().map_err(|_|anyhow::anyhow!("Session state poisoned"))?.get(&root).map(ClientRuntime::state).unwrap_or("not_configured".into()))
}
pub fn wake_session(root:String)->Result<()>{
    if let Some(session)=sessions().lock().map_err(|_|anyhow::anyhow!("Session state poisoned"))?.get(&root){session.wake();}
    Ok(())
}

pub struct FriendRequestDto {
    pub id:String,
    pub peer:String,
    pub outgoing:bool,
    pub state:String,
}
pub fn create_friend_request(root:String,lab_ips:Vec<String>,target:String)->Result<String>{
    client(root,lab_ips)?.create_friend_request(&target)
}
pub fn receive_friend_request(root:String,lab_ips:Vec<String>,expected:String,event:String)->Result<String>{
    client(root,lab_ips)?.receive_friend_request(&expected,&event)
}
pub fn friend_requests(root:String,lab_ips:Vec<String>)->Result<Vec<FriendRequestDto>>{
    Ok(client(root,lab_ips)?.friend_requests()?.into_iter().map(|r|FriendRequestDto{id:r.id,peer:r.peer,outgoing:r.outgoing,state:r.state}).collect())
}
pub fn decide_friend_request(root:String,lab_ips:Vec<String>,id:String,accept:bool)->Result<String>{
    client(root,lab_ips)?.decide_friend_request(&id,accept)
}
pub fn receive_friend_decision(root:String,lab_ips:Vec<String>,event:String)->Result<String>{
    client(root,lab_ips)?.receive_friend_decision(&event)
}
pub fn export_friend_event(root:String,lab_ips:Vec<String>,id:String)->Result<String>{
    client(root,lab_ips)?.export_friend_event(&id)
}

pub struct UserSearchDto {pub handle:String,pub peer:String,pub username:String,pub display_name:Option<String>}
pub async fn find_users(root:String,lab_ips:Vec<String>,social_nodes:Vec<String>,query:String)->Result<Vec<UserSearchDto>>{
    Ok(client(root,lab_ips)?.find_users(social_nodes,&query).await?.into_iter().map(|p|UserSearchDto{handle:p.handle,peer:p.peer,username:p.username,display_name:p.display_name}).collect())
}
pub async fn network_friend_request(root:String,lab_ips:Vec<String>,social_nodes:Vec<String>,target:String)->Result<String>{
    client(root,lab_ips)?.network_friend_request(social_nodes,&target).await
}
pub fn network_friend_decision(root:String,lab_ips:Vec<String>,id:String,accept:bool)->Result<String>{
    client(root,lab_ips)?.network_friend_decision(&id,accept)
}
pub async fn start_session_social(root:String,lab_ips:Vec<String>,bootstrap:Vec<String>,relays:Vec<String>,social_nodes:Vec<String>)->Result<String>{
    let c=client(root.clone(),lab_ips.clone())?;
    let mut map=sessions().lock().map_err(|_|anyhow::anyhow!("Session state poisoned"))?;
    anyhow::ensure!(map.contains_key(&root)||map.len()<4,"Too many local sessions");
    map.remove(&root);
    let session=ClientRuntime::start_with_social(c,lab_ips,bootstrap,relays,social_nodes)?;
    let state=session.state();map.insert(root,session);Ok(state)
}

pub struct FriendPolicyDto {pub peer:String,pub state:String}
pub fn friend_policy(root:String,lab_ips:Vec<String>)->Result<Vec<FriendPolicyDto>>{
    Ok(client(root,lab_ips)?.friend_policy()?.into_iter().map(|(peer,state)|FriendPolicyDto{peer,state}).collect())
}
pub fn revoke_friend(root:String,lab_ips:Vec<String>,peer:String,block:bool)->Result<String>{
    client(root,lab_ips)?.revoke_friend(&peer,block)
}
pub fn reopen_friend(root:String,lab_ips:Vec<String>,peer:String)->Result<String>{
    client(root,lab_ips)?.reopen_friend(&peer)
}

pub fn prepare_large_file(root:String,lab_ips:Vec<String>,peer:String,name:String,bytes:Vec<u8>,file_nodes:Vec<String>)->Result<String>{
    client(root,lab_ips)?.prepare_large_file(&peer,&name,&bytes,file_nodes)
}
pub fn accept_large_file(root:String,lab_ips:Vec<String>,peer:String,id:String,file_nodes:Vec<String>)->Result<()>{
    client(root,lab_ips)?.accept_large_file(&peer,&id,file_nodes)
}
pub fn cancel_large_file(root:String,lab_ips:Vec<String>,peer:String,id:String)->Result<()>{
    client(root,lab_ips)?.cancel_large_file(&peer,&id)
}
pub async fn start_session_full(root:String,lab_ips:Vec<String>,bootstrap:Vec<String>,relays:Vec<String>,social_nodes:Vec<String>,file_nodes:Vec<String>)->Result<String>{
    let c=client(root.clone(),lab_ips.clone())?;
    let mut map=sessions().lock().map_err(|_|anyhow::anyhow!("Session state poisoned"))?;
    anyhow::ensure!(map.contains_key(&root)||map.len()<4,"Too many local sessions");
    map.remove(&root);
    let session=ClientRuntime::start_full(c,lab_ips,bootstrap,relays,social_nodes,file_nodes)?;
    let state=session.state();map.insert(root,session);Ok(state)
}

// Local-only account authentication. No passwords or key material are logged.
pub struct VaultInfoDto {
    pub state:String,
    pub id:Option<String>,
    pub peer:Option<String>,
    pub native:bool,
    pub plaintext_remaining:bool,
}
pub fn vault_info(root:String)->Result<VaultInfoDto>{
    let v=p2pchat::vault::info(&PathBuf::from(root))?;
    Ok(VaultInfoDto{state:v.state,id:v.id,peer:v.peer,native:v.native,plaintext_remaining:v.plaintext_remaining})
}
pub fn new_vault_id()->String{p2pchat::vault::new_id()}
pub fn new_recovery_code()->String{p2pchat::vault::recovery_code()}
pub fn enroll_vault(root:String,id:String,password:String,native:Option<Vec<u8>>)->Result<String>{
    let password=zeroize::Zeroizing::new(password);
    let native=native.map(zeroize::Zeroizing::new);
    p2pchat::vault::enroll(&PathBuf::from(root),&id,&password,native.as_ref().map(|v|v.as_slice()))
}
pub fn unlock_vault(root:String,password:Option<String>,native:Option<Vec<u8>>)->Result<String>{
    let password=password.map(zeroize::Zeroizing::new);
    let native=native.map(zeroize::Zeroizing::new);
    p2pchat::vault::unlock(&PathBuf::from(root),password.as_ref().map(|p|p.as_str()),native.as_ref().map(|v|v.as_slice()))
}
pub fn cleanup_legacy_keys(root:String)->Result<u32>{
    Ok(p2pchat::vault::remove_legacy_keys(&PathBuf::from(root))? as u32)
}
pub fn backup_vault(root:String,output:String)->Result<()>{
    p2pchat::vault::export(&PathBuf::from(root),&PathBuf::from(output))
}

pub fn restore_vault(root:String,backup:String,password:String)->Result<String>{
    let password=zeroize::Zeroizing::new(password);
    {let root=PathBuf::from(root);let peer=p2pchat::vault::restore(&root,&PathBuf::from(backup),&password)?;p2pchat::device::fence_key_only_recovery(&root)?;Ok(peer)}
}

pub fn local_display_name(root:String,lab_ips:Vec<String>)->Result<Option<String>>{
    client(root,lab_ips)?.display_name()
}
pub fn set_display_name(root:String,lab_ips:Vec<String>,display_name:String)->Result<String>{
    client(root,lab_ips)?.set_display_name(&display_name)
}

// Device administration checkpoint. Pairing records are public signed
// metadata, never private keys. Secondary profiles cannot enter chat yet.
pub struct DeviceRequestDto {
    pub account:String,
    pub device:String,
    pub label:String,
    pub fingerprint:String,
    pub expires_ms:String,
}
pub struct DeviceInfoDto {
    pub account:String,
    pub device:String,
    pub label:String,
    pub state:String,
    pub sequence:String,
    pub expires_ms:String,
}
fn device_info(v:p2pchat::device::DeviceInfo)->DeviceInfoDto{
    DeviceInfoDto{account:v.account,device:v.device,label:v.label,state:v.state,sequence:v.sequence.to_string(),expires_ms:v.expires_ms.to_string()}
}
pub fn device_list(root:String)->Result<Vec<DeviceInfoDto>>{
    Ok(p2pchat::device::list(&PathBuf::from(root))?.into_iter().map(device_info).collect())
}
pub fn device_inspect_request(root:String,path:String)->Result<DeviceRequestDto>{
    let account=p2pchat::vault::info(&PathBuf::from(root))?.peer.ok_or_else(||anyhow::anyhow!("No protected account"))?;
    let v=p2pchat::device::inspect_request(&p2pchat::device::read_record(&PathBuf::from(path))?,&account)?;
    Ok(DeviceRequestDto{account:v.account,device:v.device,label:v.label,fingerprint:v.fingerprint,expires_ms:v.expires_ms.to_string()})
}
pub fn device_authorize(root:String,path:String,fingerprint:String)->Result<String>{
    p2pchat::device::authorize(&PathBuf::from(root),&p2pchat::device::read_record(&PathBuf::from(path))?,&fingerprint)
}
pub fn device_revoke(root:String,device:String)->Result<String>{
    p2pchat::device::revoke(&PathBuf::from(root),&device)
}
pub fn device_refresh(root:String)->Result<String>{
    p2pchat::device::refresh(&PathBuf::from(root))
}
pub fn device_export(root:String)->Result<String>{
    p2pchat::device::export_registry(&PathBuf::from(root))
}
pub fn device_write_record(path:String,record:String)->Result<()>{
    p2pchat::device::write_record(&PathBuf::from(path),&record)
}
pub fn device_create_request(dir:String,account:String,label:String,password:String)->Result<String>{
    let password=zeroize::Zeroizing::new(password);
    p2pchat::device::create_request(&PathBuf::from(dir),&account,&label,&password)
}
pub fn device_import_registry(dir:String,record:String)->Result<DeviceInfoDto>{
    Ok(device_info(p2pchat::device::import_registry(&PathBuf::from(dir),&record)?))
}
pub fn device_status(dir:String)->Result<DeviceInfoDto>{
    Ok(device_info(p2pchat::device::status(&PathBuf::from(dir))?))
}

// User-initiated, private-scope, bounded foreground device link.
pub struct DeviceLinkDto{pub state:String,pub address:Option<String>,pub route:Option<String>,pub error:Option<String>}
fn links()->&'static Mutex<HashMap<String,p2pchat::device_link::LinkRuntime>>{
    static LINKS:OnceLock<Mutex<HashMap<String,p2pchat::device_link::LinkRuntime>>>=OnceLock::new();
    LINKS.get_or_init(||Mutex::new(HashMap::new()))
}
fn link_dto(v:p2pchat::device_link::LinkState)->DeviceLinkDto{
    DeviceLinkDto{state:v.state,address:v.address,route:v.route,error:v.error}
}
pub async fn device_link_start(root:String,lab_ips:Vec<String>,listen:String,share_history:bool,allow_send:bool)->Result<DeviceLinkDto>{
    if allow_send{
        anyhow::ensure!(sessions().lock().map_err(|_|anyhow::anyhow!("Session state poisoned"))?.contains_key(&root),"Start the account chat session before permitting device sends");
    }
    let mut map=links().lock().map_err(|_|anyhow::anyhow!("Device link state poisoned"))?;
    anyhow::ensure!(!map.get(&root).is_some_and(|s|!s.finished()),"Device link already running");
    map.retain(|_,s|!s.finished());
    anyhow::ensure!(map.len()<4,"Too many device links");
    let session=p2pchat::device_link::LinkRuntime::start(PathBuf::from(&root),lab_ips,&listen,share_history,allow_send,1800)?;
    let state=link_dto(session.state());
    map.insert(root,session);
    Ok(state)
}
pub fn device_link_state(root:String)->Result<DeviceLinkDto>{
    Ok(links().lock().map_err(|_|anyhow::anyhow!("Device link state poisoned"))?.get(&root).map(|s|link_dto(s.state())).unwrap_or(DeviceLinkDto{state:"stopped".into(),address:None,route:None,error:None}))
}
pub fn device_link_stop(root:String)->Result<()>{
    links().lock().map_err(|_|anyhow::anyhow!("Device link state poisoned"))?.remove(&root);
    Ok(())
}

// Root-offline workspace. Core owns every encrypted record, profile lock,
// authorization check and network operation; Dart only renders snapshots.
fn workspaces()->&'static Mutex<HashMap<String,std::sync::Arc<p2pchat::direct_device::WorkspaceRuntime>>>{
    static WORKSPACES:OnceLock<Mutex<HashMap<String,std::sync::Arc<p2pchat::direct_device::WorkspaceRuntime>>>>=OnceLock::new();
    WORKSPACES.get_or_init(||Mutex::new(HashMap::new()))
}
fn workspace_handle(root:&str)->Result<Option<std::sync::Arc<p2pchat::direct_device::WorkspaceRuntime>>>{
    Ok(workspaces().lock().map_err(|_|anyhow::anyhow!("Workspace state poisoned"))?.get(root).cloned())
}
pub fn direct_issue_grant(root:String,device:String,friend:String,lab_ips:Vec<String>)->Result<String>{
    p2pchat::direct_device::issue_grant(&PathBuf::from(root),&device,&friend,lab_ips)
}
pub fn direct_write_grant(path:String,record:String)->Result<()>{
    p2pchat::direct_device::write_grant(&PathBuf::from(path),&record)
}
pub fn direct_request_info(root:String)->Result<DeviceRequestDto>{
    let v=p2pchat::device::request_info(&PathBuf::from(root))?;
    Ok(DeviceRequestDto{account:v.account,device:v.device,label:v.label,fingerprint:v.fingerprint,expires_ms:v.expires_ms.to_string()})
}
pub fn direct_export_request(root:String)->Result<String>{
    p2pchat::device::request_info(&PathBuf::from(&root))?;
    p2pchat::device::read_record(&p2pchat::device::request_path(&PathBuf::from(root)))
}
pub fn direct_import_registry(root:String,path:String)->Result<DeviceInfoDto>{
    anyhow::ensure!(workspace_handle(&root)?.is_none_or(|w|w.finished()),"Stop the workspace before updating local authorization");
    let path=PathBuf::from(path);
    Ok(device_info(p2pchat::device::import_registry(&PathBuf::from(root),&p2pchat::device::read_record(&path)?)?))
}
pub fn direct_configure(root:String,grant:String,remote_grant:String,route:Option<String>,lab_ips:Vec<String>)->Result<String>{
    p2pchat::direct_device::configure(&PathBuf::from(root),&PathBuf::from(grant),&PathBuf::from(remote_grant),route.as_ref().map(PathBuf::from).as_deref(),lab_ips)
}
pub fn direct_configure_route(root:String,path:String,lab_ips:Vec<String>)->Result<String>{
    p2pchat::direct_device::configure_route(&PathBuf::from(root),&PathBuf::from(path),lab_ips)
}
pub fn direct_forget_peer(root:String,peer:String)->Result<()>{
    p2pchat::direct_device::forget_peer(&PathBuf::from(root),&peer)
}
pub async fn direct_workspace_start(root:String,lab_ips:Vec<String>,listen:String,bootstrap:Vec<String>,registry_discovery:bool)->Result<()>{
    let mut map=workspaces().lock().map_err(|_|anyhow::anyhow!("Workspace state poisoned"))?;
    anyhow::ensure!(map.get(&root).is_none_or(|r|r.finished()),"Device workspace already running");
    map.retain(|_,r|!r.finished());
    anyhow::ensure!(map.len()<4,"Too many independent workspaces");
    let worker=p2pchat::direct_device::WorkspaceRuntime::start(PathBuf::from(&root),lab_ips,&listen,bootstrap,registry_discovery)?;
    map.insert(root,std::sync::Arc::new(worker));
    Ok(())
}
pub async fn direct_workspace_start_sync(root:String,lab_ips:Vec<String>,listen:String,bootstrap:Vec<String>,registry_discovery:bool,account_sync:bool)->Result<()>{
    let mut map=workspaces().lock().map_err(|_|anyhow::anyhow!("Workspace state poisoned"))?;
    anyhow::ensure!(map.get(&root).is_none_or(|r|r.finished()),"Device workspace already running");
    map.retain(|_,r|!r.finished());
    anyhow::ensure!(map.len()<4,"Too many independent workspaces");
    let worker=p2pchat::direct_device::WorkspaceRuntime::start_with_sync(PathBuf::from(&root),lab_ips,&listen,bootstrap,registry_discovery,account_sync)?;
    map.insert(root,std::sync::Arc::new(worker));Ok(())
}
pub async fn direct_workspace_view(root:String,lab_ips:Vec<String>)->Result<String>{
    if let Some(worker)=workspace_handle(&root)?{
        anyhow::ensure!(!worker.finished(),"Device workspace stopped; unlock to inspect durable history");
        return worker.snapshot().await?.json()
    }
    p2pchat::direct_device::workspace(&PathBuf::from(root),lab_ips)?.json()
}
pub async fn direct_workspace_queue(root:String,peer:String,text:String)->Result<String>{
    let worker=workspace_handle(&root)?.ok_or_else(||anyhow::anyhow!("Start the workspace first"))?;
    Ok(worker.queue(peer,text).await?.to_string())
}
pub async fn direct_workspace_stop(root:String)->Result<()>{
    let worker=workspace_handle(&root)?;
    if let Some(worker)=worker{
        worker.request_stop().await?;
        workspaces().lock().map_err(|_|anyhow::anyhow!("Workspace state poisoned"))?.remove(&root);
    }
    p2pchat::vault::lock(&PathBuf::from(root))?;
    Ok(())
}

pub async fn direct_workspace_route(root:String,path:String,lab_ips:Vec<String>)->Result<String>{
    if let Some(worker)=workspace_handle(&root)?{
        return worker.update_route(PathBuf::from(path)).await
    }
    p2pchat::direct_device::configure_route(&PathBuf::from(root),&PathBuf::from(path),lab_ips)
}

pub fn device_account_bundle(root:String,friend:String,lab_ips:Vec<String>)->Result<String>{
    p2pchat::device::account_bundle(&PathBuf::from(root),&friend,lab_ips)
}
pub fn device_write_account_bundle(path:String,record:String)->Result<()>{
    p2pchat::device::write_account_bundle(&PathBuf::from(path),&record)
}
pub fn direct_configure_account(root:String,own:String,remote:String,lab_ips:Vec<String>)->Result<String>{
    p2pchat::direct_device::configure_account(&PathBuf::from(root),&PathBuf::from(own),&PathBuf::from(remote),lab_ips)
}
pub async fn direct_workspace_queue_account(root:String,account:String,text:String)->Result<String>{
    let worker=workspace_handle(&root)?.ok_or_else(||anyhow::anyhow!("Start the workspace first"))?;
    Ok(worker.queue_account(account,text).await?.to_string())
}
pub async fn device_publish_registry(root:String,lab_ips:Vec<String>,bootstrap:Vec<String>)->Result<String>{
    Ok(p2pchat::device::publish_registry(&PathBuf::from(root),lab_ips,bootstrap).await?.to_string())
}
pub async fn direct_sync_registry(root:String,account:Option<String>,lab_ips:Vec<String>,bootstrap:Vec<String>)->Result<bool>{
    p2pchat::direct_device::sync_registry(&PathBuf::from(root),account,lab_ips,bootstrap).await
}

pub fn direct_mailbox_export(root:String,lab_ips:Vec<String>,mailboxes:Vec<String>)->Result<String>{
    p2pchat::direct_device::export_mailbox(&PathBuf::from(root),lab_ips,mailboxes)
}
pub fn direct_mailbox_write(path:String,record:String)->Result<()>{
    p2pchat::direct_device::write_mailbox(&PathBuf::from(path),&record)
}
pub fn direct_mailbox_import(root:String,path:String,lab_ips:Vec<String>)->Result<String>{
    p2pchat::direct_device::import_mailbox(&PathBuf::from(root),&PathBuf::from(path),lab_ips)
}

pub async fn quiesce_root(root:String,lock:bool)->Result<()>{
    let link=links().lock().map_err(|_|anyhow::anyhow!("Device link state poisoned"))?.remove(&root);
    if let Some(link)=link{link.quiesce().await;}
    let session=sessions().lock().map_err(|_|anyhow::anyhow!("Session state poisoned"))?.remove(&root);
    if let Some(session)=session{session.quiesce().await;}
    if lock&&std::path::Path::new(&root).is_dir(){p2pchat::vault::lock(&PathBuf::from(root))?;}
    Ok(())
}
pub fn profile_backup(root:String,output:String,password:String)->Result<u32>{
    let password=zeroize::Zeroizing::new(password);
    anyhow::ensure!(!sessions().lock().map_err(|_|anyhow::anyhow!("Session state poisoned"))?.contains_key(&root),"Stop root session first");
    anyhow::ensure!(links().lock().map_err(|_|anyhow::anyhow!("Link state poisoned"))?.get(&root).is_none_or(|r|r.finished()),"Stop device link first");
    Ok(p2pchat::profile_backup::export(&PathBuf::from(root),&PathBuf::from(output),&password)? as u32)
}
pub fn profile_restore(root:String,backup:String,password:String,latest_registry:Option<String>,role:String)->Result<String>{
    let password=zeroize::Zeroizing::new(password);
    p2pchat::profile_backup::restore_role(&PathBuf::from(root),&PathBuf::from(backup),&password,latest_registry.map(PathBuf::from).as_deref(),Some(&role))
}
pub fn root_recover_registry(root:String,path:String)->Result<()>{
    p2pchat::device::recover_root_registry(&PathBuf::from(root),&p2pchat::device::read_record(&PathBuf::from(path))?)
}
pub fn migrate_root_device(root:String,dir:String,label:String,password:String,lab_ips:Vec<String>,history:bool)->Result<String>{
    let password=zeroize::Zeroizing::new(password);
    anyhow::ensure!(!sessions().lock().map_err(|_|anyhow::anyhow!("Session state poisoned"))?.contains_key(&root),"Stop root session before migration");
    anyhow::ensure!(links().lock().map_err(|_|anyhow::anyhow!("Link state poisoned"))?.get(&root).is_none_or(|r|r.finished()),"Stop device link before migration");
    Ok(serde_json::to_string(&p2pchat::direct_device::migrate_root(&PathBuf::from(root),&PathBuf::from(dir),&label,&password,lab_ips,history)?)?)
}
pub fn direct_import_own_offer(root:String,path:String,lab_ips:Vec<String>)->Result<String>{
    p2pchat::direct_device::import_own_offer(&PathBuf::from(root),&PathBuf::from(path),lab_ips)
}
pub fn device_inspect_request_text(root:String,record:String)->Result<DeviceRequestDto>{
    let account=p2pchat::vault::info(&PathBuf::from(root))?.peer.ok_or_else(||anyhow::anyhow!("No protected account"))?;
    let v=p2pchat::device::inspect_request(&record,&account)?;
    Ok(DeviceRequestDto{account:v.account,device:v.device,label:v.label,fingerprint:v.fingerprint,expires_ms:v.expires_ms.to_string()})
}
pub fn device_authorize_text(root:String,record:String,fingerprint:String)->Result<String>{
    p2pchat::device::authorize(&PathBuf::from(root),&record,&fingerprint)
}
pub fn direct_import_registry_text(root:String,record:String)->Result<DeviceInfoDto>{
    anyhow::ensure!(workspace_handle(&root)?.is_none_or(|w|w.finished()),"Stop workspace first");
    Ok(device_info(p2pchat::device::import_registry(&PathBuf::from(root),&record)?))
}

pub fn root_authority_only(root:String)->bool{p2pchat::device::root_authority_only(&PathBuf::from(root))}
pub fn set_root_authority_only(root:String,enabled:bool)->Result<()>{
    anyhow::ensure!(!sessions().lock().map_err(|_|anyhow::anyhow!("Session state poisoned"))?.contains_key(&root),"Stop legacy session first");
    anyhow::ensure!(links().lock().map_err(|_|anyhow::anyhow!("Link state poisoned"))?.get(&root).is_none_or(|r|r.finished()),"Stop device link first");
    p2pchat::device::set_root_authority_only(&PathBuf::from(root),enabled)
}
