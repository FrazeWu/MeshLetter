//! Real full-duplex terminal workspace, sharing the GUI's core runtime.
use crate::direct_device::{WorkspaceRuntime, WorkspaceView};
use anyhow::{ensure, Context, Result};
use rustyline::{error::ReadlineError, DefaultEditor, ExternalPrinter};
use std::{
    collections::HashMap,
    io::{IsTerminal, Write},
    path::PathBuf,
    time::Duration,
};
fn select(view: &WorkspaceView, value: &str) -> Result<String> {
    if let Ok(n) = value.parse::<usize>() {
        return Ok(view
            .peers
            .get(n.checked_sub(1).context("Invalid selection")?)
            .context("No such device")?
            .device
            .clone());
    }
    let matches = view
        .peers
        .iter()
        .filter(|p| p.device == value || p.account == value)
        .collect::<Vec<_>>();
    ensure!(
        matches.len() == 1,
        "Use an unambiguous device PeerID or list index"
    );
    Ok(matches[0].device.clone())
}
fn peers(view: &WorkspaceView) -> Vec<String> {
    let mut lines = view
        .peers
        .iter()
        .enumerate()
        .map(|(i, p)| format!("{}  {}  device={}  {}", i + 1, p.account, p.device, p.state))
        .collect::<Vec<_>>();
    lines.push(format!(
        "ACCOUNT_SYNC rows={} complete_devices={}",
        view.synchronized_rows, view.synced_devices
    ));
    lines.extend(
        view.legacy_contacts
            .iter()
            .filter(|(a, _)| !view.account_targets.contains_key(*a))
            .map(|(a, n)| format!("ARCHIVED_CONTACT {} {} (/account {a})", n.escape_debug(), a)),
    );
    lines.extend(
        view.pending_offers
            .iter()
            .map(|a| format!("PENDING_FRIEND_OFFER {a}")),
    );
    lines.extend(view.account_targets.iter().map(|(a, targets)| {
        format!(
            "ACCOUNT {a} devices={} (select /account {a})",
            targets.len()
        )
    }));
    lines
}
fn updates(
    view: &WorkspaceView,
    seen: &mut HashMap<String, String>,
    selected: Option<&str>,
    replay: bool,
    account: Option<&str>,
) -> Vec<String> {
    let mut lines = Vec::new();
    for m in &view.messages {
        if account == Some(m.account.as_str()) {
            continue;
        }
        let key = format!("{}:{}:{}", m.device, m.outgoing, m.id);
        let changed = seen.get(&key) != Some(&m.state);
        if (replay || changed) && (selected == Some(m.device.as_str()) || !m.outgoing) {
            lines.push(format!(
                "{} {} {} {} {}",
                if m.outgoing { "ME" } else { "PEER" },
                m.id,
                m.state,
                m.device,
                m.text.escape_debug()
            ));
        }
        seen.insert(key, m.state.clone());
    }
    if let Some(account) = account {
        for m in view
            .account_messages
            .iter()
            .filter(|m| m.account == account)
        {
            let key = format!("account:{}:{}:{}", m.sender_device, m.outgoing, m.id);
            let state = format!("{} {}/{}", m.state, m.delivered, m.total);
            if replay || seen.get(&key) != Some(&state) {
                lines.push(format!(
                    "ACCOUNT_MSG {} {} {} {}",
                    if m.outgoing { "ME" } else { "PEER" },
                    m.id,
                    state,
                    m.text.escape_debug()
                ));
            }
            seen.insert(key, state);
        }
    }
    lines
}
pub(crate) async fn chat(
    dir: PathBuf,
    ips: Vec<String>,
    listen: &str,
    bootstrap: Vec<String>,
    registry_discovery: bool,
    account_sync: bool,
) -> Result<()> {
    ensure!(
        std::io::stdin().is_terminal() && std::io::stdout().is_terminal(),
        "Interactive terminal required"
    );
    let runtime = WorkspaceRuntime::start_with_sync(
        dir,
        ips,
        listen,
        bootstrap,
        registry_discovery,
        account_sync,
    )?;
    let mut view = runtime.snapshot().await?;
    for _ in 0..100 {
        if view.address.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        view = runtime.snapshot().await?;
    }
    ensure!(view.address.is_some(), "Device listener not ready");
    println!("DIRECT_CHAT_READY {} {}", view.account, view.device);
    println!("Full-duplex independent text; /chat [N|device], /account ACCOUNT, /history, /route NEW_FILE, /import-route FILE, /status, /lock, /quit");
    let mut selected = if view.peers.len() == 1 {
        Some(view.peers[0].device.clone())
    } else {
        None
    };
    for line in peers(&view) {
        println!("{line}");
    }
    let mut selected_account = None::<String>;
    let mut seen = HashMap::new();
    for line in updates(
        &view,
        &mut seen,
        selected.as_deref(),
        true,
        selected_account.as_deref(),
    ) {
        println!("{line}");
    }
    let mut editor = DefaultEditor::new()?;
    let mut printer = editor.create_external_printer()?;
    let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(8);
    std::thread::spawn(move || loop {
        match editor.readline("> ") {
            Ok(line) => {
                let quit = matches!(line.trim(), "/quit" | "/exit" | "/lock" | "/logout");
                if tx.blocking_send(line).is_err() || quit {
                    break;
                }
            }
            Err(ReadlineError::Interrupted | ReadlineError::Eof) => {
                let _ = tx.blocking_send("/quit".into());
                break;
            }
            Err(_) => break,
        }
    });
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let result: Result<()> = loop {
        tokio::select! {
            _=tokio::signal::ctrl_c()=>break Ok(()),
            _=tick.tick()=>{
                match runtime.snapshot().await{
                    Ok(v)=>{view=v;for line in updates(&view,&mut seen,selected.as_deref(),false,selected_account.as_deref()){let _=printer.print(line);}}
                    Err(e)=>break Err(e),
                }
            }
            line=rx.recv()=>{
                let Some(line)=line else{break Ok(());};
                let line=line.trim();
                if matches!(line,"/quit"|"/exit"|"/lock"|"/logout"){break Ok(());}
                if line.is_empty(){continue;}
                let action:Result<()>=async{
                    view=runtime.snapshot().await?;
                    match line{
                        "/chat"|"/status"=>for line in peers(&view){printer.print(line)?;},
                        "/help"=>printer.print("/chat [N|device], /account ACCOUNT, /history, /route NEW_FILE, /import-route FILE, /status, /lock, /quit. Literal leading /: //".into())?,
                        "/history"=>for line in updates(&view,&mut seen,selected.as_deref(),true,selected_account.as_deref()){printer.print(line)?;},
                        _ if line.starts_with("/chat ")=>{selected=Some(select(&view,line[6..].trim())?);selected_account=None;printer.print(format!("DIRECT_SELECTED {}",selected.as_deref().unwrap_or_default()))?;},
                        _ if line.starts_with("/account ")=>{
                            let target=line[9..].trim();
                            ensure!(view.account_targets.contains_key(target)||view.legacy_contacts.contains_key(target)||view.account_messages.iter().any(|m|m.account==target),"Unknown account; import reciprocal bundles first");
                            selected_account=Some(target.to_owned());selected=None;
                            printer.print(format!("ACCOUNT_SELECTED {target}"))?;
                            for line in updates(&view,&mut seen,None,true,selected_account.as_deref()){printer.print(line)?;}
                        }
                        _ if line.starts_with("/import-route ")=>{
                            let peer=runtime.update_route(PathBuf::from(line[14..].trim())).await?;
                            printer.print(format!("DIRECT_ROUTE_CONFIGURED {peer}"))?;
                        }
                        _ if line.starts_with("/route ")=>{
                            let target=selected.as_deref().context("Select a device first")?;
                            let p=view.peers.iter().find(|p|p.device==target).context("Unknown peer")?;
                            let route=p.route.as_deref().context("Route unavailable; refresh grant")?;
                            crate::device::write_record(&PathBuf::from(line[7..].trim()),route)?;
                            printer.print("DIRECT_ROUTE_EXPORTED".into())?;
                        }
                        _ if line.starts_with('/')&&!line.starts_with("//")=>printer.print("Unknown command; /help".into())?,
                        _=>{
                            let text=line.strip_prefix("//").map(|s|format!("/{s}")).unwrap_or_else(||line.into());
                            let id=if let Some(account)=selected_account.clone(){runtime.queue_account(account,text).await?}else{runtime.queue(selected.clone().context("Select a device with /chat N or /account ACCOUNT")?,text).await?};
                            printer.print(format!("DIRECT_QUEUED {id}"))?;
                        }
                    }
                    Ok(())
                }.await;
                if let Err(e)=action{let _=printer.print(format!("Error: {}",e.to_string().escape_debug()));}
            }
        }
    };
    let stopped = runtime.stop().await;
    println!("DIRECT_CHAT_STOPPED");
    std::io::stdout().flush()?;
    result.and(stopped)
}
