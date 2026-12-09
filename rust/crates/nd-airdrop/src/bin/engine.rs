// SPDX-License-Identifier: GPL-2.0-only
//! The AirDrop receiver and sender as one process for a program to drive:
//! reads one JSON command a line on stdin and writes one JSON event a line on
//! stdout; logs go to stderr.

use nd_airdrop::engine::{public, Events, Incoming, Settings, SettingsData, PROTOCOL};
use nd_airdrop::identity;
use nd_airdrop::looking::{Looking, Sending};
use nd_airdrop::netif;
use nd_airdrop::receiver::{
    valid_dir, valid_model, valid_name, valid_percent, Receiving, DEFAULT_FLAGS, DEFAULT_INTERFACE,
    DEFAULT_MAX_RECEIVE_PERCENT, DEFAULT_MODEL, DEFAULT_PORT,
};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::io::BufRead;
use std::net::Ipv6Addr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};

const LINK_POLL: Duration = Duration::from_secs(1);
const BIND_RETRY: Duration = Duration::from_secs(5);

struct Args {
    name: String,
    model: String,
    dest: PathBuf,
    ask: bool,
    max_receive_percent: u64,
    iface: String,
    port: u16,
    flags: u32,
    keys: PathBuf,
    loopback: bool,
    peers: HashMap<String, (Ipv6Addr, u16)>,
    trace: bool,
}

fn default_host_name() -> String {
    let raw = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "nekodrop".into());
    let head = raw.split('.').next().unwrap_or("nekodrop");
    valid_name(head).unwrap_or_else(|_| "nekodrop".into())
}

fn parse_int_auto(text: &str) -> Result<u32, String> {
    let t = text.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).map_err(|e| e.to_string())
    } else if let Some(oct) = t.strip_prefix("0o").or_else(|| t.strip_prefix("0O")) {
        u32::from_str_radix(oct, 8).map_err(|e| e.to_string())
    } else if let Some(bin) = t.strip_prefix("0b").or_else(|| t.strip_prefix("0B")) {
        u32::from_str_radix(bin, 2).map_err(|e| e.to_string())
    } else {
        t.parse::<u32>().map_err(|e| e.to_string())
    }
}

fn parse_fixed_peer(text: &str) -> Result<(String, (Ipv6Addr, u16)), String> {
    let (addr_part, port_part) = text
        .rsplit_once(':')
        .ok_or_else(|| "\"[address]:port\"".to_string())?;
    let clean = addr_part.trim_start_matches('[').trim_end_matches(']');
    let addr: Ipv6Addr = clean.parse().map_err(|_| "\"[address]:port\"".to_string())?;
    let port: u16 = port_part.parse().map_err(|_| "\"[address]:port\"".to_string())?;
    Ok((format!("{text}.fixed"), (addr, port)))
}

fn parse_args() -> Result<Args, String> {
    let mut name = default_host_name();
    let mut model = DEFAULT_MODEL.to_string();
    let mut outdir = "~/Downloads".to_string();
    let mut ask = true;
    let mut max_receive_percent = DEFAULT_MAX_RECEIVE_PERCENT;
    let mut iface = DEFAULT_INTERFACE.to_string();
    let mut port = DEFAULT_PORT;
    let mut flags = DEFAULT_FLAGS;
    let mut keys = identity::default_keys_dir();
    let mut loopback = false;
    let mut peers = HashMap::new();
    let mut trace = false;

    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let mut next_val = |flag: &str| -> Result<String, String> {
            it.next().ok_or_else(|| format!("{flag}: missing value"))
        };
        match arg.as_str() {
            "--name" => name = valid_name(&next_val("--name")?)?,
            "--model" => model = valid_model(&next_val("--model")?)?,
            "--outdir" => outdir = next_val("--outdir")?,
            "--take-all" => ask = false,
            "--max-receive-percent" => {
                let v: u64 = next_val("--max-receive-percent")?
                    .parse()
                    .map_err(|_| "--max-receive-percent: invalid integer".to_string())?;
                max_receive_percent = valid_percent(v)?;
            }
            "--iface" => iface = next_val("--iface")?,
            "--port" => {
                port = next_val("--port")?
                    .parse()
                    .map_err(|_| "--port: invalid port".to_string())?;
            }
            "--flags" => flags = parse_int_auto(&next_val("--flags")?)?,
            "--keys" => keys = PathBuf::from(next_val("--keys")?),
            "--loopback" => loopback = true,
            "--peer" => {
                let (k, v) = parse_fixed_peer(&next_val("--peer")?)?;
                peers.insert(k, v);
            }
            "--trace" => trace = true,
            "-h" | "--help" => {
                println!(
                    "Usage: nekodrop-airdrop [--name NAME] [--model MODEL] [--outdir DIR] [--take-all] [--max-receive-percent N] [--iface IFACE] [--port PORT] [--flags FLAGS] [--keys DIR] [--loopback] [--peer [ADDR]:PORT] [--trace]"
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    let dest = valid_dir(&outdir).map_err(|e| format!("--outdir: {e}"))?;
    Ok(Args {
        name,
        model,
        dest,
        ask,
        max_receive_percent,
        iface,
        port,
        flags,
        keys,
        loopback,
        peers,
        trace,
    })
}

fn find_link(loopback: bool, alias: &str) -> Option<(u32, Ipv6Addr)> {
    if loopback {
        return Some((0, Ipv6Addr::LOCALHOST));
    }
    let idx = netif::interface_index(alias)?;
    let addr = netif::link_local_address(idx)?;
    Some((idx, addr))
}

fn apply_set(cmd: &Map<String, Value>, settings: &Settings, events: &Events) {
    let mut refused = Map::new();
    let pub_val = {
        let mut s = settings.lock().unwrap();
        if let Some(v) = cmd.get("name") {
            let raw = v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string());
            match valid_name(raw.trim()) {
                Ok(n) => s.name = n,
                Err(e) => {
                    refused.insert("name".into(), Value::String(e));
                }
            }
        }
        if let Some(v) = cmd.get("folder") {
            let raw = v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string());
            match valid_dir(&raw) {
                Ok(d) => s.dest = d,
                Err(e) => {
                    refused.insert("folder".into(), Value::String(e));
                }
            }
        }
        if let Some(v) = cmd.get("ask") {
            if let Some(b) = v.as_bool() {
                s.ask = b;
            }
        }
        if let Some(v) = cmd.get("preserveTimestamps") {
            if let Some(b) = v.as_bool() {
                s.preserve_timestamps = b;
            }
        }
        public(&s)
    };
    let mut fields = Map::new();
    fields.insert("refused".into(), Value::Object(refused));
    if let Value::Object(m) = pub_val {
        fields.extend(m);
    }
    events.say("settings", Value::Object(fields));
}

#[tokio::main]
async fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("nekodrop-airdrop: {e}");
            std::process::exit(2);
        }
    };
    nd_core::logger::init(args.trace);
    let events = Events::stdout();

    let server_tls = match identity::server_config(&args.keys) {
        Ok(cfg) => cfg,
        Err(e) => {
            events.say("fatal", json!({"reason": "no_certificate", "detail": e.to_string()}));
            std::process::exit(2);
        }
    };
    let client_tls = identity::client_config();

    let preserve_timestamps = std::env::var("NEKODROP_PRESERVE_TIMESTAMPS").as_deref() != Ok("0");
    let original_media = std::env::var("NEKODROP_MEDIA_MODE").as_deref() == Ok("original");

    let settings = Arc::new(Mutex::new(SettingsData {
        name: args.name,
        model: args.model,
        dest: args.dest,
        ask: args.ask,
        port: args.port,
        flags: args.flags,
        max_receive_percent: args.max_receive_percent,
        interface_index: 0,
        preserve_timestamps,
        original_media,
    }));

    let incoming = Incoming::new(events.clone(), settings.clone());
    let receiving = Arc::new(tokio::sync::Mutex::new(Receiving::new(
        events.clone(),
        settings.clone(),
        incoming.clone(),
        server_tls,
        args.loopback,
    )));
    let fixed = args.loopback.then_some(args.peers);
    let looking = Arc::new(tokio::sync::Mutex::new(Looking::new(
        events.clone(),
        client_tls.clone(),
        incoming.clone(),
        fixed,
    )));
    let sending = Sending::new(events.clone(), settings.clone(), looking.clone(), client_tls);

    let ready_fields = {
        let s = settings.lock().unwrap();
        let mut m = Map::new();
        m.insert("protocol".into(), json!(PROTOCOL));
        if let Value::Object(p) = public(&s) {
            m.extend(p);
        }
        Value::Object(m)
    };
    events.say("ready", ready_fields);

    let scope_cell = Arc::new(Mutex::new(Option::<u32>::None));
    let (stop_tx, mut stop_rx) = watch::channel(false);

    let link_task = {
        let events = events.clone();
        let receiving = receiving.clone();
        let looking = looking.clone();
        let scope_cell = scope_cell.clone();
        let iface = args.iface.clone();
        let loopback = args.loopback;
        tokio::spawn(async move {
            let mut current: Option<(u32, Ipv6Addr)> = None;
            let mut next_bind = Instant::now();
            loop {
                if *stop_rx.borrow() {
                    break;
                }
                let found = find_link(loopback, &iface);
                if found != current {
                    receiving.lock().await.stop(None).await;
                    let new_scope = found.map(|(idx, _)| idx);
                    *scope_cell.lock().unwrap() = new_scope;
                    looking.lock().await.link(new_scope).await;
                    current = found;
                    next_bind = Instant::now();
                    events.say("link", json!({"up": found.is_some()}));
                }
                if let Some((idx, addr)) = found {
                    let is_active = receiving.lock().await.active();
                    if !is_active && Instant::now() >= next_bind {
                        next_bind = Instant::now() + BIND_RETRY;
                        receiving.lock().await.start(idx, addr);
                    }
                }
                tokio::select! {
                    _ = tokio::time::sleep(LINK_POLL) => {}
                    _ = stop_rx.changed() => break,
                }
            }
        })
    };

    let (line_tx, mut line_rx) = mpsc::unbounded_channel::<String>();
    std::thread::Builder::new()
        .name("stdin".into())
        .spawn(move || {
            let stdin = std::io::stdin();
            for line in stdin.lock().lines() {
                match line {
                    Ok(l) => {
                        if line_tx.send(l).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        })
        .expect("spawn stdin reader");

    while let Some(line) = line_rx.recv().await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cmd: Map<String, Value> = match serde_json::from_str::<Value>(trimmed) {
            Ok(Value::Object(m)) => m,
            _ => {
                events.say("error", json!({"reason": "a command is one JSON object a line"}));
                continue;
            }
        };
        let action = cmd.get("do").and_then(|v| v.as_str()).unwrap_or("");
        match action {
            "quit" => break,
            "look" => {
                let on = cmd.get("on").and_then(|v| v.as_bool()).unwrap_or(false);
                looking.lock().await.look(on).await;
            }
            "send" => {
                let id = cmd.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let peer = cmd.get("peer").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let files: Vec<String> = cmd
                    .get("files")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
                    .unwrap_or_default();
                let urls: Vec<String> = cmd
                    .get("urls")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
                    .unwrap_or_default();
                let scope = *scope_cell.lock().unwrap();
                sending
                    .start(id, peer, files, scope, (!urls.is_empty()).then_some(urls))
                    .await;
            }
            "cancel" => {
                let id = cmd.get("id").and_then(|v| v.as_str()).unwrap_or("");
                sending.cancel(id);
                incoming.cancel(id);
            }
            "answer" => {
                let id = cmd.get("id").and_then(|v| v.as_str()).unwrap_or("");
                let accept = cmd.get("accept").and_then(|v| v.as_bool()).unwrap_or(false);
                incoming.answer(id, accept);
            }
            "set" => apply_set(&cmd, &settings, &events),
            _ => {
                events.say("error", json!({"reason": format!("unknown command {action:?}")}));
            }
        }
        if events.closed.load(Ordering::Relaxed) {
            break;
        }
    }

    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), link_task).await;
    looking.lock().await.look(false).await;
    receiving.lock().await.stop(None).await;
}
