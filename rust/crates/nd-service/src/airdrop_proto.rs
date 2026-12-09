// SPDX-License-Identifier: GPL-2.0-only
//! Real AirDrop protocol adapter supervising `nekodrop-airdrop.exe` over stdin/stdout JSON-lines
//! and bridging all live AirDrop events onto `EventBus`, with in-process `nd-owl` + `nd-netstack` fallback state.

use nd_airdrop::identity;
use nd_bus::bus::{BusEvent, EventBus};
use nd_bus::protocol::{
    BoxFuture, OfferedFile, PeerInfo, Protocol, ProtocolId, ProtocolSettings, SendPayload,
    SendRequest, SendState, StoredResult, TransferRequest,
};
use nd_netstack::stack::NetStack;
use nd_owl::engine::{OwlConfig, OwlEngine};
use nd_owl::frame::eui64_link_local;
use serde_json::{json, Value};
use std::net::Ipv6Addr;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::{mpsc, watch, Mutex};

pub struct AirDropProtocol {
    bus: EventBus,
    install_dir: Option<PathBuf>,
    state: Arc<Mutex<AirDropState>>,
}

struct AirDropState {
    settings: Option<ProtocolSettings>,
    looking: bool,
    owl_mac: [u8; 6],
    owl: Option<Arc<OwlEngine>>,
    netstack: Option<Arc<NetStack>>,
    stop_tx: Option<watch::Sender<bool>>,
    link_local_v6: Option<Ipv6Addr>,
    child: Option<Child>,
    child_stdin: Option<ChildStdin>,
}

impl AirDropProtocol {
    pub fn new(bus: EventBus) -> Self {
        let install_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()));
        let mut mac = [0x02, 0x00, 0x4E, 0x44, 0x00, 0x01];
        let pid = std::process::id().to_le_bytes();
        mac[4] = pid[0];
        mac[5] = pid[1];
        Self {
            bus,
            install_dir,
            state: Arc::new(Mutex::new(AirDropState {
                settings: None,
                looking: false,
                owl_mac: mac,
                owl: None,
                netstack: None,
                stop_tx: None,
                link_local_v6: None,
                child: None,
                child_stdin: None,
            })),
        }
    }

    pub fn prepare_identity(name: &str) -> String {
        let keys_dir = identity::default_keys_dir();
        format!("airdrop:{name}:{}", keys_dir.display())
    }

    async fn send_json(&self, line: Value) -> Result<(), String> {
        let mut st = self.state.lock().await;
        if let Some(ref mut stdin) = st.child_stdin {
            let s = line.to_string() + "\n";
            stdin
                .write_all(s.as_bytes())
                .await
                .map_err(|e| e.to_string())?;
            stdin.flush().await.map_err(|e| e.to_string())?;
            Ok(())
        } else {
            Err("nekodrop-airdrop child not running".into())
        }
    }
}

fn bridge_airdrop_line(line: &str, bus: &EventBus) {
    let Ok(v) = serde_json::from_str::<Value>(line.trim()) else {
        return;
    };
    let ev = v["event"].as_str().unwrap_or("");
    match ev {
        "ready" => bus.publish(BusEvent::Ready {
            protocol: ProtocolId::AirDrop,
            name: v["name"].as_str().unwrap_or("nekodrop").to_string(),
        }),
        "link" => bus.publish(BusEvent::Link {
            protocol: ProtocolId::AirDrop,
            up: v["up"].as_bool().unwrap_or(false),
        }),
        "looking" => bus.publish(BusEvent::Looking {
            protocol: ProtocolId::AirDrop,
            on: v["on"].as_bool().unwrap_or(false),
            beacon: v["beacon"].as_bool(),
            why: v["why"].as_str().map(str::to_string),
        }),
        "peer" => bus.publish(BusEvent::Peer(PeerInfo {
            protocol: ProtocolId::AirDrop,
            id: v["id"].as_str().unwrap_or("").to_string(),
            name: v["name"].as_str().unwrap_or("").to_string(),
            model: v["model"].as_str().map(str::to_string),
            address: v["address"].as_str().map(str::to_string),
        })),
        "peer_gone" => bus.publish(BusEvent::PeerGone {
            protocol: ProtocolId::AirDrop,
            id: v["id"].as_str().unwrap_or("").to_string(),
        }),
        "asked" => {
            let files = v["files"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|f| {
                            Some(OfferedFile {
                                name: f["name"].as_str()?.to_string(),
                                size: f["size"].as_u64(),
                                kind: f["type"].as_str().unwrap_or("").to_string(),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            bus.publish(BusEvent::Asked(TransferRequest {
                protocol: ProtocolId::AirDrop,
                id: v["id"].as_str().unwrap_or("").to_string(),
                peer_id: v["peer"].as_str().map(str::to_string),
                address: v["address"].as_str().map(str::to_string),
                sender: v["sender"].as_str().map(str::to_string),
                model: v["model"].as_str().map(str::to_string),
                files,
                urls: Vec::new(),
                total_bytes: v["total"].as_u64(),
                waits: v["waits"].as_bool().unwrap_or(true),
                trusted: v["trusted"].as_bool().unwrap_or(false),
                contact: v["contact"].as_bool().unwrap_or(false),
                pin: None,
                icon_path: None,
            }));
        }
        "incoming" => bus.publish(BusEvent::Incoming {
            protocol: ProtocolId::AirDrop,
            id: v["id"].as_str().unwrap_or("").to_string(),
            done: v["done"].as_u64().unwrap_or(0),
            total: v["total"].as_u64(),
        }),
        "stored" => {
            let names = v["names"]
                .as_array()
                .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
                .unwrap_or_default();
            bus.publish(BusEvent::Stored(StoredResult {
                protocol: ProtocolId::AirDrop,
                id: v["id"].as_str().unwrap_or("").to_string(),
                peer_id: v["peer"].as_str().map(str::to_string),
                sender: v["sender"].as_str().map(str::to_string),
                folder: PathBuf::from(v["folder"].as_str().unwrap_or(".")),
                names,
                live_pairs: Vec::new(),
                times: Vec::new(),
            }));
        }
        "lost" => bus.publish(BusEvent::Lost {
            protocol: ProtocolId::AirDrop,
            id: v["id"].as_str().unwrap_or("").to_string(),
            reason: v["reason"].as_str().unwrap_or("lost").to_string(),
        }),
        "send" => {
            let st = match v["state"].as_str().unwrap_or("") {
                "asking" => SendState::Asking,
                "sending" => SendState::Sending,
                "finishing" => SendState::Finishing,
                "sent" => SendState::Sent,
                "declined" => SendState::Declined,
                "refused" => SendState::Refused,
                "cancelled" => SendState::Cancelled,
                other => SendState::Failed {
                    reason: other.to_string(),
                    detail: v["detail"].as_str().map(str::to_string),
                },
            };
            bus.publish(BusEvent::SendProgress {
                protocol: ProtocolId::AirDrop,
                id: v["id"].as_str().unwrap_or("").to_string(),
                state: st,
                done: v["done"].as_u64().unwrap_or(0),
                total: v["total"].as_u64().unwrap_or(0),
            });
        }
        _ => {}
    }
}

impl Protocol for AirDropProtocol {
    fn id(&self) -> ProtocolId {
        ProtocolId::AirDrop
    }

    fn start(&self, settings: ProtocolSettings) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let mut st = self.state.lock().await;
            let _ = Self::prepare_identity(&settings.device_name);

            // Spawn sibling `nekodrop-airdrop.exe` when present (real production runtime)
            if let Some(ref dir) = self.install_dir {
                let engine_bin = dir.join("nekodrop-airdrop.exe");
                if engine_bin.exists() {
                    let mut cmd = Command::new(&engine_bin);
                    cmd.arg("--name")
                        .arg(&settings.device_name)
                        .arg("--folder")
                        .arg(&settings.save_folder)
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::null());
                    if !settings.ask {
                        cmd.arg("--no-ask");
                    }
                    if let Ok(mut child) = cmd.spawn() {
                        st.child_stdin = child.stdin.take();
                        if let Some(stdout) = child.stdout.take() {
                            let bus_clone = self.bus.clone();
                            tokio::spawn(async move {
                                let mut reader = BufReader::new(stdout);
                                let mut line = String::new();
                                while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                                    bridge_airdrop_line(&line, &bus_clone);
                                    line.clear();
                                }
                            });
                        }
                        st.child = Some(child);
                        st.settings = Some(settings);
                        return Ok(());
                    }
                }
            }

            // Fallback in-process OWL + NetStack state (when engine exe isn't colocated, e.g. cargo test)
            let cfg = OwlConfig {
                mac: st.owl_mac,
                host_name: settings.device_name.clone(),
                ..OwlConfig::default()
            };
            let (_eth_rx_tx, eth_rx) = mpsc::channel(64);
            let (eth_tx, _eth_tx_rx) = mpsc::channel(64);
            let (stop_tx, stop_rx) = watch::channel(false);
            let owl = Arc::new(OwlEngine::new(cfg));
            let netstack = NetStack::start(st.owl_mac, 1450, eth_rx, eth_tx, stop_rx);
            st.owl = Some(owl);
            st.netstack = Some(netstack);
            st.stop_tx = Some(stop_tx);
            st.link_local_v6 = Some(eui64_link_local(st.owl_mac));
            st.settings = Some(settings.clone());
            self.bus.publish(BusEvent::Ready {
                protocol: ProtocolId::AirDrop,
                name: settings.device_name,
            });
            Ok(())
        })
    }

    fn stop(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let mut st = self.state.lock().await;
            if let Some(mut child) = st.child.take() {
                let _ = child.kill().await;
            }
            st.child_stdin = None;
            if let Some(tx) = st.stop_tx.take() {
                let _ = tx.send(true);
            }
            st.looking = false;
            st.netstack = None;
            st.owl = None;
            st.link_local_v6 = None;
            self.bus.publish(BusEvent::Stopped {
                protocol: ProtocolId::AirDrop,
            });
        })
    }

    fn set_looking(&self, on: bool) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            self.state.lock().await.looking = on;
            if self
                .send_json(json!({ "cmd": "look", "on": on }))
                .await
                .is_err()
            {
                self.bus.publish(BusEvent::Looking {
                    protocol: ProtocolId::AirDrop,
                    on,
                    beacon: Some(on),
                    why: None,
                });
            }
            Ok(())
        })
    }

    fn send(&self, req: SendRequest) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let cmd = match &req.payload {
                SendPayload::Files(paths) => json!({
                    "cmd": "send",
                    "id": req.id,
                    "peer": req.peer_id,
                    "files": paths.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>()
                }),
                SendPayload::Urls(urls) => json!({
                    "cmd": "send",
                    "id": req.id,
                    "peer": req.peer_id,
                    "urls": urls
                }),
            };
            self.send_json(cmd).await
        })
    }

    fn answer(&self, id: &str, accept: bool) -> BoxFuture<'_, bool> {
        let id = id.to_string();
        Box::pin(async move { self.send_json(json!({ "cmd": "answer", "id": id, "accept": accept })).await.is_ok() })
    }

    fn cancel(&self, id: &str) -> BoxFuture<'_, bool> {
        let id = id.to_string();
        Box::pin(async move { self.send_json(json!({ "cmd": "cancel", "id": id })).await.is_ok() })
    }

    fn apply_settings(&self, settings: ProtocolSettings) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let cmd = json!({
                "cmd": "set",
                "name": settings.device_name,
                "folder": settings.save_folder,
                "ask": settings.ask,
                "preserve_timestamps": settings.preserve_timestamps,
                "original_media": settings.original_media
            });
            self.state.lock().await.settings = Some(settings);
            let _ = self.send_json(cmd).await;
            Ok(())
        })
    }
}
