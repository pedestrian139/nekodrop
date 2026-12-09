// SPDX-License-Identifier: GPL-2.0-only
//! Third-party plugin host (`plugin.json` v1/v2) bridging JSON-lines child
//! processes onto `EventBus` while enforcing declared permissions.

use crate::bus::{BusEvent, EventBus};
use crate::protocol::{OfferedFile, PeerInfo, ProtocolId, SendPayload, SendRequest, SendState, StoredResult, TransferRequest};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};

pub const CURRENT_API: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Permission {
    Lan,
    SendFiles,
    ReceiveFiles,
    Notify,
    OpenUrl,
    Clipboard,
    Internet,
    Bluetooth,
    Wifi,
    LocalApps,
    ClipboardRead,
    Dialog,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginEntry {
    #[serde(rename = "type")]
    pub entry_type: String,
    pub file: String,
    #[serde(default)]
    pub args: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginManifest {
    #[serde(default = "default_api")]
    pub api: u32,
    pub id: String,
    pub version: String,
    pub kind: String,
    #[serde(default = "default_category")]
    pub category: String,
    #[serde(default)]
    pub builtin: bool,
    pub entry: Option<PluginEntry>,
    #[serde(default)]
    pub permissions: Vec<Permission>,
}

fn default_api() -> u32 {
    1
}
fn default_category() -> String {
    "protocol".into()
}

impl PluginManifest {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let m: Self = serde_json::from_str(raw).map_err(|e| format!("invalid plugin.json: {e}"))?;
        if m.api == 0 || m.api > CURRENT_API {
            return Err(format!("unsupported plugin api {}", m.api));
        }
        if m.id.len() < 3 || m.id.len() > 64 {
            return Err(format!("invalid plugin id {:?}", m.id));
        }
        if !m.builtin && m.entry.is_none() {
            return Err("non-builtin plugin requires entry".into());
        }
        Ok(m)
    }

    pub fn has(&self, perm: Permission) -> bool {
        if self.api >= 2 {
            self.permissions.contains(&perm)
        } else {
            matches!(perm, Permission::SendFiles | Permission::ReceiveFiles | Permission::Internet)
        }
    }
}

pub struct PluginInstance {
    pub manifest: PluginManifest,
    stdin: Arc<tokio::sync::Mutex<ChildStdin>>,
    child: Arc<tokio::sync::Mutex<Child>>,
    denied: HashSet<Permission>,
}

impl PluginInstance {
    pub async fn spawn(manifest: PluginManifest, workdir: PathBuf, bus: EventBus, denied: HashSet<Permission>) -> Result<Self, String> {
        let entry = manifest
            .entry
            .as_ref()
            .ok_or_else(|| "plugin has no executable entry".to_string())?;
        let mut cmd = if entry.entry_type.eq_ignore_ascii_case("python") {
            let mut c = Command::new("python");
            c.arg("-u").arg(&entry.file);
            c
        } else {
            Command::new(workdir.join(&entry.file))
        };
        cmd.args(&entry.args)
            .current_dir(&workdir)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());

        #[cfg(windows)]
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW

        let mut child = cmd.spawn().map_err(|e| format!("spawn plugin {}: {e}", manifest.id))?;
        let stdin = Arc::new(tokio::sync::Mutex::new(
            child.stdin.take().ok_or_else(|| "missing plugin stdin".to_string())?,
        ));
        let stdout = child.stdout.take().ok_or_else(|| "missing plugin stdout".to_string())?;
        let stderr = child.stderr.take();
        let child_arc = Arc::new(tokio::sync::Mutex::new(child));

        let m_out = manifest.clone();
        let denied_out = denied.clone();
        let bus_out = bus.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if line.trim().is_empty() {
                    continue;
                }
                if let Ok(val) = serde_json::from_str::<Value>(&line) {
                    forward_plugin_event(&m_out, &denied_out, &bus_out, &val);
                }
            }
            bus_out.publish(BusEvent::Stopped {
                protocol: ProtocolId::Plugin(m_out.id.clone()),
            });
        });

        if let Some(err) = stderr {
            let pid = manifest.id.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(err).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    log::info!("plugin {pid}: {line}");
                }
            });
        }

        Ok(PluginInstance {
            manifest,
            stdin,
            child: child_arc,
            denied,
        })
    }

    pub fn allowed(&self, p: Permission) -> bool {
        self.manifest.has(p) && !self.denied.contains(&p)
    }

    pub async fn send_json(&self, val: &Value) -> Result<(), String> {
        let mut raw = serde_json::to_vec(val).map_err(|e| e.to_string())?;
        raw.push(b'\n');
        let mut s = self.stdin.lock().await;
        s.write_all(&raw).await.map_err(|e| e.to_string())?;
        s.flush().await.map_err(|e| e.to_string())
    }

    pub async fn send_transfer(&self, req: &SendRequest) -> Result<(), String> {
        if !self.allowed(Permission::SendFiles) {
            return Err("plugin lacks send-files permission".into());
        }
        let msg = match &req.payload {
            SendPayload::Files(files) => json!({
                "do": "send",
                "id": req.id,
                "peer": req.peer_id,
                "files": files.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>(),
            }),
            SendPayload::Urls(urls) => json!({
                "do": "send",
                "id": req.id,
                "peer": req.peer_id,
                "urls": urls,
            }),
        };
        self.send_json(&msg).await
    }

    pub async fn stop(&self) {
        let _ = self.send_json(&json!({"do": "quit"})).await;
        let mut c = self.child.lock().await;
        if tokio::time::timeout(std::time::Duration::from_secs(2), c.wait()).await.is_err() {
            let _ = c.kill().await;
        }
    }
}

pub fn forward_plugin_event(manifest: &PluginManifest, denied: &HashSet<Permission>, bus: &EventBus, val: &Value) {
    let has = |p: Permission| manifest.has(p) && !denied.contains(&p);
    let proto = ProtocolId::Plugin(manifest.id.clone());
    let ev = val.get("event").and_then(|v| v.as_str()).unwrap_or("");
    let id = val.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();

    match ev {
        "peer" if has(Permission::SendFiles) => {
            bus.publish(BusEvent::Peer(PeerInfo {
                protocol: proto,
                id,
                name: val.get("name").and_then(|v| v.as_str()).unwrap_or(&manifest.id).to_string(),
                model: val.get("model").and_then(|v| v.as_str()).map(str::to_string),
                address: val.get("address").and_then(|v| v.as_str()).map(str::to_string),
            }));
        }
        "peer_gone" if has(Permission::SendFiles) => {
            bus.publish(BusEvent::PeerGone { protocol: proto, id });
        }
        "send" if has(Permission::SendFiles) => {
            let total = val.get("total").and_then(|v| v.as_u64()).unwrap_or(0);
            let done = val.get("done").and_then(|v| v.as_u64()).unwrap_or(0);
            let st_str = val.get("state").and_then(|v| v.as_str()).unwrap_or("failed");
            let state = match st_str {
                "asking" => SendState::Asking,
                "sending" => SendState::Sending,
                "finishing" => SendState::Finishing,
                "sent" | "done" => SendState::Sent,
                "declined" => SendState::Declined,
                "refused" => SendState::Refused,
                "cancelled" => SendState::Cancelled,
                _ => SendState::Failed {
                    reason: val.get("reason").and_then(|v| v.as_str()).unwrap_or("failed").to_string(),
                    detail: val.get("detail").and_then(|v| v.as_str()).map(str::to_string),
                },
            };
            bus.publish(BusEvent::SendProgress {
                protocol: proto,
                id,
                state,
                done,
                total,
            });
        }
        "asked" if has(Permission::ReceiveFiles) => {
            let files = val
                .get("files")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| {
                            Some(OfferedFile {
                                name: x.get("name")?.as_str()?.to_string(),
                                size: x.get("size").and_then(|s| s.as_u64()),
                                kind: x.get("type").and_then(|t| t.as_str()).unwrap_or("").to_string(),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            let urls = val
                .get("urls")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
                .unwrap_or_default();
            bus.publish(BusEvent::Asked(TransferRequest {
                protocol: proto,
                id,
                peer_id: val.get("peer").and_then(|v| v.as_str()).map(str::to_string),
                address: val.get("address").and_then(|v| v.as_str()).map(str::to_string),
                sender: val.get("sender").and_then(|v| v.as_str()).map(str::to_string),
                model: val.get("model").and_then(|v| v.as_str()).map(str::to_string),
                files,
                urls,
                total_bytes: val.get("total").and_then(|v| v.as_u64()),
                waits: val.get("waits").and_then(|v| v.as_bool()).unwrap_or(true),
                trusted: false,
                contact: false,
                pin: val.get("pin").and_then(|v| v.as_str()).map(str::to_string),
                icon_path: None,
            }));
        }
        "incoming" if has(Permission::ReceiveFiles) => {
            bus.publish(BusEvent::Incoming {
                protocol: proto,
                id,
                done: val.get("done").and_then(|v| v.as_u64()).unwrap_or(0),
                total: val.get("total").and_then(|v| v.as_u64()),
            });
        }
        "stored" if has(Permission::ReceiveFiles) => {
            let folder = PathBuf::from(val.get("folder").and_then(|v| v.as_str()).unwrap_or("."));
            let names = val
                .get("names")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
                .unwrap_or_default();
            bus.publish(BusEvent::Stored(StoredResult {
                protocol: proto,
                id,
                peer_id: val.get("peer").and_then(|v| v.as_str()).map(str::to_string),
                sender: val.get("sender").and_then(|v| v.as_str()).map(str::to_string),
                folder,
                names,
                live_pairs: Vec::new(),
                times: Vec::new(),
            }));
        }
        "lost" if has(Permission::ReceiveFiles) => {
            bus.publish(BusEvent::Lost {
                protocol: proto,
                id,
                reason: val.get("reason").and_then(|v| v.as_str()).unwrap_or("lost").to_string(),
            });
        }
        _ => {
            log::debug!("plugin {} dropped event {ev:?} (not permitted or unknown)", manifest.id);
        }
    }
}

#[derive(Default)]
pub struct PluginHost {
    plugins: Mutex<HashMap<String, Arc<PluginInstance>>>,
}

impl PluginHost {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, inst: Arc<PluginInstance>) {
        self.plugins.lock().unwrap().insert(inst.manifest.id.clone(), inst);
    }

    pub fn get(&self, id: &str) -> Option<Arc<PluginInstance>> {
        self.plugins.lock().unwrap().get(id).cloned()
    }

    pub async fn stop_all(&self) {
        let all: Vec<Arc<PluginInstance>> = self.plugins.lock().unwrap().drain().map(|(_, v)| v).collect();
        for inst in all {
            inst.stop().await;
        }
    }
}
