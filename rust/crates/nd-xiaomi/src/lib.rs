// SPDX-License-Identifier: GPL-2.0-only
//! Native Rust Xiaomi Share (legacy TCP 38181-38200 + HyperConnect Lyra) protocol.

pub mod dh;
pub mod lyra;

use dh::{aes_decrypt_line, aes_encrypt_line, derive_aes128_from_shared, generate_dh_keypair, U512};
use nd_bus::bus::{BusEvent, EventBus};
use nd_bus::protocol::{
    BoxFuture, OfferedFile, PeerInfo, Protocol, ProtocolId, ProtocolSettings, SendPayload,
    SendRequest, SendState, StoredResult, TransferRequest,
};
use nd_core::names::{numbered, safe_name};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch, Mutex};

pub const FIRST_PORT: u16 = 38181;
pub const LAST_PORT: u16 = 38200;
pub const REQ_PREFIX: &str = "mx:";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct XiaomiFileItem {
    pub name: String,
    #[serde(default)]
    pub uri: String,
    #[serde(default, rename = "sze")]
    pub size: u64,
    #[serde(default, rename = "type")]
    pub file_type: String,
    #[serde(default)]
    pub data_b64: Option<String>,
}

struct Inner {
    settings: Option<ProtocolSettings>,
    looking: bool,
    bound_port: u16,
    peers: HashMap<String, (PeerInfo, SocketAddr)>,
    decisions: HashMap<String, oneshot::Sender<bool>>,
    stop_tx: Option<watch::Sender<bool>>,
}

pub struct XiaomiProtocol {
    bus: EventBus,
    port_override: Option<u16>,
    inner: Arc<Mutex<Inner>>,
}

impl XiaomiProtocol {
    pub fn new(bus: EventBus) -> Self {
        Self::with_port(bus, None)
    }

    pub fn with_port(bus: EventBus, port_override: Option<u16>) -> Self {
        Self {
            bus,
            port_override,
            inner: Arc::new(Mutex::new(Inner {
                settings: None,
                looking: false,
                bound_port: 0,
                peers: HashMap::new(),
                decisions: HashMap::new(),
                stop_tx: None,
            })),
        }
    }

    pub async fn bound_port(&self) -> u16 {
        self.inner.lock().await.bound_port
    }

    pub async fn register_lyra_peer(&self, name: &str, addr: SocketAddr) -> String {
        let id = format!("{}{}", lyra::LYRA_PEER_PREFIX, addr);
        let peer = PeerInfo {
            protocol: ProtocolId::Xiaomi,
            id: id.clone(),
            name: name.to_string(),
            model: Some("Xiaomi HyperOS".into()),
            address: Some(addr.ip().to_string()),
        };
        self.inner.lock().await.peers.insert(id.clone(), (peer.clone(), addr));
        self.bus.publish(BusEvent::Peer(peer));
        id
    }
}

async fn bind_xiaomi_listener(port_override: Option<u16>) -> Result<TcpListener, String> {
    if let Some(p) = port_override {
        return TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p))
            .await
            .map_err(|e| e.to_string());
    }
    for p in FIRST_PORT..=LAST_PORT {
        if let Ok(l) = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), p)).await {
            return Ok(l);
        }
    }
    Err("no free port in 38181..=38200".into())
}

async fn handle_client(
    mut stream: TcpStream,
    remote: IpAddr,
    bus: EventBus,
    inner: Arc<Mutex<Inner>>,
) {
    let (read_half, mut write_half) = stream.split();
    let mut reader = BufReader::new(read_half);
    let mut aes_key: Option<[u8; 16]> = None;
    let mut line = String::new();

    loop {
        line.clear();
        let Ok(n) = reader.read_line(&mut line).await else { break; };
        if n == 0 {
            break;
        }
        let trimmed = line.trim().trim_end_matches('\0');
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('{') {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
                if v["iq"]["action"] == "send_pk" {
                    let pk_hex = v["iq"]["param"].as_str().unwrap_or("");
                    if let Ok(peer_pub) = U512::from_be_hex(pk_hex) {
                        let (p, _, priv_k, our_pub) = generate_dh_keypair();
                        aes_key = Some(derive_aes128_from_shared(&peer_pub, &priv_k, &p));
                        let reply = serde_json::json!({
                            "iq": { "action": "send_pk_resp", "pk": our_pub.to_be_hex() }
                        })
                        .to_string()
                            + "\n";
                        let _ = write_half.write_all(reply.as_bytes()).await;
                        let _ = write_half.flush().await;
                    }
                }
            }
        } else if let Some(key) = aes_key {
            let Ok(plain) = aes_decrypt_line(&key, trimmed) else { continue; };
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&plain) else { continue; };
            let sender_name = v["sender"].as_str().unwrap_or("Xiaomi").to_string();
            let items: Vec<XiaomiFileItem> =
                serde_json::from_value(v["list"].clone()).unwrap_or_default();
            if items.is_empty() {
                continue;
            }
            let (settings, req_id, ask_rx) = {
                let mut guard = inner.lock().await;
                let Some(s) = guard.settings.clone() else { break; };
                let mut rnd = [0u8; 6];
                rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut rnd);
                let req_id = format!("{REQ_PREFIX}{}", hex::encode(rnd));
                let rx = if s.ask {
                    let (tx, rx) = oneshot::channel();
                    guard.decisions.insert(req_id.clone(), tx);
                    Some(rx)
                } else {
                    None
                };
                (s, req_id, rx)
            };

            let total: u64 = items.iter().map(|i| i.size).sum();
            bus.publish(BusEvent::Asked(TransferRequest {
                protocol: ProtocolId::Xiaomi,
                id: req_id.clone(),
                peer_id: None,
                address: Some(remote.to_string()),
                sender: Some(sender_name.clone()),
                model: Some("Xiaomi HyperOS".into()),
                files: items
                    .iter()
                    .map(|i| OfferedFile {
                        name: safe_name(&i.name, "xiaomi-file"),
                        size: Some(i.size),
                        kind: i.file_type.clone(),
                    })
                    .collect(),
                urls: Vec::new(),
                total_bytes: Some(total),
                waits: settings.ask,
                trusted: false,
                contact: false,
                pin: None,
                icon_path: None,
            }));

            if let Some(rx) = ask_rx {
                if !rx.await.unwrap_or(false) {
                    bus.publish(BusEvent::Lost {
                        protocol: ProtocolId::Xiaomi,
                        id: req_id,
                        reason: "declined".into(),
                    });
                    continue;
                }
            }

            let _ = std::fs::create_dir_all(&settings.save_folder);
            let mut stored_names = Vec::with_capacity(items.len());
            for item in &items {
                use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
                let bytes = item
                    .data_b64
                    .as_deref()
                    .and_then(|b| B64.decode(b).ok())
                    .unwrap_or_default();
                let clean = safe_name(&item.name, "xiaomi-file");
                let mut n = 0u32;
                let dest = loop {
                    let c = settings.save_folder.join(numbered(&clean, n));
                    if !c.exists() {
                        break c;
                    }
                    n += 1;
                };
                if tokio::fs::write(&dest, &bytes).await.is_ok() {
                    if let Some(f) = dest.file_name() {
                        stored_names.push(f.to_string_lossy().into_owned());
                    }
                }
            }
            let ack = aes_encrypt_line(&key, "{\"ok\":true}") + "\n";
            let _ = write_half.write_all(ack.as_bytes()).await;
            let _ = write_half.flush().await;

            bus.publish(BusEvent::Stored(StoredResult {
                protocol: ProtocolId::Xiaomi,
                id: req_id,
                peer_id: None,
                sender: Some(sender_name),
                folder: settings.save_folder,
                names: stored_names,
                live_pairs: Vec::new(),
                times: Vec::new(),
            }));
        }
    }
}

impl Protocol for XiaomiProtocol {
    fn id(&self) -> ProtocolId {
        ProtocolId::Xiaomi
    }

    fn start(&self, settings: ProtocolSettings) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let listener = bind_xiaomi_listener(self.port_override).await?;
            let bound = listener.local_addr().map_err(|e| e.to_string())?.port();
            let (stop_tx, mut stop_rx) = watch::channel(false);
            {
                let mut guard = self.inner.lock().await;
                if let Some(old) = guard.stop_tx.take() {
                    let _ = old.send(true);
                }
                guard.settings = Some(settings.clone());
                guard.bound_port = bound;
                guard.stop_tx = Some(stop_tx);
            }
            let bus = self.bus.clone();
            let inner = Arc::clone(&self.inner);
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = stop_rx.changed() => break,
                        res = listener.accept() => {
                            let Ok((stream, addr)) = res else { break; };
                            tokio::spawn(handle_client(stream, addr.ip(), bus.clone(), Arc::clone(&inner)));
                        }
                    }
                }
            });
            self.bus.publish(BusEvent::Ready {
                protocol: ProtocolId::Xiaomi,
                name: settings.device_name,
            });
            Ok(())
        })
    }

    fn stop(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let mut guard = self.inner.lock().await;
            if let Some(tx) = guard.stop_tx.take() {
                let _ = tx.send(true);
            }
            guard.looking = false;
            self.bus.publish(BusEvent::Stopped {
                protocol: ProtocolId::Xiaomi,
            });
        })
    }

    fn set_looking(&self, on: bool) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            self.inner.lock().await.looking = on;
            self.bus.publish(BusEvent::Looking {
                protocol: ProtocolId::Xiaomi,
                on,
                beacon: None,
                why: None,
            });
            Ok(())
        })
    }

    fn send(&self, req: SendRequest) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let paths: Vec<PathBuf> = match &req.payload {
                SendPayload::Files(p) => p.clone(),
                SendPayload::Urls(_) => return Err("Xiaomi Share sends files only".into()),
            };
            let (_, addr) = self
                .inner
                .lock()
                .await
                .peers
                .get(&req.peer_id)
                .cloned()
                .ok_or_else(|| "Xiaomi peer not found".to_string())?;
            let settings = self
                .inner
                .lock()
                .await
                .settings
                .clone()
                .ok_or_else(|| "Xiaomi not started".to_string())?;

            let mut list = Vec::with_capacity(paths.len());
            let mut total = 0u64;
            for p in &paths {
                use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
                let bytes = tokio::fs::read(p).await.map_err(|e| e.to_string())?;
                total += bytes.len() as u64;
                list.push(XiaomiFileItem {
                    name: p
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "file".into()),
                    uri: String::new(),
                    size: bytes.len() as u64,
                    file_type: "application/octet-stream".into(),
                    data_b64: Some(B64.encode(&bytes)),
                });
            }

            let mut stream = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
            let (read_half, mut write_half) = stream.split();
            let mut reader = BufReader::new(read_half);

            let (p, _, priv_k, pub_k) = generate_dh_keypair();
            let init = serde_json::json!({
                "iq": { "action": "send_pk", "param": pub_k.to_be_hex() }
            })
            .to_string()
                + "\n";
            write_half.write_all(init.as_bytes()).await.map_err(|e| e.to_string())?;
            write_half.flush().await.map_err(|e| e.to_string())?;

            let mut resp_line = String::new();
            reader.read_line(&mut resp_line).await.map_err(|e| e.to_string())?;
            let resp_v: serde_json::Value =
                serde_json::from_str(resp_line.trim()).map_err(|e| e.to_string())?;
            let peer_pk = U512::from_be_hex(resp_v["iq"]["pk"].as_str().unwrap_or_default())?;
            let key = derive_aes128_from_shared(&peer_pk, &priv_k, &p);

            self.bus.publish(BusEvent::SendProgress {
                protocol: ProtocolId::Xiaomi,
                id: req.id.clone(),
                state: SendState::Sending,
                done: 0,
                total,
            });

            let payload = serde_json::json!({
                "sender": settings.device_name,
                "list": list,
            })
            .to_string();
            let enc = aes_encrypt_line(&key, &payload) + "\n";
            write_half.write_all(enc.as_bytes()).await.map_err(|e| e.to_string())?;
            write_half.flush().await.map_err(|e| e.to_string())?;

            let mut ack_line = String::new();
            reader.read_line(&mut ack_line).await.map_err(|e| e.to_string())?;
            let _ = aes_decrypt_line(&key, ack_line.trim())?;

            self.bus.publish(BusEvent::SendProgress {
                protocol: ProtocolId::Xiaomi,
                id: req.id,
                state: SendState::Sent,
                done: total,
                total,
            });
            Ok(())
        })
    }

    fn answer(&self, id: &str, accept: bool) -> BoxFuture<'_, bool> {
        let id = id.to_string();
        Box::pin(async move {
            if let Some(tx) = self.inner.lock().await.decisions.remove(&id) {
                let _ = tx.send(accept);
                return true;
            }
            false
        })
    }

    fn cancel(&self, _id: &str) -> BoxFuture<'_, bool> {
        Box::pin(async move { false })
    }

    fn apply_settings(&self, settings: ProtocolSettings) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            self.inner.lock().await.settings = Some(settings);
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn xiaomi_legacy_dh_and_offer_loopback() {
        let tmp = std::env::temp_dir().join(format!("nd-xiaomi-test-{}", std::process::id()));
        let rx_dir = tmp.join("rx");
        let tx_dir = tmp.join("tx");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&rx_dir).unwrap();
        std::fs::create_dir_all(&tx_dir).unwrap();

        let (rx_bus, _) = EventBus::new();
        let (tx_bus, _) = EventBus::new();
        let mut rx_ev = rx_bus.subscribe();

        let rx = XiaomiProtocol::with_port(rx_bus, Some(0));
        let tx = XiaomiProtocol::with_port(tx_bus, Some(0));
        rx.start(ProtocolSettings {
            device_name: "RxPC".into(),
            save_folder: rx_dir.clone(),
            ask: false,
            preserve_timestamps: true,
            original_media: true,
        })
        .await
        .unwrap();
        tx.start(ProtocolSettings {
            device_name: "TxPC".into(),
            save_folder: tmp.join("tx_save"),
            ask: false,
            preserve_timestamps: true,
            original_media: true,
        })
        .await
        .unwrap();

        let port = rx.bound_port().await;
        let peer_id = tx
            .register_lyra_peer("RxPC", SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
            .await;

        let src = tx_dir.join("hyperos.txt");
        std::fs::write(&src, b"xiaomi hyperos payload").unwrap();
        tx.send(SendRequest {
            protocol: ProtocolId::Xiaomi,
            id: "mx-send-1".into(),
            peer_id,
            payload: SendPayload::Files(vec![src]),
        })
        .await
        .unwrap();

        let mut got = None;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            if let Ok(BusEvent::Stored(s)) = rx_ev.try_recv() {
                got = Some(s.names);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(got.unwrap(), vec!["hyperos.txt"]);
        assert_eq!(
            std::fs::read(rx_dir.join("hyperos.txt")).unwrap(),
            b"xiaomi hyperos payload"
        );

        let qr = lyra::build_qr_payload("RxPC", "192.168.1.10", port, "02:00:00:00:00:01", "WiFi", "");
        assert!(!qr.is_empty());

        rx.stop().await;
        tx.stop().await;
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
