// SPDX-License-Identifier: GPL-2.0-only
//! Native Rust Huawei Share protocol (UDP 5684 CoAP + 0xBABEFACE TCP 38790-38819).

pub mod frame;

use frame::{pack_frame, parse_frame_header, tlv, parse_tlvs};
use nd_bus::bus::{BusEvent, EventBus};
use nd_bus::protocol::{
    BoxFuture, OfferedFile, PeerInfo, Protocol, ProtocolId, ProtocolSettings, SendPayload,
    SendRequest, SendState, StoredResult, TransferRequest,
};
use nd_core::names::{numbered, safe_name};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::net::TcpStream;
use tokio::sync::{oneshot, watch, Mutex};

pub const COAP_PORT: u16 = 5684;
pub const FIRST_PORT: u16 = 38790;
pub const LAST_PORT: u16 = 38819;
pub const SHARE_CAPABILITY: u32 = 256;
pub const PEER_PREFIX: &str = "hw:";
pub const REQ_PREFIX: &str = "hwr:";

struct Inner {
    settings: Option<ProtocolSettings>,
    looking: bool,
    bound_port: u16,
    device_id_hash: String,
    peers: HashMap<String, (PeerInfo, SocketAddr)>,
    decisions: HashMap<String, oneshot::Sender<bool>>,
    stop_tx: Option<watch::Sender<bool>>,
}

pub struct HuaweiProtocol {
    bus: EventBus,
    port_override: Option<u16>,
    inner: Arc<Mutex<Inner>>,
}

impl HuaweiProtocol {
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
                device_id_hash: String::new(),
                peers: HashMap::new(),
                decisions: HashMap::new(),
                stop_tx: None,
            })),
        }
    }

    pub async fn bound_port(&self) -> u16 {
        self.inner.lock().await.bound_port
    }

    pub async fn register_peer(&self, hw_id: &str, name: &str, kind: &str, addr: SocketAddr) -> String {
        let id = format!("{PEER_PREFIX}{hw_id}");
        let peer = PeerInfo {
            protocol: ProtocolId::Huawei,
            id: id.clone(),
            name: name.to_string(),
            model: Some(format!("Huawei {kind}")),
            address: Some(addr.ip().to_string()),
        };
        self.inner.lock().await.peers.insert(id.clone(), (peer.clone(), addr));
        self.bus.publish(BusEvent::Peer(peer));
        id
    }
}

async fn bind_huawei_listener(port_override: Option<u16>) -> Result<TcpListener, String> {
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
    Err("no free port in 38790..=38819".into())
}

async fn read_huawei_frame(stream: &mut TcpStream) -> Result<(u32, u64, Vec<u8>), String> {
    let mut hdr = [0u8; 24];
    stream.read_exact(&mut hdr).await.map_err(|e| e.to_string())?;
    let (module, seq, len) = parse_frame_header(&hdr)?;
    if len > 16 * 1024 * 1024 {
        return Err("huawei frame too large".into());
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await.map_err(|e| e.to_string())?;
    Ok((module, seq, payload))
}

async fn handle_client(
    mut stream: TcpStream,
    remote: IpAddr,
    bus: EventBus,
    inner: Arc<Mutex<Inner>>,
) {
    let Ok((module, seq, opening)) = read_huawei_frame(&mut stream).await else { return; };
    if module != 8 {
        return;
    }
    let open_json: serde_json::Value = serde_json::from_slice(
        opening.split(|&b| b == 0).next().unwrap_or(&opening),
    )
    .unwrap_or_default();
    let sender_name = open_json["SENDER_NAME"]
        .as_str()
        .unwrap_or("Huawei")
        .to_string();

    let ack = serde_json::json!({
        "CODE": 4,
        "API_VERSION": 2,
        "PKG_NAME": "ohos.InterConnection.iShare",
        "SRC_BUS_NAME": "IShareEcologyAuthSession",
        "DST_BUS_NAME": "IShareEcologyAuthSession",
        "MTU_SIZE": 39968,
        "ROUTE_TYPE": 2
    })
    .to_string();
    let mut ack_bytes = ack.into_bytes();
    ack_bytes.push(0);
    if stream.write_all(&pack_frame(8, seq, &ack_bytes)).await.is_err() {
        return;
    }

    // Read file batch manifest frame (module 9, TLV list)
    let Ok((9, _, batch_raw)) = read_huawei_frame(&mut stream).await else { return; };
    let Ok(items) = parse_tlvs(&batch_raw) else { return; };
    let names: Vec<String> = items
        .iter()
        .filter(|(tag, _)| *tag == 1)
        .map(|(_, v)| safe_name(&String::from_utf8_lossy(v), "file"))
        .collect();
    if names.is_empty() {
        return;
    }

    let (settings, req_id, ask_rx) = {
        let mut guard = inner.lock().await;
        let Some(s) = guard.settings.clone() else { return; };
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

    bus.publish(BusEvent::Asked(TransferRequest {
        protocol: ProtocolId::Huawei,
        id: req_id.clone(),
        peer_id: None,
        address: Some(remote.to_string()),
        sender: Some(sender_name.clone()),
        model: Some("Huawei".into()),
        files: names
            .iter()
            .map(|n| OfferedFile {
                name: n.clone(),
                size: None,
                kind: "application/octet-stream".into(),
            })
            .collect(),
        urls: Vec::new(),
        total_bytes: None,
        waits: settings.ask,
        trusted: false,
        contact: false,
        pin: None,
        icon_path: None,
    }));

    let accepted = match ask_rx {
        Some(rx) => rx.await.unwrap_or(false),
        None => true,
    };
    let reply = if accepted { b"accept".as_slice() } else { b"reject".as_slice() };
    if stream.write_all(&pack_frame(9, 1, &tlv(2, reply))).await.is_err() || !accepted {
        return;
    }

    let _ = std::fs::create_dir_all(&settings.save_folder);
    let mut stored = Vec::with_capacity(names.len());
    for name in &names {
        let Ok((10, _, data)) = read_huawei_frame(&mut stream).await else { return; };
        let mut n = 0u32;
        let dest = loop {
            let c = settings.save_folder.join(numbered(name, n));
            if !c.exists() {
                break c;
            }
            n += 1;
        };
        if tokio::fs::write(&dest, &data).await.is_ok() {
            if let Some(f) = dest.file_name() {
                stored.push(f.to_string_lossy().into_owned());
            }
        }
    }

    let _ = stream.write_all(&pack_frame(9, 2, &tlv(5, b"done"))).await;
    bus.publish(BusEvent::Stored(StoredResult {
        protocol: ProtocolId::Huawei,
        id: req_id,
        peer_id: None,
        sender: Some(sender_name),
        folder: settings.save_folder,
        names: stored,
        live_pairs: Vec::new(),
        times: Vec::new(),
    }));
}

impl Protocol for HuaweiProtocol {
    fn id(&self) -> ProtocolId {
        ProtocolId::Huawei
    }

    fn start(&self, settings: ProtocolSettings) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let listener = bind_huawei_listener(self.port_override).await?;
            let bound = listener.local_addr().map_err(|e| e.to_string())?.port();
            let id_hash = hex::encode(&Sha256::digest(settings.device_name.as_bytes())[..8]);
            let (stop_tx, mut stop_rx) = watch::channel(false);
            {
                let mut guard = self.inner.lock().await;
                if let Some(old) = guard.stop_tx.take() {
                    let _ = old.send(true);
                }
                guard.settings = Some(settings.clone());
                guard.bound_port = bound;
                guard.device_id_hash = id_hash;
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
                protocol: ProtocolId::Huawei,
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
                protocol: ProtocolId::Huawei,
            });
        })
    }

    fn set_looking(&self, on: bool) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            self.inner.lock().await.looking = on;
            self.bus.publish(BusEvent::Looking {
                protocol: ProtocolId::Huawei,
                on,
                beacon: None,
                why: None,
            });
            Ok(())
        })
    }

    fn send(&self, req: SendRequest) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let paths = match &req.payload {
                SendPayload::Files(p) => p.clone(),
                SendPayload::Urls(_) => return Err("Huawei Share sends files only".into()),
            };
            let (addr, settings, id_hash) = {
                let guard = self.inner.lock().await;
                let (_, addr) = guard
                    .peers
                    .get(&req.peer_id)
                    .cloned()
                    .ok_or_else(|| "Huawei peer not found".to_string())?;
                let s = guard
                    .settings
                    .clone()
                    .ok_or_else(|| "Huawei not started".to_string())?;
                (addr, s, guard.device_id_hash.clone())
            };

            let mut files_data = Vec::with_capacity(paths.len());
            let mut batch_tlv = Vec::new();
            let mut total = 0u64;
            for p in &paths {
                let data = tokio::fs::read(p).await.map_err(|e| e.to_string())?;
                total += data.len() as u64;
                let name = p
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "file".into());
                batch_tlv.extend_from_slice(&tlv(1, name.as_bytes()));
                files_data.push(data);
            }

            let mut stream = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
            let open = serde_json::json!({
                "CODE": 4,
                "DEVICE_ID": id_hash,
                "SENDER_NAME": settings.device_name,
                "DST_BUS_NAME": "IShareEcologyAuthSession",
                "API_VERSION": 2
            })
            .to_string();
            let mut open_bytes = open.into_bytes();
            open_bytes.push(0);
            stream
                .write_all(&pack_frame(8, 1, &open_bytes))
                .await
                .map_err(|e| e.to_string())?;
            let _ = read_huawei_frame(&mut stream).await?;

            self.bus.publish(BusEvent::SendProgress {
                protocol: ProtocolId::Huawei,
                id: req.id.clone(),
                state: SendState::Asking,
                done: 0,
                total,
            });
            stream
                .write_all(&pack_frame(9, 1, &batch_tlv))
                .await
                .map_err(|e| e.to_string())?;
            let (_, _, dec_raw) = read_huawei_frame(&mut stream).await?;
            let dec = parse_tlvs(&dec_raw)?;
            if !dec.iter().any(|(t, v)| *t == 2 && *v == b"accept") {
                self.bus.publish(BusEvent::SendProgress {
                    protocol: ProtocolId::Huawei,
                    id: req.id,
                    state: SendState::Declined,
                    done: 0,
                    total,
                });
                return Ok(());
            }

            let mut done = 0u64;
            for (idx, data) in files_data.into_iter().enumerate() {
                stream
                    .write_all(&pack_frame(10, idx as u64 + 1, &data))
                    .await
                    .map_err(|e| e.to_string())?;
                done += data.len() as u64;
                self.bus.publish(BusEvent::SendProgress {
                    protocol: ProtocolId::Huawei,
                    id: req.id.clone(),
                    state: SendState::Sending,
                    done,
                    total,
                });
            }
            let _ = read_huawei_frame(&mut stream).await?;

            self.bus.publish(BusEvent::SendProgress {
                protocol: ProtocolId::Huawei,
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

    #[test]
    fn huawei_varint_tlv_and_gcm16_round_trip() {
        let packet = frame::tlv(6, &frame::tlv(2, b"public-key"));
        let outer = frame::parse_tlvs(&packet).unwrap();
        assert_eq!(outer[0].0, 6);
        let inner = frame::parse_tlvs(outer[0].1).unwrap();
        assert_eq!(inner[0], (2, b"public-key".as_slice()));

        let key = [0x42u8; 32];
        let (ct, nonce) = frame::encrypt_gcm16(&key, b"huawei share control").unwrap();
        let pt = frame::decrypt_gcm16(&key, &nonce, &ct).unwrap();
        assert_eq!(pt, b"huawei share control");
    }

    #[tokio::test]
    async fn huawei_loopback_file_transfer() {
        let tmp = std::env::temp_dir().join(format!("nd-huawei-test-{}", std::process::id()));
        let rx_dir = tmp.join("rx");
        let tx_dir = tmp.join("tx");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&rx_dir).unwrap();
        std::fs::create_dir_all(&tx_dir).unwrap();

        let (rx_bus, _) = EventBus::new();
        let (tx_bus, _) = EventBus::new();
        let mut rx_ev = rx_bus.subscribe();

        let rx = HuaweiProtocol::with_port(rx_bus, Some(0));
        let tx = HuaweiProtocol::with_port(tx_bus, Some(0));
        rx.start(ProtocolSettings {
            device_name: "MateBook".into(),
            save_folder: rx_dir.clone(),
            ask: false,
            preserve_timestamps: true,
            original_media: true,
        })
        .await
        .unwrap();
        tx.start(ProtocolSettings {
            device_name: "Pura70".into(),
            save_folder: tmp.join("tx_save"),
            ask: false,
            preserve_timestamps: true,
            original_media: true,
        })
        .await
        .unwrap();

        let port = rx.bound_port().await;
        let peer_id = tx
            .register_peer("aabb", "MateBook", "电脑", SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
            .await;

        let src = tx_dir.join("dfile.bin");
        let payload = vec![0x33u8; 49152];
        std::fs::write(&src, &payload).unwrap();

        tx.send(SendRequest {
            protocol: ProtocolId::Huawei,
            id: "hw-1".into(),
            peer_id,
            payload: SendPayload::Files(vec![src]),
        })
        .await
        .unwrap();

        let mut stored = None;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            if let Ok(BusEvent::Stored(s)) = rx_ev.try_recv() {
                stored = Some(s.names);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(stored.unwrap(), vec!["dfile.bin"]);
        assert_eq!(std::fs::read(rx_dir.join("dfile.bin")).unwrap(), payload);

        rx.stop().await;
        tx.stop().await;
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
