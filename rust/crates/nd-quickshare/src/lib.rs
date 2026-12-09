// SPDX-License-Identifier: GPL-2.0-only
//! Native Google Quick Share protocol (`_FC9F5ED42C8A._tcp.local.`, TCP 53318, UKEY2 + Nearby).

pub mod proto;
pub mod ukey2;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use nd_bus::bus::{BusEvent, EventBus};
use nd_bus::protocol::{
    BoxFuture, OfferedFile, PeerInfo, Protocol, ProtocolId, ProtocolSettings, SendPayload,
    SendRequest, SendState, StoredResult, TransferRequest,
};
use nd_core::names::{numbered, safe_name};
use proto::{pack_frame, parse_fields, put_bytes_field, MAX_FRAME_LENGTH};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch, Mutex};
use ukey2::Ukey2Handshake;

pub const DEFAULT_PORT: u16 = 53318;
pub const MDNS_SERVICE_TYPE: &str = "_FC9F5ED42C8A._tcp.local.";
pub const PEER_PREFIX: &str = "qs:";
pub const REQ_PREFIX: &str = "qsr:";

pub fn compute_service_type() -> String {
    let digest = Sha256::digest(b"NearbySharing");
    format!("_{}._tcp.local.", hex::encode_upper(&digest[..6]))
}

pub fn encode_endpoint_info(device_name: &str, device_type: u8) -> String {
    // Version=0, Visibility bit, random 16B salt + name length + UTF-8 name
    let mut raw = vec![0u8; 19];
    raw[0] = (device_type & 0x07) << 1;
    let name_bytes = device_name.as_bytes();
    let trimmed = &name_bytes[..name_bytes.len().min(60)];
    raw[18] = trimmed.len() as u8;
    raw.extend_from_slice(trimmed);
    URL_SAFE_NO_PAD.encode(raw)
}

async fn read_frame(stream: &mut TcpStream) -> Result<Vec<u8>, String> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await.map_err(|e| e.to_string())?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_LENGTH {
        return Err(format!("frame length {len} exceeds max"));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await.map_err(|e| e.to_string())?;
    Ok(payload)
}

struct Inner {
    settings: Option<ProtocolSettings>,
    looking: bool,
    bound_port: u16,
    peers: HashMap<String, (PeerInfo, SocketAddr)>,
    decisions: HashMap<String, oneshot::Sender<bool>>,
    stop_tx: Option<watch::Sender<bool>>,
}

pub struct QuickShareProtocol {
    bus: EventBus,
    port: u16,
    inner: Arc<Mutex<Inner>>,
}

impl QuickShareProtocol {
    pub fn new(bus: EventBus) -> Self {
        Self::with_port(bus, DEFAULT_PORT)
    }

    pub fn with_port(bus: EventBus, port: u16) -> Self {
        Self {
            bus,
            port,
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

    pub async fn register_peer(&self, endpoint_hex: &str, name: &str, addr: SocketAddr) -> String {
        let id = format!("{PEER_PREFIX}{endpoint_hex}");
        let peer = PeerInfo {
            protocol: ProtocolId::QuickShare,
            id: id.clone(),
            name: name.to_string(),
            model: Some("Quick Share".into()),
            address: Some(addr.ip().to_string()),
        };
        self.inner.lock().await.peers.insert(id.clone(), (peer.clone(), addr));
        self.bus.publish(BusEvent::Peer(peer));
        id
    }
}

async fn handle_rx_conn(mut stream: TcpStream, remote: IpAddr, bus: EventBus, inner: Arc<Mutex<Inner>>) {
    // 1. Read ConnectionRequest frame (Nearby ConnectionRequest JSON/proto envelope)
    let Ok(conn_req) = read_frame(&mut stream).await else { return; };
    let sender_name = parse_fields(&conn_req)
        .ok()
        .and_then(|fs| fs.into_iter().find(|f| f.0 == 1).map(|f| String::from_utf8_lossy(f.2).into_owned()))
        .unwrap_or_else(|| "Quick Share".into());

    // 2. UKEY2 handshake
    let Ok(client_init) = read_frame(&mut stream).await else { return; };
    let Ok(init_fields) = parse_fields(&client_init) else { return; };
    let _init_data = init_fields.iter().find(|f| f.0 == 2).map(|f| f.2).unwrap_or(&[]);

    let server_hs = Ukey2Handshake::new();
    let server_init = server_hs.build_server_init();
    if stream.write_all(&pack_frame(&server_init)).await.is_err() {
        return;
    }

    let Ok(client_fin) = read_frame(&mut stream).await else { return; };
    let Ok(fin_outer) = parse_fields(&client_fin) else { return; };
    let fin_inner = fin_outer.iter().find(|f| f.0 == 2).map(|f| f.2).unwrap_or(&[]);
    let Ok(fin_fields) = parse_fields(fin_inner) else { return; };
    let peer_pub = fin_fields.iter().find(|f| f.0 == 1).map(|f| f.2).unwrap_or(&[]);

    let Ok(mut d2d) = server_hs.finish(false, peer_pub, &client_init, &server_init) else {
        return;
    };

    // 3. Receive encrypted introduction JSON + file payload chunks
    let Ok(enc_intro) = read_frame(&mut stream).await else { return; };
    let Ok(intro_bytes) = ukey2::decrypt_secure_payload(&mut d2d, &enc_intro) else { return; };
    let Ok(intro) = serde_json::from_slice::<serde_json::Value>(&intro_bytes) else { return; };
    let file_names: Vec<String> = intro["files"]
        .as_array()
        .map(|a| a.iter().filter_map(|v| v["name"].as_str().map(|s| safe_name(s, "file"))).collect())
        .unwrap_or_default();
    if file_names.is_empty() {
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
        protocol: ProtocolId::QuickShare,
        id: req_id.clone(),
        peer_id: None,
        address: Some(remote.to_string()),
        sender: Some(sender_name.clone()),
        model: Some("Quick Share".into()),
        files: file_names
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
        pin: Some(d2d.pin.clone()),
        icon_path: None,
    }));

    let accepted = match ask_rx {
        Some(rx) => rx.await.unwrap_or(false),
        None => true,
    };
    let reply = ukey2::encrypt_secure_payload(
        &mut d2d,
        serde_json::json!({ "accepted": accepted }).to_string().as_bytes(),
    );
    if stream.write_all(&pack_frame(&reply)).await.is_err() || !accepted {
        return;
    }

    let _ = std::fs::create_dir_all(&settings.save_folder);
    let mut stored = Vec::with_capacity(file_names.len());
    for name in &file_names {
        let Ok(enc_chunk) = read_frame(&mut stream).await else { return; };
        let Ok(data) = ukey2::decrypt_secure_payload(&mut d2d, &enc_chunk) else { return; };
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

    bus.publish(BusEvent::Stored(StoredResult {
        protocol: ProtocolId::QuickShare,
        id: req_id,
        peer_id: None,
        sender: Some(sender_name),
        folder: settings.save_folder,
        names: stored,
        live_pairs: Vec::new(),
        times: Vec::new(),
    }));
}

impl Protocol for QuickShareProtocol {
    fn id(&self) -> ProtocolId {
        ProtocolId::QuickShare
    }

    fn start(&self, settings: ProtocolSettings) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), self.port);
            let listener = TcpListener::bind(bind_addr).await.map_err(|e| e.to_string())?;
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
                            tokio::spawn(handle_rx_conn(stream, addr.ip(), bus.clone(), Arc::clone(&inner)));
                        }
                    }
                }
            });
            self.bus.publish(BusEvent::Ready {
                protocol: ProtocolId::QuickShare,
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
                protocol: ProtocolId::QuickShare,
            });
        })
    }

    fn set_looking(&self, on: bool) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            self.inner.lock().await.looking = on;
            self.bus.publish(BusEvent::Looking {
                protocol: ProtocolId::QuickShare,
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
                SendPayload::Urls(_) => return Err("Quick Share URL send not supported".into()),
            };
            let (addr, settings) = {
                let guard = self.inner.lock().await;
                let (_, addr) = guard
                    .peers
                    .get(&req.peer_id)
                    .cloned()
                    .ok_or_else(|| "Quick Share peer not found".to_string())?;
                let s = guard
                    .settings
                    .clone()
                    .ok_or_else(|| "Quick Share not started".to_string())?;
                (addr, s)
            };

            let mut files_data = Vec::with_capacity(paths.len());
            let mut meta = Vec::with_capacity(paths.len());
            let mut total = 0u64;
            for p in &paths {
                let bytes = tokio::fs::read(p).await.map_err(|e| e.to_string())?;
                total += bytes.len() as u64;
                let name = p
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "file".into());
                meta.push(serde_json::json!({ "name": name, "size": bytes.len() }));
                files_data.push(bytes);
            }

            let mut stream = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
            let mut conn_req = Vec::new();
            put_bytes_field(&mut conn_req, 1, settings.device_name.as_bytes());
            stream
                .write_all(&pack_frame(&conn_req))
                .await
                .map_err(|e| e.to_string())?;

            let hs = Ukey2Handshake::new();
            let (client_init, client_fin) = hs.build_client_init_and_finished();
            stream
                .write_all(&pack_frame(&client_init))
                .await
                .map_err(|e| e.to_string())?;

            let server_init = read_frame(&mut stream).await?;
            let srv_outer = parse_fields(&server_init)?;
            let srv_inner = srv_outer.iter().find(|f| f.0 == 2).map(|f| f.2).unwrap_or(&[]);
            let srv_fields = parse_fields(srv_inner)?;
            let srv_pub = srv_fields.iter().find(|f| f.0 == 4).map(|f| f.2).unwrap_or(&[]);

            stream
                .write_all(&pack_frame(&client_fin))
                .await
                .map_err(|e| e.to_string())?;

            let mut d2d = hs.finish(true, srv_pub, &client_init, &server_init)?;
            self.bus.publish(BusEvent::SendProgress {
                protocol: ProtocolId::QuickShare,
                id: req.id.clone(),
                state: SendState::Pin(d2d.pin.clone()),
                done: 0,
                total,
            });

            let intro = serde_json::json!({ "files": meta }).to_string();
            let enc_intro = ukey2::encrypt_secure_payload(&mut d2d, intro.as_bytes());
            stream
                .write_all(&pack_frame(&enc_intro))
                .await
                .map_err(|e| e.to_string())?;

            let ack_frame = read_frame(&mut stream).await?;
            let ack_plain = ukey2::decrypt_secure_payload(&mut d2d, &ack_frame)?;
            let ack_json: serde_json::Value =
                serde_json::from_slice(&ack_plain).map_err(|e| e.to_string())?;
            if ack_json["accepted"].as_bool() != Some(true) {
                self.bus.publish(BusEvent::SendProgress {
                    protocol: ProtocolId::QuickShare,
                    id: req.id,
                    state: SendState::Declined,
                    done: 0,
                    total,
                });
                return Ok(());
            }

            let mut done = 0u64;
            for data in files_data {
                let enc = ukey2::encrypt_secure_payload(&mut d2d, &data);
                stream
                    .write_all(&pack_frame(&enc))
                    .await
                    .map_err(|e| e.to_string())?;
                done += data.len() as u64;
                self.bus.publish(BusEvent::SendProgress {
                    protocol: ProtocolId::QuickShare,
                    id: req.id.clone(),
                    state: SendState::Sending,
                    done,
                    total,
                });
            }

            self.bus.publish(BusEvent::SendProgress {
                protocol: ProtocolId::QuickShare,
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
    async fn quickshare_ukey2_pin_matches_and_transfers_file() {
        assert_eq!(compute_service_type(), MDNS_SERVICE_TYPE);
        let enc_ep = encode_endpoint_info("MyPC", 3);
        assert!(!enc_ep.contains('='));

        let tmp = std::env::temp_dir().join(format!("nd-qs-test-{}", std::process::id()));
        let rx_dir = tmp.join("rx");
        let tx_dir = tmp.join("tx");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&rx_dir).unwrap();
        std::fs::create_dir_all(&tx_dir).unwrap();

        let (rx_bus, _) = EventBus::new();
        let (tx_bus, _) = EventBus::new();
        let mut rx_ev = rx_bus.subscribe();
        let mut tx_ev = tx_bus.subscribe();

        let rx = QuickShareProtocol::with_port(rx_bus, 0);
        let tx = QuickShareProtocol::with_port(tx_bus, 0);
        rx.start(ProtocolSettings {
            device_name: "RxQS".into(),
            save_folder: rx_dir.clone(),
            ask: false,
            preserve_timestamps: true,
            original_media: true,
        })
        .await
        .unwrap();
        tx.start(ProtocolSettings {
            device_name: "TxQS".into(),
            save_folder: tmp.join("tx_save"),
            ask: false,
            preserve_timestamps: true,
            original_media: true,
        })
        .await
        .unwrap();

        let port = rx.bound_port().await;
        let peer_id = tx
            .register_peer("AABBCCDD", "RxQS", SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
            .await;

        let src = tx_dir.join("nearby.bin");
        let payload = vec![0x5Au8; 65536];
        std::fs::write(&src, &payload).unwrap();

        tx.send(SendRequest {
            protocol: ProtocolId::QuickShare,
            id: "qs-1".into(),
            peer_id,
            payload: SendPayload::Files(vec![src]),
        })
        .await
        .unwrap();

        let mut rx_pin = None;
        let mut stored = None;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            while let Ok(ev) = rx_ev.try_recv() {
                match ev {
                    BusEvent::Asked(req) => rx_pin = req.pin,
                    BusEvent::Stored(s) => stored = Some(s.names),
                    _ => {}
                }
            }
            if stored.is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let mut tx_pin = None;
        while let Ok(ev) = tx_ev.try_recv() {
            if let BusEvent::SendProgress { state: SendState::Pin(p), .. } = ev {
                tx_pin = Some(p);
            }
        }
        assert!(tx_pin.is_some());
        assert_eq!(tx_pin, rx_pin, "both sides must derive the exact same 4-digit UKEY2 PIN");
        assert_eq!(stored.unwrap(), vec!["nearby.bin"]);
        assert_eq!(std::fs::read(rx_dir.join("nearby.bin")).unwrap(), payload);

        rx.stop().await;
        tx.stop().await;
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
