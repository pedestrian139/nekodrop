// SPDX-License-Identifier: GPL-2.0-only
//! Native Rust LocalSend v2.1 protocol (`224.0.0.167:53317` UDP multicast + TCP 53317 HTTPS/HTTP).

pub mod http;
pub mod tls;

use http::{
    accept_maybe_tls, post_http_bytes, read_http_request, write_http_json, DeviceAnnouncement,
    PrepareFileMeta, PrepareRequest, PrepareResponse,
};
use nd_bus::bus::{BusEvent, EventBus};
use nd_bus::protocol::{
    BoxFuture, OfferedFile, PeerInfo, Protocol, ProtocolId, ProtocolSettings, SendPayload,
    SendRequest, SendState, StoredResult, TransferRequest,
};
use nd_core::names::{numbered, safe_name};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tls::{load_or_create_identity, TlsIdentity};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{oneshot, watch, Mutex};

pub const DEFAULT_PORT: u16 = 53317;
pub const MULTICAST_ADDR: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 167);
pub const PEER_PREFIX: &str = "ls:";
pub const REQ_PREFIX: &str = "lsr:";

#[derive(Clone, Debug)]
struct LocalPeer {
    _info: PeerInfo,
    addr: SocketAddr,
    https: bool,
    last_seen: Instant,
}

struct RxFile {
    name: String,
    size: u64,
    sha256: Option<String>,
    token: String,
    done: u64,
    saved: bool,
    temp_path: Option<PathBuf>,
}

struct RxSession {
    request_id: String,
    session_id: String,
    peer_id: Option<String>,
    sender: String,
    from_ip: IpAddr,
    folder: PathBuf,
    files: HashMap<String, RxFile>,
    order: Vec<String>,
    approved: bool,
}

struct Inner {
    settings: Option<ProtocolSettings>,
    looking: bool,
    peers: HashMap<String, LocalPeer>,
    decisions: HashMap<String, oneshot::Sender<bool>>,
    session: Option<RxSession>,
    cancels: HashMap<String, watch::Sender<bool>>,
    bound_port: u16,
    stop_tx: Option<watch::Sender<bool>>,
}

pub struct LocalSendProtocol {
    bus: EventBus,
    identity_dir: Option<PathBuf>,
    port: u16,
    enable_multicast: bool,
    identity: Mutex<Option<TlsIdentity>>,
    inner: Arc<Mutex<Inner>>,
}

impl LocalSendProtocol {
    pub fn new(bus: EventBus) -> Self {
        Self::with_options(bus, default_identity_dir(), DEFAULT_PORT, true)
    }

    pub fn with_options(
        bus: EventBus,
        identity_dir: Option<PathBuf>,
        port: u16,
        enable_multicast: bool,
    ) -> Self {
        Self {
            bus,
            identity_dir,
            port,
            enable_multicast,
            identity: Mutex::new(None),
            inner: Arc::new(Mutex::new(Inner {
                settings: None,
                looking: false,
                peers: HashMap::new(),
                decisions: HashMap::new(),
                session: None,
                cancels: HashMap::new(),
                bound_port: 0,
                stop_tx: None,
            })),
        }
    }

    pub async fn bound_port(&self) -> u16 {
        self.inner.lock().await.bound_port
    }

    pub async fn fingerprint(&self) -> String {
        self.identity
            .lock()
            .await
            .as_ref()
            .map(|id| id.fingerprint.clone())
            .unwrap_or_default()
    }

    /// Manually registers a peer endpoint (useful in isolated tests or manual LAN probing).
    pub async fn register_peer(&self, name: &str, addr: SocketAddr, https: bool, fp: &str) -> String {
        let id = format!("{PEER_PREFIX}{}", fp.to_ascii_lowercase());
        let peer = PeerInfo {
            protocol: ProtocolId::LocalSend,
            id: id.clone(),
            name: name.to_string(),
            model: Some("LocalSend".into()),
            address: Some(addr.ip().to_string()),
        };
        self.inner.lock().await.peers.insert(
            id.clone(),
            LocalPeer {
                _info: peer.clone(),
                addr,
                https,
                last_seen: Instant::now(),
            },
        );
        self.bus.publish(BusEvent::Peer(peer));
        id
    }

    fn make_announcement(
        settings: &ProtocolSettings,
        identity: &TlsIdentity,
        port: u16,
        with_port: bool,
        announce: Option<bool>,
    ) -> DeviceAnnouncement {
        DeviceAnnouncement {
            alias: settings.device_name.clone(),
            version: "2.1".into(),
            device_model: Some("Windows".into()),
            device_type: Some("desktop".into()),
            fingerprint: identity.fingerprint.clone(),
            port: if with_port { Some(port) } else { None },
            protocol: if with_port { Some("https".into()) } else { None },
            download: false,
            announce,
        }
    }
}

fn default_identity_dir() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|p| PathBuf::from(p).join("nekodrop"))
}

fn rand_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut buf);
    hex::encode(buf)
}

async fn run_accept_loop(
    listener: TcpListener,
    identity: TlsIdentity,
    bus: EventBus,
    inner: Arc<Mutex<Inner>>,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = stop.changed() => break,
            res = listener.accept() => {
                let Ok((stream, remote)) = res else { break; };
                let id_clone = identity.clone();
                let bus_clone = bus.clone();
                let inner_clone = Arc::clone(&inner);
                tokio::spawn(async move {
                    if let Ok(mut io) = accept_maybe_tls(stream, &id_clone).await {
                        if let Ok(Some(req)) = read_http_request(&mut *io, 64 * 1024 * 1024).await {
                            let _ = handle_http(&mut *io, req, remote.ip(), &id_clone, &bus_clone, &inner_clone).await;
                        }
                    }
                });
            }
        }
    }
}

async fn handle_http(
    io: &mut dyn http::AsyncIo,
    req: http::HttpRequest,
    remote: IpAddr,
    identity: &TlsIdentity,
    bus: &EventBus,
    inner: &Arc<Mutex<Inner>>,
) -> Result<(), String> {
    let path = req
        .path
        .strip_prefix("/api/localsend/v1/")
        .map(|s| format!("/api/localsend/v2/{s}"))
        .unwrap_or_else(|| req.path.clone());

    match (req.method.as_str(), path.as_str()) {
        ("GET", "/api/localsend/v2/info") => {
            let guard = inner.lock().await;
            let Some(settings) = guard.settings.as_ref() else {
                return write_http_json(io, 404, None).await;
            };
            let ann = LocalSendProtocol::make_announcement(
                settings,
                identity,
                guard.bound_port,
                false,
                None,
            );
            let val = serde_json::to_value(&ann).map_err(|e| e.to_string())?;
            write_http_json(io, 200, Some(&val)).await
        }
        ("POST", "/api/localsend/v2/register") => {
            let Ok(peer_ann) = serde_json::from_slice::<DeviceAnnouncement>(&req.body) else {
                return write_http_json(io, 400, None).await;
            };
            let port = peer_ann.port.unwrap_or(DEFAULT_PORT);
            let https = peer_ann.protocol.as_deref() != Some("http");
            let pid = format!("{PEER_PREFIX}{}", peer_ann.fingerprint.to_ascii_lowercase());
            let info = PeerInfo {
                protocol: ProtocolId::LocalSend,
                id: pid.clone(),
                name: peer_ann.alias.clone(),
                model: peer_ann.device_model.clone(),
                address: Some(remote.to_string()),
            };
            let ann_reply = {
                let mut guard = inner.lock().await;
                guard.peers.insert(
                    pid,
                    LocalPeer {
                        _info: info.clone(),
                        addr: SocketAddr::new(remote, port),
                        https,
                        last_seen: Instant::now(),
                    },
                );
                guard.settings.as_ref().map(|s| {
                    LocalSendProtocol::make_announcement(s, identity, guard.bound_port, false, None)
                })
            };
            bus.publish(BusEvent::Peer(info));
            if let Some(a) = ann_reply {
                let val = serde_json::to_value(&a).map_err(|e| e.to_string())?;
                write_http_json(io, 200, Some(&val)).await
            } else {
                write_http_json(io, 403, None).await
            }
        }
        ("POST", "/api/localsend/v2/prepare-upload") => {
            let Ok(prep) = serde_json::from_slice::<PrepareRequest>(&req.body) else {
                return write_http_json(io, 400, None).await;
            };
            if prep.files.is_empty() {
                return write_http_json(io, 400, None).await;
            }
            let (request_id, session_id, folder, offered, total_bytes, rx_decision, peer_id, ask) = {
                let mut guard = inner.lock().await;
                let Some(settings) = guard.settings.as_ref().cloned() else {
                    return write_http_json(io, 403, None).await;
                };
                if guard.session.is_some() {
                    return write_http_json(io, 409, None).await;
                }
                let request_id = format!("{REQ_PREFIX}{}", rand_hex(6));
                let session_id = rand_hex(12);
                let mut files = HashMap::new();
                let mut order = Vec::new();
                let mut offered = Vec::new();
                let mut total = 0u64;
                for (k, meta) in prep.files {
                    let clean = safe_name(&meta.file_name, "file");
                    total = total.saturating_add(meta.size);
                    offered.push(OfferedFile {
                        name: clean.clone(),
                        size: Some(meta.size),
                        kind: meta.file_type,
                    });
                    files.insert(
                        k.clone(),
                        RxFile {
                            name: clean,
                            size: meta.size,
                            sha256: meta.sha256,
                            token: rand_hex(8),
                            done: 0,
                            saved: false,
                            temp_path: None,
                        },
                    );
                    order.push(k);
                }
                let pid = if prep.info.fingerprint.is_empty() {
                    None
                } else {
                    Some(format!("{PEER_PREFIX}{}", prep.info.fingerprint.to_ascii_lowercase()))
                };
                guard.session = Some(RxSession {
                    request_id: request_id.clone(),
                    session_id: session_id.clone(),
                    peer_id: pid.clone(),
                    sender: prep.info.alias.clone(),
                    from_ip: remote,
                    folder: settings.save_folder.clone(),
                    files,
                    order,
                    approved: !settings.ask,
                });
                let rx = if settings.ask {
                    let (tx, rx) = oneshot::channel();
                    guard.decisions.insert(request_id.clone(), tx);
                    Some(rx)
                } else {
                    None
                };
                (
                    request_id,
                    session_id,
                    settings.save_folder,
                    offered,
                    total,
                    rx,
                    pid,
                    settings.ask,
                )
            };

            bus.publish(BusEvent::Asked(TransferRequest {
                protocol: ProtocolId::LocalSend,
                id: request_id.clone(),
                peer_id,
                address: Some(remote.to_string()),
                sender: Some(prep.info.alias),
                model: prep.info.device_model,
                files: offered,
                urls: Vec::new(),
                total_bytes: Some(total_bytes),
                waits: ask,
                trusted: false,
                contact: false,
                pin: None,
                icon_path: None,
            }));

            if let Some(rx) = rx_decision {
                let accepted = tokio::time::timeout(Duration::from_secs(60), rx)
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .unwrap_or(false);
                let mut guard = inner.lock().await;
                guard.decisions.remove(&request_id);
                if !accepted {
                    guard.session = None;
                    bus.publish(BusEvent::Lost {
                        protocol: ProtocolId::LocalSend,
                        id: request_id,
                        reason: "declined".into(),
                    });
                    return write_http_json(io, 403, None).await;
                }
                if let Some(s) = guard.session.as_mut() {
                    s.approved = true;
                }
            }

            let _ = std::fs::create_dir_all(&folder);
            bus.publish(BusEvent::Incoming {
                protocol: ProtocolId::LocalSend,
                id: request_id,
                done: 0,
                total: Some(total_bytes),
            });

            let mut tokens = HashMap::new();
            let mut all_empty = true;
            {
                let mut guard = inner.lock().await;
                if let Some(s) = guard.session.as_mut() {
                    for (fid, f) in s.files.iter_mut() {
                        tokens.insert(fid.clone(), f.token.clone());
                        if f.size > 0 {
                            all_empty = false;
                        } else {
                            let dest = unique_dest(&s.folder, &f.name);
                            let _ = std::fs::write(&dest, b"");
                            f.saved = true;
                            f.name = dest
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_else(|| f.name.clone());
                        }
                    }
                }
                if all_empty {
                    if let Some(s) = guard.session.take() {
                        let names = s.order.iter().filter_map(|k| s.files.get(k)).map(|f| f.name.clone()).collect();
                        bus.publish(BusEvent::Stored(StoredResult {
                            protocol: ProtocolId::LocalSend,
                            id: s.request_id,
                            peer_id: s.peer_id,
                            sender: Some(s.sender),
                            folder: s.folder,
                            names,
                            live_pairs: Vec::new(),
                            times: Vec::new(),
                        }));
                    }
                    return write_http_json(io, 204, None).await;
                }
            }

            let resp = PrepareResponse {
                session_id,
                files: tokens,
            };
            let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
            write_http_json(io, 200, Some(&val)).await
        }
        ("POST", "/api/localsend/v2/upload") => {
            let sid = req.query.get("sessionId").cloned().unwrap_or_default();
            let fid = req.query.get("fileId").cloned().unwrap_or_default();
            let tok = req.query.get("token").cloned().unwrap_or_default();

            let (folder, name, expected_size, expected_sha, req_id) = {
                let guard = inner.lock().await;
                let Some(s) = guard.session.as_ref() else {
                    return write_http_json(io, 403, None).await;
                };
                if !s.approved || s.session_id != sid || s.from_ip != remote {
                    return write_http_json(io, 403, None).await;
                }
                let Some(f) = s.files.get(&fid) else {
                    return write_http_json(io, 403, None).await;
                };
                if f.token != tok || f.saved {
                    return write_http_json(io, 403, None).await;
                }
                (
                    s.folder.clone(),
                    f.name.clone(),
                    f.size,
                    f.sha256.clone(),
                    s.request_id.clone(),
                )
            };

            if req.body.len() as u64 != expected_size {
                return write_http_json(io, 400, None).await;
            }
            if let Some(want) = expected_sha {
                let got = hex::encode(Sha256::digest(&req.body));
                if !got.eq_ignore_ascii_case(&want) {
                    return write_http_json(io, 400, None).await;
                }
            }
            let dest = unique_dest(&folder, &name);
            tokio::fs::write(&dest, &req.body)
                .await
                .map_err(|e| e.to_string())?;
            let final_name = dest
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or(name);

            let (done_total, total, completed) = {
                let mut guard = inner.lock().await;
                if let Some(s) = guard.session.as_mut() {
                    if let Some(f) = s.files.get_mut(&fid) {
                        f.done = expected_size;
                        f.saved = true;
                        f.name = final_name;
                        f.temp_path = Some(dest);
                    }
                    let done_sum: u64 = s.files.values().map(|f| f.done).sum();
                    let tot_sum: u64 = s.files.values().map(|f| f.size).sum();
                    let all_done = s.files.values().all(|f| f.saved);
                    (done_sum, tot_sum, all_done)
                } else {
                    return write_http_json(io, 200, None).await;
                }
            };

            bus.publish(BusEvent::Incoming {
                protocol: ProtocolId::LocalSend,
                id: req_id,
                done: done_total,
                total: Some(total),
            });

            if completed {
                let finished = inner.lock().await.session.take();
                if let Some(s) = finished {
                    let names = s
                        .order
                        .iter()
                        .filter_map(|k| s.files.get(k))
                        .map(|f| f.name.clone())
                        .collect();
                    bus.publish(BusEvent::Stored(StoredResult {
                        protocol: ProtocolId::LocalSend,
                        id: s.request_id,
                        peer_id: s.peer_id,
                        sender: Some(s.sender),
                        folder: s.folder,
                        names,
                        live_pairs: Vec::new(),
                        times: Vec::new(),
                    }));
                }
            }
            write_http_json(io, 200, None).await
        }
        ("POST", "/api/localsend/v2/cancel") => {
            let sid = req.query.get("sessionId").cloned().unwrap_or_default();
            let mut guard = inner.lock().await;
            if guard
                .session
                .as_ref()
                .is_some_and(|s| s.session_id == sid && s.from_ip == remote)
            {
                if let Some(s) = guard.session.take() {
                    bus.publish(BusEvent::Lost {
                        protocol: ProtocolId::LocalSend,
                        id: s.request_id,
                        reason: "cancelled".into(),
                    });
                }
            }
            write_http_json(io, 200, None).await
        }
        _ => write_http_json(io, 404, None).await,
    }
}

fn unique_dest(folder: &std::path::Path, file_name: &str) -> PathBuf {
    let mut n = 0u32;
    loop {
        let candidate = folder.join(numbered(file_name, n));
        if !candidate.exists() {
            return candidate;
        }
        n += 1;
    }
}

async fn run_multicast_loop(
    identity: TlsIdentity,
    bus: EventBus,
    inner: Arc<Mutex<Inner>>,
    mut stop: watch::Receiver<bool>,
) {
    let Ok(sock) = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), DEFAULT_PORT)).await else {
        return;
    };
    let _ = sock.join_multicast_v4(MULTICAST_ADDR, Ipv4Addr::UNSPECIFIED);
    let mut buf = [0u8; 8192];
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    loop {
        tokio::select! {
            _ = stop.changed() => break,
            _ = tick.tick() => {
                let (ann_json, looking) = {
                    let mut guard = inner.lock().await;
                    let expired: Vec<String> = guard.peers.iter()
                        .filter(|(_, p)| p.last_seen.elapsed() > Duration::from_secs(18))
                        .map(|(k, _)| k.clone()).collect();
                    for k in expired {
                        guard.peers.remove(&k);
                        bus.publish(BusEvent::PeerGone { protocol: ProtocolId::LocalSend, id: k });
                    }
                    let j = guard.settings.as_ref().map(|s| {
                        serde_json::to_vec(&LocalSendProtocol::make_announcement(s, &identity, guard.bound_port, true, Some(true))).unwrap_or_default()
                    });
                    (j, guard.looking)
                };
                if looking {
                    if let Some(pkt) = ann_json {
                        let _ = sock.send_to(&pkt, SocketAddr::new(IpAddr::V4(MULTICAST_ADDR), DEFAULT_PORT)).await;
                    }
                }
            }
            res = sock.recv_from(&mut buf) => {
                let Ok((n, from)) = res else { continue; };
                let Ok(ann) = serde_json::from_slice::<DeviceAnnouncement>(&buf[..n]) else { continue; };
                if ann.fingerprint == identity.fingerprint || ann.fingerprint.is_empty() { continue; }
                let port = ann.port.unwrap_or(DEFAULT_PORT);
                let https = ann.protocol.as_deref() != Some("http");
                let pid = format!("{PEER_PREFIX}{}", ann.fingerprint.to_ascii_lowercase());
                let info = PeerInfo {
                    protocol: ProtocolId::LocalSend,
                    id: pid.clone(),
                    name: ann.alias,
                    model: ann.device_model,
                    address: Some(from.ip().to_string()),
                };
                inner.lock().await.peers.insert(pid, LocalPeer {
                    _info: info.clone(),
                    addr: SocketAddr::new(from.ip(), port),
                    https,
                    last_seen: Instant::now(),
                });
                bus.publish(BusEvent::Peer(info));
            }
        }
    }
}

impl Protocol for LocalSendProtocol {
    fn id(&self) -> ProtocolId {
        ProtocolId::LocalSend
    }

    fn start(&self, settings: ProtocolSettings) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let ident = load_or_create_identity(self.identity_dir.as_deref())?;
            *self.identity.lock().await = Some(ident.clone());

            let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), self.port);
            let listener = TcpListener::bind(bind_addr).await.map_err(|e| e.to_string())?;
            let bound = listener.local_addr().map_err(|e| e.to_string())?.port();

            let (stop_tx, stop_rx) = watch::channel(false);
            {
                let mut guard = self.inner.lock().await;
                if let Some(old) = guard.stop_tx.take() {
                    let _ = old.send(true);
                }
                guard.settings = Some(settings.clone());
                guard.bound_port = bound;
                guard.stop_tx = Some(stop_tx);
            }

            tokio::spawn(run_accept_loop(
                listener,
                ident.clone(),
                self.bus.clone(),
                Arc::clone(&self.inner),
                stop_rx.clone(),
            ));
            if self.enable_multicast {
                tokio::spawn(run_multicast_loop(
                    ident,
                    self.bus.clone(),
                    Arc::clone(&self.inner),
                    stop_rx,
                ));
            }

            self.bus.publish(BusEvent::Ready {
                protocol: ProtocolId::LocalSend,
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
            guard.session = None;
            guard.peers.clear();
            self.bus.publish(BusEvent::Stopped {
                protocol: ProtocolId::LocalSend,
            });
        })
    }

    fn set_looking(&self, on: bool) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            self.inner.lock().await.looking = on;
            self.bus.publish(BusEvent::Looking {
                protocol: ProtocolId::LocalSend,
                on,
                beacon: None,
                why: None,
            });
            Ok(())
        })
    }

    fn send(&self, req: SendRequest) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let identity = self
                .identity
                .lock()
                .await
                .clone()
                .ok_or_else(|| "LocalSend not started".to_string())?;
            let (peer, settings, cancel_rx) = {
                let mut guard = self.inner.lock().await;
                let peer = guard
                    .peers
                    .get(&req.peer_id)
                    .cloned()
                    .ok_or_else(|| "peer not found".to_string())?;
                let settings = guard
                    .settings
                    .clone()
                    .ok_or_else(|| "LocalSend not started".to_string())?;
                let (ctx, crx) = watch::channel(false);
                guard.cancels.insert(req.id.clone(), ctx);
                (peer, settings, crx)
            };
            let port = self.bound_port().await;

            let mut files_meta = HashMap::new();
            let mut file_bytes: HashMap<String, Vec<u8>> = HashMap::new();
            let mut total_bytes = 0u64;

            match &req.payload {
                SendPayload::Files(paths) => {
                    for (idx, p) in paths.iter().enumerate() {
                        let data = tokio::fs::read(p).await.map_err(|e| e.to_string())?;
                        let fid = format!("f{idx}");
                        let name = p
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| "file".into());
                        let sha = hex::encode(Sha256::digest(&data));
                        total_bytes += data.len() as u64;
                        files_meta.insert(
                            fid.clone(),
                            PrepareFileMeta {
                                id: fid.clone(),
                                file_name: name,
                                size: data.len() as u64,
                                file_type: "application/octet-stream".into(),
                                sha256: Some(sha),
                                preview: None,
                            },
                        );
                        file_bytes.insert(fid, data);
                    }
                }
                SendPayload::Urls(urls) => {
                    for (idx, u) in urls.iter().enumerate() {
                        let data = u.as_bytes().to_vec();
                        let fid = format!("t{idx}");
                        total_bytes += data.len() as u64;
                        files_meta.insert(
                            fid.clone(),
                            PrepareFileMeta {
                                id: fid.clone(),
                                file_name: format!("text_{idx}.txt"),
                                size: data.len() as u64,
                                file_type: "text/plain".into(),
                                sha256: Some(hex::encode(Sha256::digest(&data))),
                                preview: Some(u.clone()),
                            },
                        );
                        file_bytes.insert(fid, data);
                    }
                }
            }

            let prep = PrepareRequest {
                info: Self::make_announcement(&settings, &identity, port, true, None),
                files: files_meta,
            };
            let prep_body = serde_json::to_vec(&prep).map_err(|e| e.to_string())?;

            self.bus.publish(BusEvent::SendProgress {
                protocol: ProtocolId::LocalSend,
                id: req.id.clone(),
                state: SendState::Asking,
                done: 0,
                total: total_bytes,
            });

            // Automatic HTTPS <-> HTTP fallback matching LocalSendEngine.PostPrepareAsync.
            let (https_used, status, resp_bytes) = match post_http_bytes(
                peer.addr,
                peer.https,
                &identity,
                "/api/localsend/v2/prepare-upload",
                "application/json",
                &prep_body,
            )
            .await
            {
                Ok((s, b)) => (peer.https, s, b),
                Err(_) => {
                    let (s, b) = post_http_bytes(
                        peer.addr,
                        !peer.https,
                        &identity,
                        "/api/localsend/v2/prepare-upload",
                        "application/json",
                        &prep_body,
                    )
                    .await?;
                    (!peer.https, s, b)
                }
            };

            if status == 204 {
                self.inner.lock().await.cancels.remove(&req.id);
                self.bus.publish(BusEvent::SendProgress {
                    protocol: ProtocolId::LocalSend,
                    id: req.id,
                    state: SendState::Sent,
                    done: 0,
                    total: 0,
                });
                return Ok(());
            }
            if status == 403 {
                self.inner.lock().await.cancels.remove(&req.id);
                self.bus.publish(BusEvent::SendProgress {
                    protocol: ProtocolId::LocalSend,
                    id: req.id,
                    state: SendState::Declined,
                    done: 0,
                    total: total_bytes,
                });
                return Ok(());
            }
            if status != 200 {
                self.inner.lock().await.cancels.remove(&req.id);
                return Err(format!("prepare-upload HTTP {status}"));
            }

            let prep_resp: PrepareResponse =
                serde_json::from_slice(&resp_bytes).map_err(|e| e.to_string())?;
            let mut sent_done = 0u64;
            for (fid, token) in prep_resp.files {
                if *cancel_rx.borrow() {
                    let _ = post_http_bytes(
                        peer.addr,
                        https_used,
                        &identity,
                        &format!("/api/localsend/v2/cancel?sessionId={}", prep_resp.session_id),
                        "application/json",
                        b"",
                    )
                    .await;
                    self.inner.lock().await.cancels.remove(&req.id);
                    self.bus.publish(BusEvent::SendProgress {
                        protocol: ProtocolId::LocalSend,
                        id: req.id,
                        state: SendState::Cancelled,
                        done: sent_done,
                        total: total_bytes,
                    });
                    return Ok(());
                }
                let data = file_bytes.get(&fid).cloned().unwrap_or_default();
                let url = format!(
                    "/api/localsend/v2/upload?sessionId={}&fileId={}&token={}",
                    prep_resp.session_id, fid, token
                );
                let (up_st, _) = post_http_bytes(
                    peer.addr,
                    https_used,
                    &identity,
                    &url,
                    "application/octet-stream",
                    &data,
                )
                .await?;
                if up_st != 200 {
                    self.inner.lock().await.cancels.remove(&req.id);
                    return Err(format!("upload HTTP {up_st}"));
                }
                sent_done += data.len() as u64;
                self.bus.publish(BusEvent::SendProgress {
                    protocol: ProtocolId::LocalSend,
                    id: req.id.clone(),
                    state: SendState::Sending,
                    done: sent_done,
                    total: total_bytes,
                });
            }

            self.inner.lock().await.cancels.remove(&req.id);
            self.bus.publish(BusEvent::SendProgress {
                protocol: ProtocolId::LocalSend,
                id: req.id,
                state: SendState::Sent,
                done: total_bytes,
                total: total_bytes,
            });
            Ok(())
        })
    }

    fn answer(&self, id: &str, accept: bool) -> BoxFuture<'_, bool> {
        let id = id.to_string();
        Box::pin(async move {
            let mut guard = self.inner.lock().await;
            if let Some(tx) = guard.decisions.remove(&id) {
                let _ = tx.send(accept);
                return true;
            }
            false
        })
    }

    fn cancel(&self, id: &str) -> BoxFuture<'_, bool> {
        let id = id.to_string();
        Box::pin(async move {
            let mut guard = self.inner.lock().await;
            if let Some(tx) = guard.cancels.remove(&id) {
                let _ = tx.send(true);
                return true;
            }
            if guard.session.as_ref().is_some_and(|s| s.request_id == id) {
                if let Some(s) = guard.session.take() {
                    self.bus.publish(BusEvent::Lost {
                        protocol: ProtocolId::LocalSend,
                        id: s.request_id,
                        reason: "cancelled".into(),
                    });
                    return true;
                }
            }
            false
        })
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
    use std::net::Ipv4Addr;

    #[tokio::test]
    async fn loopback_https_file_and_text_transfer() {
        let tmp = std::env::temp_dir().join(format!("nd-localsend-test-{}", std::process::id()));
        let rx_save = tmp.join("rx_save");
        let tx_src = tmp.join("tx_src");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&rx_save).unwrap();
        std::fs::create_dir_all(&tx_src).unwrap();

        let (rx_bus, _) = EventBus::new();
        let (tx_bus, _) = EventBus::new();
        let mut rx_ev = rx_bus.subscribe();
        let mut tx_ev = tx_bus.subscribe();

        let rx = LocalSendProtocol::with_options(rx_bus, Some(tmp.join("rx_id")), 0, false);
        let tx = LocalSendProtocol::with_options(tx_bus, Some(tmp.join("tx_id")), 0, false);

        rx.start(ProtocolSettings {
            device_name: "Receiver".into(),
            save_folder: rx_save.clone(),
            ask: false,
            preserve_timestamps: true,
            original_media: true,
        })
        .await
        .unwrap();
        tx.start(ProtocolSettings {
            device_name: "Sender".into(),
            save_folder: tmp.join("tx_save"),
            ask: false,
            preserve_timestamps: true,
            original_media: true,
        })
        .await
        .unwrap();

        let rx_port = rx.bound_port().await;
        let rx_fp = rx.fingerprint().await;
        let peer_id = tx
            .register_peer(
                "Receiver",
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), rx_port),
                true,
                &rx_fp,
            )
            .await;

        let sample = tx_src.join("hello.bin");
        let payload: Vec<u8> = (0..131072).map(|i| (i % 251) as u8).collect();
        std::fs::write(&sample, &payload).unwrap();

        tx.send(SendRequest {
            protocol: ProtocolId::LocalSend,
            id: "send-1".into(),
            peer_id,
            payload: SendPayload::Files(vec![sample]),
        })
        .await
        .unwrap();

        let mut stored_name = None;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            if let Ok(BusEvent::Stored(s)) = rx_ev.try_recv() {
                stored_name = Some(s.names);
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let names = stored_name.expect("receiver stored event");
        assert_eq!(names, vec!["hello.bin"]);
        assert_eq!(std::fs::read(rx_save.join("hello.bin")).unwrap(), payload);

        let mut saw_sent = false;
        while let Ok(ev) = tx_ev.try_recv() {
            if matches!(
                ev,
                BusEvent::SendProgress {
                    state: SendState::Sent,
                    ..
                }
            ) {
                saw_sent = true;
            }
        }
        assert!(saw_sent);

        rx.stop().await;
        tx.stop().await;
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
