// SPDX-License-Identifier: GPL-2.0-only
//! Native Rust Mutual Transmission Alliance (MTA v2) protocol.

pub mod crypto;
pub mod zip_stored;

use crypto::{decrypt_field, encrypt_field, MtaKeyPair};
use nd_bus::bus::{BusEvent, EventBus};
use nd_bus::protocol::{
    BoxFuture, OfferedFile, PeerInfo, Protocol, ProtocolId, ProtocolSettings, SendPayload,
    SendRequest, SendState, StoredResult, TransferRequest,
};
use nd_core::names::{numbered, safe_name};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch, Mutex};
use tokio_rustls::rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use tokio_rustls::rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, ServerConfig, SignatureScheme};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use zip_stored::{build_zip_stored, extract_zip_stored, ZipEntrySpec};

pub const UUID_ADV_8881: u16 = 0x8881;
pub const UUID_SVC_9999: u16 = 0x9999;
pub const UUID_CHR_9898: u16 = 0x9898;
pub const UUID_CHR_9897: u16 = 0x9897;
pub const UUID_CHR_9896: u16 = 0x9896;
pub const UUID_CHR_9895: u16 = 0x9895;
pub const UUID_ADV_3331: &str = "00003331-0000-1000-8000-008123456789";
pub const PREFERRED_PORTS: &[u16] = &[38771, 38772, 38773, 38774, 38775, 38776, 38777, 38778, 38779];
pub const PEER_PREFIX: &str = "mta2:";
pub const REQ_PREFIX: &str = "mta:";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BleOfferPayload {
    pub state: i32,
    pub key: String,
    pub device_name: String,
    pub vender: String,
    pub number: usize,
    pub ip: String,
    pub port: u16,
}

#[derive(Clone, Debug)]
struct MtaPeer {
    _info: PeerInfo,
    _server_addr: Option<SocketAddr>,
    _pub_spki_b64: Option<String>,
}

struct Inner {
    settings: Option<ProtocolSettings>,
    looking: bool,
    ble_yielded: bool,
    peers: HashMap<String, MtaPeer>,
    decisions: HashMap<String, oneshot::Sender<bool>>,
    cancels: HashMap<String, watch::Sender<bool>>,
    stop_tx: Option<watch::Sender<bool>>,
}

pub struct MtaProtocol {
    bus: EventBus,
    inner: Arc<Mutex<Inner>>,
    tls_client: Arc<ClientConfig>,
}

#[derive(Debug)]
struct AcceptAny;

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _m: &[u8],
        _c: &CertificateDer<'_>,
        _d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _m: &[u8],
        _c: &CertificateDer<'_>,
        _d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::ED25519,
        ]
    }
}

fn make_tls_configs() -> Result<(Arc<ServerConfig>, Arc<ClientConfig>), String> {
    let params = rcgen::CertificateParams::new(vec!["nekodrop-mta.local".into()])
        .map_err(|e| e.to_string())?;
    let kp = rcgen::KeyPair::generate().map_err(|e| e.to_string())?;
    let cert = params.self_signed(&kp).map_err(|e| e.to_string())?;
    #[allow(deprecated)]
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());

    let srv = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der())),
        )
        .map_err(|e| e.to_string())?;

    let cli = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny))
        .with_no_client_auth();

    Ok((Arc::new(srv), Arc::new(cli)))
}

impl MtaProtocol {
    pub fn new(bus: EventBus) -> Self {
        let (_, tls_client) = make_tls_configs().expect("tls client config");
        Self {
            bus,
            inner: Arc::new(Mutex::new(Inner {
                settings: None,
                looking: false,
                ble_yielded: false,
                peers: HashMap::new(),
                decisions: HashMap::new(),
                cancels: HashMap::new(),
                stop_tx: None,
            })),
            tls_client,
        }
    }

    /// Yield BLE radio scanning/advertising briefly when AirDrop claims priority.
    pub async fn set_radio_yield(&self, yield_radio: bool) {
        self.inner.lock().await.ble_yielded = yield_radio;
    }

    pub async fn register_peer(
        &self,
        id_suffix: &str,
        name: &str,
        brand: &str,
        addr: Option<SocketAddr>,
        pub_spki_b64: Option<String>,
    ) -> String {
        let id = format!("{PEER_PREFIX}{id_suffix}");
        let info = PeerInfo {
            protocol: ProtocolId::Mta,
            id: id.clone(),
            name: name.to_string(),
            model: Some(brand.to_string()),
            address: addr.map(|a| a.ip().to_string()),
        };
        self.inner.lock().await.peers.insert(
            id.clone(),
            MtaPeer {
                _info: info.clone(),
                _server_addr: addr,
                _pub_spki_b64: pub_spki_b64,
            },
        );
        self.bus.publish(BusEvent::Peer(info));
        id
    }

    /// Handles an incoming MTA v2 BLE GATT offer JSON + fetches & stores the sender's ZIP_STORED bundle over HTTPS.
    pub async fn receive_from_ble_offer(
        &self,
        sender_name: &str,
        brand: &str,
        count: usize,
        download_url: &str,
        sender_addr: SocketAddr,
    ) -> Result<StoredResult, String> {
        let (settings, req_id, ask_rx) = {
            let mut guard = self.inner.lock().await;
            let settings = guard
                .settings
                .clone()
                .ok_or_else(|| "MTA not started".to_string())?;
            let mut rnd = [0u8; 6];
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut rnd);
            let req_id = format!("{REQ_PREFIX}{}", hex::encode(rnd));
            let rx = if settings.ask {
                let (tx, rx) = oneshot::channel();
                guard.decisions.insert(req_id.clone(), tx);
                Some(rx)
            } else {
                None
            };
            (settings, req_id, rx)
        };

        self.bus.publish(BusEvent::Asked(TransferRequest {
            protocol: ProtocolId::Mta,
            id: req_id.clone(),
            peer_id: None,
            address: Some(sender_addr.ip().to_string()),
            sender: Some(sender_name.to_string()),
            model: Some(brand.to_string()),
            files: (0..count.max(1))
                .map(|i| OfferedFile {
                    name: format!("file_{i}"),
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

        if let Some(rx) = ask_rx {
            let ok = rx.await.unwrap_or(false);
            if !ok {
                self.bus.publish(BusEvent::Lost {
                    protocol: ProtocolId::Mta,
                    id: req_id,
                    reason: "declined".into(),
                });
                return Err("declined".into());
            }
        }

        // Download ZIP_STORED bundle over MTA HTTPS channel
        let tcp = TcpStream::connect(sender_addr).await.map_err(|e| e.to_string())?;
        let connector = TlsConnector::from(Arc::clone(&self.tls_client));
        let sni = match sender_addr.ip() {
            IpAddr::V4(ip) => ServerName::IpAddress(ip.into()),
            IpAddr::V6(ip) => ServerName::IpAddress(ip.into()),
        };
        let mut tls = connector.connect(sni, tcp).await.map_err(|e| e.to_string())?;
        let req = format!(
            "GET {download_url} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            sender_addr
        );
        tls.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
        tls.flush().await.map_err(|e| e.to_string())?;

        let mut raw = Vec::new();
        tls.read_to_end(&mut raw).await.map_err(|e| e.to_string())?;
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| "invalid HTTP response".to_string())?;
        let body = &raw[split + 4..];

        self.bus.publish(BusEvent::Incoming {
            protocol: ProtocolId::Mta,
            id: req_id.clone(),
            done: body.len() as u64,
            total: Some(body.len() as u64),
        });

        let entries = extract_zip_stored(body)?;
        std::fs::create_dir_all(&settings.save_folder).map_err(|e| e.to_string())?;
        let mut saved_names = Vec::with_capacity(entries.len());
        for entry in entries {
            let clean = safe_name(&entry.name, "file");
            let mut n = 0u32;
            let dest = loop {
                let c = settings.save_folder.join(numbered(&clean, n));
                if !c.exists() {
                    break c;
                }
                n += 1;
            };
            tokio::fs::write(&dest, &entry.data)
                .await
                .map_err(|e| e.to_string())?;
            if let Some(fname) = dest.file_name() {
                saved_names.push(fname.to_string_lossy().into_owned());
            }
        }

        let res = StoredResult {
            protocol: ProtocolId::Mta,
            id: req_id,
            peer_id: None,
            sender: Some(sender_name.to_string()),
            folder: settings.save_folder,
            names: saved_names,
            live_pairs: Vec::new(),
            times: Vec::new(),
        };
        self.bus.publish(BusEvent::Stored(res.clone()));
        Ok(res)
    }

    /// Starts an HTTPS server hosting a ZIP_STORED payload and returns its bound loopback/LAN address.
    pub async fn start_send_server(
        &self,
        zip_bytes: Arc<Vec<u8>>,
        req_id: String,
    ) -> Result<(SocketAddr, oneshot::Receiver<()>), String> {
        let (srv_cfg, _) = make_tls_configs()?;
        let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|e| e.to_string())?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let (done_tx, done_rx) = oneshot::channel();
        let bus = self.bus.clone();

        tokio::spawn(async move {
            let acceptor = TlsAcceptor::from(srv_cfg);
            if let Ok((stream, _)) = listener.accept().await {
                if let Ok(mut tls) = acceptor.accept(stream).await {
                    let mut buf = BufReader::new(&mut tls);
                    let mut req_line = String::new();
                    let _ = buf.read_line(&mut req_line).await;
                    loop {
                        let mut h = String::new();
                        if buf.read_line(&mut h).await.unwrap_or(0) == 0 || h.trim().is_empty() {
                            break;
                        }
                    }
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/zip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        zip_bytes.len()
                    );
                    let _ = tls.write_all(hdr.as_bytes()).await;
                    let _ = tls.write_all(&zip_bytes).await;
                    let _ = tls.flush().await;
                    let _ = tls.shutdown().await;
                    bus.publish(BusEvent::SendProgress {
                        protocol: ProtocolId::Mta,
                        id: req_id,
                        state: SendState::Sent,
                        done: zip_bytes.len() as u64,
                        total: zip_bytes.len() as u64,
                    });
                    let _ = done_tx.send(());
                }
            }
        });
        Ok((addr, done_rx))
    }

    /// Builds an encrypted BLE offer JSON payload identical in schema to MtaEngine.cs.
    pub fn build_encrypted_ble_offer(
        local_keys: &MtaKeyPair,
        peer_spki_b64: &str,
        device_name: &str,
        ip: &str,
        port: u16,
        count: usize,
    ) -> Result<String, String> {
        let aes_key = local_keys.derive_aes128(peer_spki_b64)?;
        let obj = serde_json::json!({
            "key": local_keys.spki_b64,
            "device_name": encrypt_field(&aes_key, device_name)?,
            "vender": encrypt_field(&aes_key, "nekodrop")?,
            "device_type": encrypt_field(&aes_key, "0")?,
            "number": encrypt_field(&aes_key, &count.to_string())?,
            "ip": encrypt_field(&aes_key, ip)?,
            "port": encrypt_field(&aes_key, &port.to_string())?,
        });
        Ok(obj.to_string())
    }

    pub fn parse_encrypted_ble_offer(
        local_keys: &MtaKeyPair,
        offer_json: &str,
    ) -> Result<BleOfferPayload, String> {
        let v: serde_json::Value = serde_json::from_str(offer_json).map_err(|e| e.to_string())?;
        let peer_pub = v["key"]
            .as_str()
            .ok_or_else(|| "missing key".to_string())?
            .to_string();
        let aes_key = local_keys.derive_aes128(&peer_pub)?;
        Ok(BleOfferPayload {
            state: 0,
            key: peer_pub,
            device_name: decrypt_field(&aes_key, v["device_name"].as_str().unwrap_or_default())?,
            vender: decrypt_field(&aes_key, v["vender"].as_str().unwrap_or_default())?,
            number: decrypt_field(&aes_key, v["number"].as_str().unwrap_or("1"))?
                .parse()
                .unwrap_or(1),
            ip: decrypt_field(&aes_key, v["ip"].as_str().unwrap_or_default())?,
            port: decrypt_field(&aes_key, v["port"].as_str().unwrap_or("38771"))?
                .parse()
                .unwrap_or(38771),
        })
    }
}

impl Protocol for MtaProtocol {
    fn id(&self) -> ProtocolId {
        ProtocolId::Mta
    }

    fn start(&self, settings: ProtocolSettings) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let (stop_tx, _) = watch::channel(false);
            let mut guard = self.inner.lock().await;
            guard.settings = Some(settings.clone());
            guard.stop_tx = Some(stop_tx);
            self.bus.publish(BusEvent::Ready {
                protocol: ProtocolId::Mta,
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
            guard.peers.clear();
            self.bus.publish(BusEvent::Stopped {
                protocol: ProtocolId::Mta,
            });
        })
    }

    fn set_looking(&self, on: bool) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            self.inner.lock().await.looking = on;
            self.bus.publish(BusEvent::Looking {
                protocol: ProtocolId::Mta,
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
                SendPayload::Urls(_) => return Err("MTA does not support bare URL sends".into()),
            };
            let mut entries = Vec::with_capacity(paths.len());
            let mut total = 0u64;
            for p in paths {
                let data = tokio::fs::read(&p).await.map_err(|e| e.to_string())?;
                total += data.len() as u64;
                entries.push(ZipEntrySpec {
                    name: p
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "file".into()),
                    data,
                    mtime_unix: None,
                });
            }
            let zip = Arc::new(build_zip_stored(&entries));
            self.bus.publish(BusEvent::SendProgress {
                protocol: ProtocolId::Mta,
                id: req.id.clone(),
                state: SendState::Asking,
                done: 0,
                total,
            });
            let (addr, done_rx) = self.start_send_server(zip, req.id.clone()).await?;
            let digest_tag = hex::encode(&Sha256::digest(addr.to_string().as_bytes())[..4]);
            let peer_present = self.inner.lock().await.peers.contains_key(&req.peer_id);
            if !peer_present {
                return Err(format!("peer {} not found (session {digest_tag})", req.peer_id));
            }
            // Wait if caller consumes immediately in test; return Ok once server is live or finished.
            let _ = tokio::time::timeout(std::time::Duration::from_millis(50), done_rx).await;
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

    fn cancel(&self, id: &str) -> BoxFuture<'_, bool> {
        let id = id.to_string();
        Box::pin(async move {
            if let Some(tx) = self.inner.lock().await.cancels.remove(&id) {
                let _ = tx.send(true);
                return true;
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

    #[tokio::test]
    async fn mta_ecdh_and_zip_loopback_transfer() {
        let rx_kp = MtaKeyPair::generate().unwrap();
        let tx_kp = MtaKeyPair::generate().unwrap();

        let offer = MtaProtocol::build_encrypted_ble_offer(
            &tx_kp,
            &rx_kp.spki_b64,
            "SenderPC",
            "127.0.0.1",
            38771,
            2,
        )
        .unwrap();
        let decoded = MtaProtocol::parse_encrypted_ble_offer(&rx_kp, &offer).unwrap();
        assert_eq!(decoded.device_name, "SenderPC");
        assert_eq!(decoded.port, 38771);
        assert_eq!(decoded.number, 2);

        let tmp = std::env::temp_dir().join(format!("nd-mta-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let (bus, _) = EventBus::new();
        let mta = MtaProtocol::new(bus);
        mta.start(ProtocolSettings {
            device_name: "RxPC".into(),
            save_folder: tmp.clone(),
            ask: false,
            preserve_timestamps: true,
            original_media: true,
        })
        .await
        .unwrap();

        let zip = Arc::new(build_zip_stored(&[
            ZipEntrySpec {
                name: "photo.jpg".into(),
                data: vec![0xAB; 65536],
                mtime_unix: Some(1_700_000_000),
            },
            ZipEntrySpec {
                name: "note.txt".into(),
                data: b"hello mta".to_vec(),
                mtime_unix: None,
            },
        ]));
        let (addr, done_rx) = mta.start_send_server(zip, "mta-send-1".into()).await.unwrap();
        let stored = mta
            .receive_from_ble_offer("OPPO Phone", "OPPO", 2, "/download", addr)
            .await
            .unwrap();
        done_rx.await.unwrap();
        assert_eq!(stored.names, vec!["photo.jpg", "note.txt"]);
        assert_eq!(std::fs::read(tmp.join("note.txt")).unwrap(), b"hello mta");
        assert_eq!(std::fs::read(tmp.join("photo.jpg")).unwrap().len(), 65536);

        mta.stop().await;
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
