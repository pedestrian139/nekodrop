// SPDX-License-Identifier: GPL-2.0-only
use crate::tls::TlsIdentity;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceAnnouncement {
    pub alias: String,
    pub version: String,
    #[serde(default)]
    pub device_model: Option<String>,
    #[serde(default)]
    pub device_type: Option<String>,
    pub fingerprint: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub download: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub announce: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrepareFileMeta {
    pub id: String,
    pub file_name: String,
    pub size: u64,
    #[serde(default = "default_file_type")]
    pub file_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,
}

fn default_file_type() -> String {
    "application/octet-stream".into()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrepareRequest {
    pub info: DeviceAnnouncement,
    pub files: HashMap<String, PrepareFileMeta>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrepareResponse {
    pub session_id: String,
    pub files: HashMap<String, String>,
}

pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub query: HashMap<String, String>,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

pub trait AsyncIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> AsyncIo for T {}

pub fn parse_query(raw: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for pair in raw.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            out.insert(pct_decode(k), pct_decode(v));
        }
    }
    out
}

pub fn pct_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub async fn accept_maybe_tls(
    stream: TcpStream,
    identity: &TlsIdentity,
) -> Result<Box<dyn AsyncIo>, String> {
    let mut peek = [0u8; 1];
    stream.peek(&mut peek).await.map_err(|e| e.to_string())?;
    if peek[0] == 0x16 {
        let acceptor = TlsAcceptor::from(Arc::clone(&identity.server_config));
        let tls = acceptor.accept(stream).await.map_err(|e| e.to_string())?;
        Ok(Box::new(tls))
    } else {
        Ok(Box::new(stream))
    }
}

pub async fn connect_client(
    addr: SocketAddr,
    https: bool,
    identity: &TlsIdentity,
) -> Result<Box<dyn AsyncIo>, String> {
    let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let _ = tcp.set_nodelay(true);
    if https {
        let connector = TlsConnector::from(Arc::clone(&identity.client_config));
        let sni = match addr.ip() {
            IpAddr::V4(ip) => rustls::pki_types::ServerName::IpAddress(ip.into()),
            IpAddr::V6(ip) => rustls::pki_types::ServerName::IpAddress(ip.into()),
        };
        let tls = connector
            .connect(sni, tcp)
            .await
            .map_err(|e| e.to_string())?;
        Ok(Box::new(tls))
    } else {
        Ok(Box::new(tcp))
    }
}

pub async fn read_http_request(
    io: &mut dyn AsyncIo,
    max_body: usize,
) -> Result<Option<HttpRequest>, String> {
    let mut reader = BufReader::new(io);
    let mut line = String::new();
    let n = reader.read_line(&mut line).await.map_err(|e| e.to_string())?;
    if n == 0 {
        return Ok(None);
    }
    let mut parts = line.trim_end().split_whitespace();
    let method = parts.next().unwrap_or("").to_ascii_uppercase();
    let target = parts.next().unwrap_or("/");
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), parse_query(q)),
        None => (target.to_string(), HashMap::new()),
    };

    let mut headers = HashMap::new();
    loop {
        line.clear();
        let m = reader.read_line(&mut line).await.map_err(|e| e.to_string())?;
        if m == 0 || line.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let mut body = Vec::new();
    if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        loop {
            line.clear();
            reader.read_line(&mut line).await.map_err(|e| e.to_string())?;
            let hex_len = line.trim().split(';').next().unwrap_or("0");
            let len = usize::from_str_radix(hex_len, 16).map_err(|_| "bad chunk".to_string())?;
            if len == 0 {
                line.clear();
                let _ = reader.read_line(&mut line).await;
                break;
            }
            if body.len() + len > max_body {
                return Err("request body too large".into());
            }
            let off = body.len();
            body.resize(off + len, 0);
            reader
                .read_exact(&mut body[off..])
                .await
                .map_err(|e| e.to_string())?;
            let mut crlf = [0u8; 2];
            let _ = reader.read_exact(&mut crlf).await;
        }
    } else if let Some(len_s) = headers.get("content-length") {
        let len: usize = len_s.parse().map_err(|_| "bad content-length".to_string())?;
        if len > max_body {
            return Err("request body too large".into());
        }
        body.resize(len, 0);
        reader
            .read_exact(&mut body)
            .await
            .map_err(|e| e.to_string())?;
    }

    Ok(Some(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
    }))
}

pub async fn write_http_json(
    io: &mut dyn AsyncIo,
    status: u16,
    body: Option<&serde_json::Value>,
) -> Result<(), String> {
    let payload = match body {
        Some(v) => serde_json::to_vec(v).map_err(|e| e.to_string())?,
        None => Vec::new(),
    };
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    io.write_all(head.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    if !payload.is_empty() {
        io.write_all(&payload).await.map_err(|e| e.to_string())?;
    }
    io.flush().await.map_err(|e| e.to_string())?;
    let _ = io.shutdown().await;
    Ok(())
}

pub async fn post_http_bytes(
    addr: SocketAddr,
    https: bool,
    identity: &TlsIdentity,
    path_and_query: &str,
    content_type: &str,
    body: &[u8],
) -> Result<(u16, Vec<u8>), String> {
    let mut io = connect_client(addr, https, identity).await?;
    let host = match addr.ip() {
        IpAddr::V4(ip) => format!("{ip}:{}", addr.port()),
        IpAddr::V6(ip) => format!("[{ip}]:{}", addr.port()),
    };
    let head = format!(
        "POST {path_and_query} HTTP/1.1\r\nHost: {host}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    io.write_all(head.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    if !body.is_empty() {
        io.write_all(body).await.map_err(|e| e.to_string())?;
    }
    io.flush().await.map_err(|e| e.to_string())?;

    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match io.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !raw.is_empty() => break,
            Err(e) => return Err(e.to_string()),
        }
    }
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "invalid http response".to_string())?;
    let header_str = String::from_utf8_lossy(&raw[..split]);
    let status = header_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| "missing status".to_string())?;
    Ok((status, raw[split + 4..].to_vec()))
}
