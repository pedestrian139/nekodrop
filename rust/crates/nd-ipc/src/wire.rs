// SPDX-License-Identifier: GPL-2.0-only
//! Length-prefixed `postcard` framing for IPC messages between `nekod` and UI/tray/shell.

use nd_bus::bus::{BusCommand, BusEvent};
use nd_bus::protocol::PeerInfo;
use nd_bus::radio::RadioStatus;
use serde::{Deserialize, Serialize};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
pub const IPC_VERSION: u32 = 1;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum ClientKind {
    Ui,
    Tray,
    Shell,
    Cli,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DaemonSnapshot {
    pub version: String,
    pub radio: RadioStatus,
    pub peers: Vec<PeerInfo>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum IpcMessage {
    Hello { protocol: u32, client: ClientKind },
    Snapshot(DaemonSnapshot),
    Command(BusCommand),
    Event(BusEvent),
    Ping(u64),
    Pong(u64),
}

pub fn encode(msg: &IpcMessage) -> io::Result<Vec<u8>> {
    let body = postcard::to_allocvec(msg).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if body.len() > MAX_FRAME_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "IPC frame too large"));
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn decode(body: &[u8]) -> io::Result<IpcMessage> {
    postcard::from_bytes(body).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

pub async fn write_msg<W: AsyncWrite + Unpin>(w: &mut W, msg: &IpcMessage) -> io::Result<()> {
    let frame = encode(msg)?;
    w.write_all(&frame).await?;
    w.flush().await
}

pub async fn read_msg<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Option<IpcMessage>> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("invalid IPC frame length {len}")));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    decode(&body).map(Some)
}
