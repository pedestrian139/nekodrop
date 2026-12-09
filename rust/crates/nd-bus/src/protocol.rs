// SPDX-License-Identifier: GPL-2.0-only
//! Protocol abstraction (`Protocol` trait) and shared transfer/peer types.

use serde::{Deserialize, Serialize};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Every transfer protocol in NekoDrop Turbo, plus third-party bridge plugins.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProtocolId {
    AirDrop,
    Mta,
    Xiaomi,
    QuickShare,
    Huawei,
    LocalSend,
    Plugin(String),
}

impl ProtocolId {
    pub fn as_str(&self) -> &str {
        match self {
            ProtocolId::AirDrop => "airdrop",
            ProtocolId::Mta => "mta2",
            ProtocolId::Xiaomi => "xiaomi",
            ProtocolId::QuickShare => "quickshare",
            ProtocolId::Huawei => "huaweishare",
            ProtocolId::LocalSend => "localsend",
            ProtocolId::Plugin(id) => id.as_str(),
        }
    }

    pub fn from_tag(tag: &str) -> Self {
        match tag {
            "airdrop" => ProtocolId::AirDrop,
            "mta" | "mta2" => ProtocolId::Mta,
            "xiaomi" | "xiaomilyra" => ProtocolId::Xiaomi,
            "quickshare" => ProtocolId::QuickShare,
            "huawei" | "huaweishare" => ProtocolId::Huawei,
            "localsend" => ProtocolId::LocalSend,
            other => ProtocolId::Plugin(other.to_string()),
        }
    }

    pub fn supports_urls(&self) -> bool {
        matches!(self, ProtocolId::AirDrop | ProtocolId::LocalSend)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerInfo {
    pub protocol: ProtocolId,
    pub id: String,
    pub name: String,
    pub model: Option<String>,
    pub address: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfferedFile {
    pub name: String,
    pub size: Option<u64>,
    pub kind: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferRequest {
    pub protocol: ProtocolId,
    pub id: String,
    pub peer_id: Option<String>,
    pub address: Option<String>,
    pub sender: Option<String>,
    pub model: Option<String>,
    pub files: Vec<OfferedFile>,
    pub urls: Vec<String>,
    pub total_bytes: Option<u64>,
    pub waits: bool,
    pub trusted: bool,
    pub contact: bool,
    pub pin: Option<String>,
    pub icon_path: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FileTime {
    pub mtime: Option<f64>,
    pub ctime: Option<f64>,
    pub atime: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StoredResult {
    pub protocol: ProtocolId,
    pub id: String,
    pub peer_id: Option<String>,
    pub sender: Option<String>,
    pub folder: PathBuf,
    pub names: Vec<String>,
    pub live_pairs: Vec<[String; 2]>,
    pub times: Vec<(String, FileTime)>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SendPayload {
    Files(Vec<PathBuf>),
    Urls(Vec<String>),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendRequest {
    pub protocol: ProtocolId,
    pub id: String,
    pub peer_id: String,
    pub payload: SendPayload,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SendState {
    Asking,
    Pin(String),
    Sending,
    Finishing,
    Sent,
    Partial { sent_items: Vec<usize> },
    Declined,
    Refused,
    Cancelled,
    Failed { reason: String, detail: Option<String> },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolSettings {
    pub device_name: String,
    pub save_folder: PathBuf,
    pub ask: bool,
    pub preserve_timestamps: bool,
    pub original_media: bool,
}

/// Object-safe async trait implemented by every native protocol in `nekod`.
pub trait Protocol: Send + Sync {
    fn id(&self) -> ProtocolId;
    fn start(&self, settings: ProtocolSettings) -> BoxFuture<'_, Result<(), String>>;
    fn stop(&self) -> BoxFuture<'_, ()>;
    fn set_looking(&self, on: bool) -> BoxFuture<'_, Result<(), String>>;
    fn send(&self, req: SendRequest) -> BoxFuture<'_, Result<(), String>>;
    fn answer(&self, id: &str, accept: bool) -> BoxFuture<'_, bool>;
    fn cancel(&self, id: &str) -> BoxFuture<'_, bool>;
    fn apply_settings(&self, settings: ProtocolSettings) -> BoxFuture<'_, Result<(), String>>;
}
