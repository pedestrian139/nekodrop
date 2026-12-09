// SPDX-License-Identifier: GPL-2.0-only
//! Hardware abstraction layer (`Radio` trait) for Intel, MediaTek, and Realtek adapters.

use crate::protocol::BoxFuture;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RadioVendor {
    Intel,
    MediaTek,
    Realtek,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RadioMode {
    Concurrent,
    OnDemand,
    Off,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RadioLifecycle {
    Off,
    Starting,
    On,
    Error,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadioStatus {
    pub vendor: Option<RadioVendor>,
    pub card_name: String,
    pub mode: RadioMode,
    pub effective_mode: RadioMode,
    pub lifecycle: RadioLifecycle,
    pub channel: u16,
    pub wifi: String,
    pub ssid: String,
    pub deaf: bool,
    pub detail: Option<String>,
    pub concurrent_fallback: Option<String>,
}

impl Default for RadioStatus {
    fn default() -> Self {
        RadioStatus {
            vendor: None,
            card_name: String::new(),
            mode: RadioMode::Off,
            effective_mode: RadioMode::Off,
            lifecycle: RadioLifecycle::Off,
            channel: 0,
            wifi: String::new(),
            ssid: String::new(),
            deaf: false,
            detail: None,
            concurrent_fallback: None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadioStats {
    pub rx_frames: u64,
    pub tx_frames: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_drops: u64,
    pub tx_errors: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawFrame {
    pub channel: u16,
    pub rssi: i8,
    pub bytes: Vec<u8>,
}

/// Object-safe async trait implemented by each Wi-Fi adapter backend (`radio-*`).
pub trait Radio: Send + Sync {
    fn vendor(&self) -> RadioVendor;
    fn card_name(&self) -> &str;
    fn start(&self, mode: RadioMode) -> BoxFuture<'_, Result<(), String>>;
    fn stop(&self) -> BoxFuture<'_, ()>;
    fn set_channel(&self, channel: u16) -> BoxFuture<'_, Result<(), String>>;
    fn send_frame(&self, frame: RawFrame) -> BoxFuture<'_, Result<(), String>>;
    fn recv_frame(&self) -> BoxFuture<'_, Option<RawFrame>>;
    fn stats(&self) -> RadioStats;
}
