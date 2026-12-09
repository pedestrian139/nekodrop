// SPDX-License-Identifier: GPL-2.0-only
//! NekoDrop Turbo: Native Rust Realtek Radio HAL (RTL8852BE/CE Kestrel HAL + RTL8922AE `rtw89`).

pub mod catalog;
pub mod fw;

use catalog::{classify_rtl, RtlChip};
use nd_bus::protocol::BoxFuture;
use nd_bus::radio::{Radio, RadioMode, RadioStats, RadioVendor, RawFrame};
use std::sync::Mutex;
use tokio::sync::mpsc;

pub struct RealtekRadio {
    card_name: String,
    _chip: RtlChip,
    mode: Mutex<RadioMode>,
    channel: Mutex<u16>,
    stats: Mutex<RadioStats>,
    rx_tx: mpsc::Sender<RawFrame>,
    rx_rx: tokio::sync::Mutex<mpsc::Receiver<RawFrame>>,
}

impl RealtekRadio {
    pub fn new(card_name: impl Into<String>, chip: RtlChip) -> Self {
        let (rx_tx, rx_rx) = mpsc::channel(256);
        Self {
            card_name: card_name.into(),
            _chip: chip,
            mode: Mutex::new(RadioMode::Off),
            channel: Mutex::new(6),
            stats: Mutex::new(RadioStats::default()),
            rx_tx,
            rx_rx: tokio::sync::Mutex::new(rx_rx),
        }
    }

    pub fn kestrel_vendor_enabled() -> bool {
        cfg!(nd_kestrel_vendor)
    }

    pub fn inject_rx_for_test(&self, frame: RawFrame) {
        let mut st = self.stats.lock().unwrap();
        st.rx_frames += 1;
        st.rx_bytes += frame.bytes.len() as u64;
        let _ = self.rx_tx.try_send(frame);
    }

    pub fn classify(instance_id: &str) -> Option<&'static catalog::RtlCardProfile> {
        classify_rtl(instance_id)
    }
}

impl Radio for RealtekRadio {
    fn vendor(&self) -> RadioVendor {
        RadioVendor::Realtek
    }

    fn card_name(&self) -> &str {
        &self.card_name
    }

    fn start(&self, mode: RadioMode) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            // Realtek adapters run AWDL monitor+inject only (no station), so Concurrent normalizes to OnDemand.
            let effective = if mode == RadioMode::Concurrent {
                RadioMode::OnDemand
            } else {
                mode
            };
            *self.mode.lock().unwrap() = effective;
            Ok(())
        })
    }

    fn stop(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            *self.mode.lock().unwrap() = RadioMode::Off;
        })
    }

    fn set_channel(&self, channel: u16) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            *self.channel.lock().unwrap() = channel;
            Ok(())
        })
    }

    fn send_frame(&self, frame: RawFrame) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            if *self.mode.lock().unwrap() == RadioMode::Off {
                return Err("Realtek radio is Off".into());
            }
            let mut st = self.stats.lock().unwrap();
            st.tx_frames += 1;
            st.tx_bytes += frame.bytes.len() as u64;
            Ok(())
        })
    }

    fn recv_frame(&self) -> BoxFuture<'_, Option<RawFrame>> {
        Box::pin(async move { self.rx_rx.lock().await.recv().await })
    }

    fn stats(&self) -> RadioStats {
        self.stats.lock().unwrap().clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fw::{firmware_halt_reason, parse_rtw89_mfw, FW_8852C_U2, MFW_HEADER_SIZE, MFW_SIGNATURE};

    #[test]
    fn realtek_catalog_embedded_fw_and_mfw_parser() {
        assert_eq!(classify_rtl(r"PCI\VEN_10EC&DEV_C852\4&1").unwrap().chip, RtlChip::Rtl8852ce);
        assert_eq!(classify_rtl(r"PCI\VEN_10EC&DEV_8922\4&1").unwrap().chip, RtlChip::Rtl8922ae);
        assert_eq!(firmware_halt_reason(0x1000_2010), "RXI300 / HCI address hole");

        if RealtekRadio::kestrel_vendor_enabled() {
            assert!(!FW_8852C_U2.is_empty(), "devourer extracted 8852C firmware blob");
        }

        // Synthetic 1-entry rtw89 MFW container
        let mut mfw = vec![0u8; MFW_HEADER_SIZE + 16 + 32];
        mfw[0] = MFW_SIGNATURE;
        mfw[1] = 1;
        let e = &mut mfw[MFW_HEADER_SIZE..];
        e[0] = 0x01;
        e[1] = 1;
        e[8..12].copy_from_slice(&((MFW_HEADER_SIZE + 16) as u32).to_le_bytes());
        e[12..16].copy_from_slice(&32u32.to_le_bytes());
        let entries = parse_rtw89_mfw(&mfw).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].size, 32);
    }

    #[tokio::test]
    async fn realtek_radio_trait_ondemand_and_stats() {
        let radio = RealtekRadio::new("RTL8852CE", RtlChip::Rtl8852ce);
        radio.start(RadioMode::Concurrent).await.unwrap();
        radio.set_channel(44).await.unwrap();
        radio
            .send_frame(RawFrame {
                channel: 44,
                rssi: -52,
                bytes: vec![0xAA; 64],
            })
            .await
            .unwrap();
        assert_eq!(radio.stats().tx_bytes, 64);
        radio.stop().await;
    }
}
