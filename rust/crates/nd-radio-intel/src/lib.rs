// SPDX-License-Identifier: GPL-2.0-only
//! NekoDrop Turbo: Native Rust Intel Wi-Fi HAL (`nd-radio-intel` / `nekodrop-radio.exe`).

pub mod catalog;
pub mod fw;
pub mod pod;
#[allow(non_snake_case)]
pub mod reg;
pub mod regproxy;

use nd_bus::protocol::BoxFuture;
use nd_bus::radio::{Radio, RadioMode, RadioStats, RadioVendor, RawFrame};
use regproxy::RegBus;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

pub struct IntelRadio {
    card_name: String,
    bus: Arc<dyn RegBus>,
    mode: Mutex<RadioMode>,
    channel: Mutex<u16>,
    stats: Mutex<RadioStats>,
    rx_tx: mpsc::Sender<RawFrame>,
    rx_rx: tokio::sync::Mutex<mpsc::Receiver<RawFrame>>,
}

impl IntelRadio {
    pub fn new(card_name: impl Into<String>, bus: Arc<dyn RegBus>) -> Self {
        let (rx_tx, rx_rx) = mpsc::channel(256);
        Self {
            card_name: card_name.into(),
            bus,
            mode: Mutex::new(RadioMode::Off),
            channel: Mutex::new(6),
            stats: Mutex::new(RadioStats::default()),
            rx_tx,
            rx_rx: tokio::sync::Mutex::new(rx_rx),
        }
    }

    pub fn inject_rx_for_test(&self, frame: RawFrame) {
        let mut st = self.stats.lock().unwrap();
        st.rx_frames += 1;
        st.rx_bytes += frame.bytes.len() as u64;
        let _ = self.rx_tx.try_send(frame);
    }

    /// Wraps an 802.11 payload into a minimal Radiotap header (8 bytes).
    pub fn encode_radiotap(channel_mhz: u16, flags: u8, frame_80211: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 8 + frame_80211.len());
        out.push(0); // it_version
        out.push(0); // it_pad
        out.extend_from_slice(&12u16.to_le_bytes()); // it_len = 12 (flags + chan)
        out.extend_from_slice(&((1u32 << 1) | (1u32 << 3)).to_le_bytes()); // present: FLAGS | CHANNEL
        out.push(flags);
        out.push(0); // rate pad
        out.extend_from_slice(&channel_mhz.to_le_bytes());
        let chan_flags: u16 = if channel_mhz >= 5000 { 0x0140 } else { 0x00a0 };
        out.extend_from_slice(&chan_flags.to_le_bytes());
        out.extend_from_slice(frame_80211);
        out
    }

    pub fn channel_to_mhz(ch: u16) -> u16 {
        if ch <= 14 {
            2407 + ch * 5
        } else {
            5000 + ch * 5
        }
    }
}

impl Radio for IntelRadio {
    fn vendor(&self) -> RadioVendor {
        RadioVendor::Intel
    }

    fn card_name(&self) -> &str {
        &self.card_name
    }

    fn start(&self, mode: RadioMode) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let info = self.bus.info()?;
            if info.bar_len < 0x2000 {
                return Err("Intel BAR0 smaller than 8 KiB".into());
            }
            // Write close-op DMA halt guard before starting interrupts/DMA
            let close_op = [regproxy::RegProxyOp {
                offset: reg::IWX_CSR_RESET,
                value: 1,
                width: 4,
                kind: regproxy::RegOpKind::Write as u8,
                reserved: 0,
            }];
            self.bus.set_close_ops(&close_op)?;
            self.bus.write32(reg::IWX_CSR_INT_MASK, 0)?;
            *self.mode.lock().unwrap() = mode;
            Ok(())
        })
    }

    fn stop(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let _ = self.bus.write32(reg::IWX_CSR_RESET, 1);
            let _ = self.bus.set_close_ops(&[]);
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
                return Err("Intel radio is Off".into());
            }
            let _rtap = Self::encode_radiotap(Self::channel_to_mhz(frame.channel), 0, &frame.bytes);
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
    use catalog::{classify_intel, effective_mode, parse_pci_id};
    use fw::{ParsedIwlFirmware, IWX_TLV_UCODE_MAGIC, IWX_UCODE_TLV_SEC_RT};
    use regproxy::MockRegBus;

    #[test]
    fn pci_catalog_matches_all_families_and_quirks() {
        assert_eq!(parse_pci_id(r"PCI\VEN_8086&DEV_43F0\4&1"), Some(("8086".into(), "43F0".into())));
        assert_eq!(parse_pci_id(r"PCI\VEN_8086&DEV_43F01\4&1"), None);

        let sof = classify_intel(r"PCI\VEN_8086&DEV_7AF0&SUBSYS_00748086\3&1").unwrap();
        assert!(sof.ch149_20mhz_quirk);

        let ax211 = classify_intel(r"PCI\VEN_8086&DEV_A840&SUBSYS_00948086\3&1").unwrap();
        assert!(ax211.family_name.contains("AX211"));

        let be200 = classify_intel(r"PCI\VEN_8086&DEV_272B\4&1").unwrap();
        assert_eq!(effective_mode(RadioMode::Concurrent, &be200), RadioMode::OnDemand);
    }

    #[test]
    fn iwlwifi_tlv_parser_decodes_sections() {
        let mut blob = vec![0u8; 80];
        blob[4..8].copy_from_slice(&IWX_TLV_UCODE_MAGIC.to_le_bytes());
        let ver = (89u32 << 24) | (0x12u32 << 16) | 89u32;
        blob[72..76].copy_from_slice(&ver.to_le_bytes());
        // Append SEC_RT TLV (type=19, len=8: devoff + 4 bytes code)
        blob.extend_from_slice(&IWX_UCODE_TLV_SEC_RT.to_le_bytes());
        blob.extend_from_slice(&8u32.to_le_bytes());
        blob.extend_from_slice(&0x0040_0000u32.to_le_bytes());
        blob.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);

        let parsed = ParsedIwlFirmware::parse(&blob).unwrap();
        assert_eq!(parsed.api, 89);
        assert_eq!(parsed.sections.len(), 1);
        assert_eq!(parsed.sections[0].devoff, 0x0040_0000);
        assert_eq!(parsed.sections[0].len, 4);
    }

    #[tokio::test]
    async fn intel_radio_trait_starts_and_accounts_frames() {
        let bus = Arc::new(MockRegBus::new(0x4000));
        let radio = IntelRadio::new("AX210", bus.clone());
        radio.start(RadioMode::Concurrent).await.unwrap();
        assert_eq!(bus.close_ops_len(), 1);
        radio.set_channel(149).await.unwrap();
        radio
            .send_frame(RawFrame {
                channel: 149,
                rssi: -45,
                bytes: vec![0xD0, 0x00, 0x01, 0x02],
            })
            .await
            .unwrap();
        radio.inject_rx_for_test(RawFrame {
            channel: 149,
            rssi: -40,
            bytes: vec![0xD0, 0x00, 0x03],
        });
        let got = radio.recv_frame().await.unwrap();
        assert_eq!(got.bytes, vec![0xD0, 0x00, 0x03]);
        assert_eq!(radio.stats().tx_frames, 1);
        assert_eq!(radio.stats().rx_frames, 1);
        radio.stop().await;
        assert_eq!(bus.close_ops_len(), 0);
    }
}
