// SPDX-License-Identifier: GPL-2.0-only
//! NekoDrop Turbo: Native Rust MediaTek Radio HAL (`nd-radio-mt`).

pub mod catalog;
pub mod fw;

use catalog::{classify_mt, MtFamily};
use nd_bus::protocol::BoxFuture;
use nd_bus::radio::{Radio, RadioMode, RadioStats, RadioVendor, RawFrame};
use std::sync::Mutex;
use tokio::sync::mpsc;

pub struct MediaTekRadio {
    card_name: String,
    _family: MtFamily,
    mode: Mutex<RadioMode>,
    channel: Mutex<u16>,
    stats: Mutex<RadioStats>,
    rx_tx: mpsc::Sender<RawFrame>,
    rx_rx: tokio::sync::Mutex<mpsc::Receiver<RawFrame>>,
}

impl MediaTekRadio {
    pub fn new(card_name: impl Into<String>, family: MtFamily) -> Self {
        let (rx_tx, rx_rx) = mpsc::channel(256);
        Self {
            card_name: card_name.into(),
            _family: family,
            mode: Mutex::new(RadioMode::Off),
            channel: Mutex::new(149),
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

    /// Computes Connac2 L1 remap base & offset for any SoC physical register address.
    pub fn l1_remap(addr: u32) -> (u32, u32) {
        let base = addr >> 16;
        let off = addr & 0xffff;
        (base << 16, 0x40000 + off)
    }

    pub fn classify(instance_id: &str) -> Option<&'static catalog::MtCardProfile> {
        classify_mt(instance_id)
    }
}

impl Radio for MediaTekRadio {
    fn vendor(&self) -> RadioVendor {
        RadioVendor::MediaTek
    }

    fn card_name(&self) -> &str {
        &self.card_name
    }

    fn start(&self, mode: RadioMode) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            *self.mode.lock().unwrap() = mode;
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
                return Err("MediaTek radio is Off".into());
            }
            let _desc = fw::WfdmaDesc::tx(0x1000_0000, frame.bytes.len() as u16, true);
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
    use fw::{parse_mt_patch, WfdmaDesc, MTK_PATCH_DESCRIPTOR_SIZE, MTK_PATCH_HEADER_SIZE};

    #[test]
    fn mt_catalog_and_patch_parser() {
        let p = classify_mt(r"PCI\VEN_14C3&DEV_7925\3&1").unwrap();
        assert_eq!(p.family, MtFamily::Mt7925);
        assert!(p.supports_concurrent);

        let p2 = classify_mt(r"PCI\VEN_14C3&DEV_0608\3&1").unwrap();
        assert_eq!(p2.family, MtFamily::Mt7921);
        assert!(!p2.supports_concurrent);

        let (base, win) = MediaTekRadio::l1_remap(fw::REG_HW_CHIP_ID);
        assert_eq!(base, 0x7001_0000);
        assert_eq!(win, 0x40200);

        let desc = WfdmaDesc::tx(0x1_2345_0000, 128, true);
        assert_eq!(desc.length(), 128);
        assert_eq!(desc.ctrl, 1);

        // Synthetic 1-section patch binary
        let payload_off = (MTK_PATCH_HEADER_SIZE + MTK_PATCH_DESCRIPTOR_SIZE) as u32;
        let mut patch = vec![0u8; payload_off as usize + 16];
        patch[44..48].copy_from_slice(&1u32.to_be_bytes());
        let d = &mut patch[MTK_PATCH_HEADER_SIZE..];
        d[0..4].copy_from_slice(&2u32.to_be_bytes());
        d[4..8].copy_from_slice(&payload_off.to_be_bytes());
        d[8..12].copy_from_slice(&16u32.to_be_bytes());
        d[12..16].copy_from_slice(&0x0090_0000u32.to_be_bytes());
        d[16..20].copy_from_slice(&16u32.to_be_bytes());
        let regions = parse_mt_patch(&patch).unwrap();
        assert_eq!(regions.len(), 1);
        assert_eq!(regions[0].address, 0x0090_0000);
    }

    #[tokio::test]
    async fn mt_radio_trait_lifecycle() {
        let radio = MediaTekRadio::new("MT7925", MtFamily::Mt7925);
        radio.start(RadioMode::Concurrent).await.unwrap();
        radio.set_channel(149).await.unwrap();
        radio
            .send_frame(RawFrame {
                channel: 149,
                rssi: -50,
                bytes: vec![1, 2, 3, 4],
            })
            .await
            .unwrap();
        assert_eq!(radio.stats().tx_frames, 1);
        radio.stop().await;
    }
}
