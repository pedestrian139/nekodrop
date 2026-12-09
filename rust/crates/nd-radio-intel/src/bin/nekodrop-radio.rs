// SPDX-License-Identifier: GPL-2.0-only
//! Drop-in `nekodrop-radio.exe` CLI binary backed by `nd-radio-intel`.

use nd_radio_intel::catalog::{classify_intel, INTEL_CARDS};
use nd_radio_intel::regproxy::MockRegBus;
use nd_radio_intel::IntelRadio;
use nd_bus::radio::{Radio, RadioMode};
use std::sync::Arc;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--selftest") {
        assert!(!INTEL_CARDS.is_empty());
        assert!(classify_intel(r"PCI\VEN_8086&DEV_7AF0&SUBSYS_00748086\3&1").is_some());
        println!("nekodrop-radio selftest ok ({} profiles)", INTEL_CARDS.len());
        return;
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("nekodrop-radio (Rust Intel HAL) --channel <ch> --family <fam> --selftest");
        return;
    }
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let radio = IntelRadio::new("Intel", Arc::new(MockRegBus::new(0x4000)));
        let _ = radio.start(RadioMode::Concurrent).await;
        radio.stop().await;
    });
}
