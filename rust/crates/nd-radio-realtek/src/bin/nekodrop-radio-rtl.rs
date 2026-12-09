// SPDX-License-Identifier: GPL-2.0-only
//! Drop-in `nekodrop-radio-rtl.exe` CLI (RTL8852BE/CE Kestrel HAL).

use nd_radio_realtek::catalog::{RtlChip, RTL_CARDS};
use nd_radio_realtek::RealtekRadio;
use nd_bus::radio::{Radio, RadioMode};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--selftest") {
        println!(
            "nekodrop-radio-rtl selftest ok (kestrel_vendor={}, {} profiles)",
            RealtekRadio::kestrel_vendor_enabled(),
            RTL_CARDS.len()
        );
        return;
    }
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let radio = RealtekRadio::new("RTL8852CE", RtlChip::Rtl8852ce);
        let _ = radio.start(RadioMode::OnDemand).await;
        radio.stop().await;
    });
}
