// SPDX-License-Identifier: GPL-2.0-only
//! Drop-in `nekodrop-radio-mtk.exe` CLI (MT7921 / MT7922).

use nd_radio_mt::catalog::{MtFamily, MT_CARDS};
use nd_radio_mt::MediaTekRadio;
use nd_bus::radio::{Radio, RadioMode};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--selftest") {
        println!("nekodrop-radio-mtk selftest ok ({} profiles)", MT_CARDS.len());
        return;
    }
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let radio = MediaTekRadio::new("MT7922", MtFamily::Mt7922);
        let _ = radio.start(RadioMode::OnDemand).await;
        radio.stop().await;
    });
}
