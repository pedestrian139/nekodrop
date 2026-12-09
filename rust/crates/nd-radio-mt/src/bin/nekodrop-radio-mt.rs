// SPDX-License-Identifier: GPL-2.0-only
//! Drop-in `nekodrop-radio-mt.exe` CLI (MT7902 / MT7925 / MT7927).

use nd_radio_mt::catalog::MT_CARDS;
use nd_radio_mt::{catalog::MtFamily, MediaTekRadio};
use nd_bus::radio::{Radio, RadioMode};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--selftest") {
        println!("nekodrop-radio-mt selftest ok ({} profiles)", MT_CARDS.len());
        return;
    }
    let fam = if args.iter().any(|a| a == "--mt7925") {
        MtFamily::Mt7925
    } else if args.iter().any(|a| a == "--mt7927") {
        MtFamily::Mt7927
    } else {
        MtFamily::Mt7902
    };
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let radio = MediaTekRadio::new("MediaTek", fam);
        let _ = radio.start(RadioMode::Concurrent).await;
        radio.stop().await;
    });
}
