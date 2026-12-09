// SPDX-License-Identifier: GPL-2.0-only
//! Drop-in Rust `awdld` binary using `nd-owl`.

use nd_owl::engine::{OwlConfig, OwlEngine};
use nd_owl::frame::{eui64_link_local, random_awdl_mac};
use std::sync::Arc;
use tokio::sync::{mpsc, watch};

fn main() {
    let mut channel: u8 = 44;
    let mut streams: u8 = 2;
    let mut short_gi = true;
    let mut enable_he = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "-c" => {
                if let Some(v) = args.next().and_then(|s| s.parse().ok()) {
                    channel = v;
                }
            }
            "-s" => {
                if let Some(v) = args.next().and_then(|s| s.parse().ok()) {
                    streams = v;
                }
            }
            "-l" => short_gi = false,
            "-H" => enable_he = true,
            "-M" | "-j" => {
                let _ = args.next();
            }
            _ => {}
        }
    }
    let mac = random_awdl_mac();
    let cfg = OwlConfig {
        mac,
        host_name: "nekodrop".into(),
        channel,
        width_mhz: 80,
        streams,
        short_gi,
        enable_he,
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    rt.block_on(async move {
        #[cfg(windows)]
        {
            match nd_owl::radio_link::connect_pipe(nd_owl::frame::AWDL_BSSID, mac).await {
                Ok(ch) => {
                    eprintln!(
                        "awdld (Rust): mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} ip={} ch={}",
                        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], eui64_link_local(mac), ch.hello.channel
                    );
                    let engine = Arc::new(OwlEngine::new(cfg));
                    let (_host_tx_in, host_rx) = mpsc::channel(256);
                    let (host_tx, mut host_rx_out) = mpsc::channel(256);
                    tokio::spawn(async move {
                        while host_rx_out.recv().await.is_some() {}
                    });
                    let (stop_tx, stop_rx) = watch::channel(false);
                    tokio::spawn(async move {
                        let _ = tokio::signal::ctrl_c().await;
                        let _ = stop_tx.send(true);
                    });
                    engine.run(ch.rx, ch.tx, host_rx, host_tx, stop_rx).await;
                }
                Err(e) => {
                    eprintln!("awdld: could not connect to radio pipe: {e}");
                    std::process::exit(1);
                }
            }
        }
        #[cfg(not(windows))]
        {
            let _ = (cfg, Arc::new(()), mpsc::channel::<Vec<u8>>(1), watch::channel(false));
        }
    });
}
