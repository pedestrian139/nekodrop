// SPDX-License-Identifier: GPL-2.0-only
//! Wire-compatible client for `\\.\pipe\winawdl-radio` + 4 MiB SHM ring, plus
//! an in-memory virtual radio channel for zero-OS-driver tests and `nekod`.

use std::io;
use tokio::sync::mpsc;

pub const RADIO_LINK_PIPE_NAME: &str = r"\\.\pipe\winawdl-radio";
pub const RADIO_LINK_VERSION: u32 = 3;
pub const RADIO_LINK_MAX_PAYLOAD: usize = 16_384;

pub const RADIO_LINK_HELLO: u16 = 1;
pub const RADIO_LINK_RX: u16 = 2;
pub const RADIO_LINK_TX: u16 = 3;
pub const RADIO_LINK_SET_CHANNEL: u16 = 4;
pub const RADIO_LINK_SET_BSSID_FILTER: u16 = 5;
pub const RADIO_LINK_SET_ADDRESS: u16 = 6;

#[derive(Clone, Copy, Debug)]
pub struct RadioHello {
    pub version: u32,
    pub channel: u8,
    pub width_mhz: u8,
    pub caps: u8,
}

pub struct RadioChannels {
    pub rx: mpsc::Receiver<Vec<u8>>,
    pub tx: mpsc::Sender<Vec<u8>>,
    pub hello: RadioHello,
}

/// Creates two back-to-back virtual radio channels for deterministic in-memory
/// AWDL/AirDrop tests without hardware.
pub fn virtual_pair(channel: u8, width_mhz: u8) -> (RadioChannels, RadioChannels) {
    let (a_tx, b_rx) = mpsc::channel(512);
    let (b_tx, a_rx) = mpsc::channel(512);
    let hello = RadioHello {
        version: RADIO_LINK_VERSION,
        channel,
        width_mhz,
        caps: 0,
    };
    (
        RadioChannels { rx: a_rx, tx: a_tx, hello },
        RadioChannels { rx: b_rx, tx: b_tx, hello },
    )
}

pub fn encode_link_msg(msg_type: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&msg_type.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    out
}

#[cfg(windows)]
pub async fn connect_pipe(
    bssid_filter: [u8; 6],
    self_mac: [u8; 6],
) -> io::Result<RadioChannels> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::windows::named_pipe::ClientOptions;

    let client = ClientOptions::new().open(RADIO_LINK_PIPE_NAME)?;
    let (mut rd, mut wr) = tokio::io::split(client);

    // Wait for HELLO
    let mut hdr = [0u8; 8];
    let hello = loop {
        rd.read_exact(&mut hdr).await?;
        let mtype = u16::from_le_bytes([hdr[0], hdr[1]]);
        let len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        if len > RADIO_LINK_MAX_PAYLOAD {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "radio msg too large"));
        }
        let mut buf = vec![0u8; len];
        rd.read_exact(&mut buf).await?;
        if mtype == RADIO_LINK_HELLO && buf.len() >= 8 {
            break RadioHello {
                version: u32::from_le_bytes(buf[0..4].try_into().unwrap()),
                channel: buf[4],
                width_mhz: buf[5],
                caps: buf[6],
            };
        }
    };

    wr.write_all(&encode_link_msg(RADIO_LINK_SET_BSSID_FILTER, &bssid_filter))
        .await?;
    wr.write_all(&encode_link_msg(RADIO_LINK_SET_ADDRESS, &self_mac))
        .await?;
    wr.flush().await?;

    let (rx_tx, rx) = mpsc::channel::<Vec<u8>>(1024);
    let (tx, mut tx_rx) = mpsc::channel::<Vec<u8>>(1024);

    tokio::spawn(async move {
        let mut hdr = [0u8; 8];
        while rd.read_exact(&mut hdr).await.is_ok() {
            let mtype = u16::from_le_bytes([hdr[0], hdr[1]]);
            let len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
            if len > RADIO_LINK_MAX_PAYLOAD {
                break;
            }
            let mut buf = vec![0u8; len];
            if rd.read_exact(&mut buf).await.is_err() {
                break;
            }
            if mtype == RADIO_LINK_RX && rx_tx.send(buf).await.is_err() {
                break;
            }
        }
    });

    tokio::spawn(async move {
        while let Some(frame) = tx_rx.recv().await {
            if frame.len() <= RADIO_LINK_MAX_PAYLOAD
                && wr.write_all(&encode_link_msg(RADIO_LINK_TX, &frame)).await.is_err()
            {
                break;
            }
        }
    });

    Ok(RadioChannels { rx, tx, hello })
}
