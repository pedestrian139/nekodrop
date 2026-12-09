// SPDX-License-Identifier: GPL-2.0-only
//! Xiaomi HyperConnect / Lyra mesh wire framing and pairing info builder.

use sha2::{Digest, Sha256};

pub const LYRA_SERVICE_BASIC: &str = "com.miui.mishare.connectivity:miShareBasic";
pub const LYRA_SERVICE_TRANSFER: &str = "com.miui.mishare.connectivity:miLyraShareTransfer";
pub const LYRA_PEER_PREFIX: &str = "mlx:";

pub fn mesh(kind: u8, payload: &[u8]) -> Result<Vec<u8>, String> {
    let length = payload.len() + 4;
    if kind > 31 || length > u16::MAX as usize {
        return Err("Lyra mesh frame out of range".into());
    }
    let mut out = Vec::with_capacity(length);
    out.push((kind << 3) | 1);
    out.push(4);
    out.push((length >> 8) as u8);
    out.push(length as u8);
    out.extend_from_slice(payload);
    Ok(out)
}

pub fn unmesh(frame: &[u8]) -> Result<(u8, &[u8]), String> {
    if frame.len() < 4 {
        return Err("truncated Lyra mesh header".into());
    }
    let length = ((frame[2] as usize) << 8) | (frame[3] as usize);
    let header_len = (frame[1] & 15) as usize;
    if length != frame.len() || header_len < 4 || header_len > length {
        return Err("invalid Lyra mesh framing".into());
    }
    Ok((frame[0] >> 3, &frame[header_len..]))
}

pub fn build_qr_payload(device_name: &str, address: &str, port: u16, mac: &str, ssid: &str, pwd: &str) -> String {
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    let ap_json = serde_json::json!({ "ss": ssid, "pd": pwd, "ip": address, "pt": port });
    let bt_json = serde_json::json!({ "ad": mac, "5g": 1, "p2": 1 });
    let ap = B64.encode(ap_json.to_string().as_bytes());
    let bt = B64.encode(bt_json.to_string().as_bytes());
    let id = hex::encode(&Sha256::digest(device_name.as_bytes())[..5]);
    let outer = serde_json::json!({
        "ap": ap,
        "bt": bt,
        "ic": 1,
        "id": id,
        "nm": device_name,
        "rq": 0,
        "sa": 1,
        "vs": 34805,
    });
    B64.encode(outer.to_string().as_bytes())
}
