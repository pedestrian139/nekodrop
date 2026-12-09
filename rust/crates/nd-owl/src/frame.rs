// SPDX-License-Identifier: GPL-2.0-only
//! Radiotap, 802.11 MAC, +HTC / A-MSDU / RFC 1042 LLC, and Ethernet II <-> AWDL framing.

use std::net::Ipv6Addr;

pub const AWDL_OUI: [u8; 3] = [0x00, 0x17, 0xf2];
pub const AWDL_BSSID: [u8; 6] = [0x00, 0x25, 0x00, 0xff, 0x94, 0x73];
pub const AWDL_LLC_HDR: [u8; 8] = [0xaa, 0xaa, 0x03, 0x00, 0x17, 0xf2, 0x08, 0x00];
pub const ETHERTYPE_IPV6: u16 = 0x86DD;
pub const MAX_AMSDU_SUBFRAMES: usize = 512;

const RADIOTAP_F_FCS: u8 = 0x10;
const RADIOTAP_F_BADFCS: u8 = 0x40;

pub fn eui64_link_local(mac: [u8; 6]) -> Ipv6Addr {
    Ipv6Addr::from([
        0xfe,
        0x80,
        0,
        0,
        0,
        0,
        0,
        0,
        mac[0] ^ 0x02,
        mac[1],
        mac[2],
        0xff,
        0xfe,
        mac[3],
        mac[4],
        mac[5],
    ])
}

pub fn mac_for_ipv6_dst(ip: &Ipv6Addr) -> Option<[u8; 6]> {
    let o = ip.octets();
    if o[0] == 0xff {
        return Some([0x33, 0x33, o[12], o[13], o[14], o[15]]);
    }
    if o[0] == 0xfe && o[1] == 0x80 && o[11] == 0xff && o[12] == 0xfe {
        return Some([o[8] ^ 0x02, o[9], o[10], o[13], o[14], o[15]]);
    }
    None
}

pub fn random_awdl_mac() -> [u8; 6] {
    let mut mac: [u8; 6] = rand::random();
    mac[0] = (mac[0] | 0x02) & 0xfe; // locally administered unicast
    mac
}

#[derive(Debug, Clone, Copy)]
pub struct RadiotapInfo {
    pub header_len: usize,
    pub flags: u8,
    pub rssi: i8,
    pub tsft: Option<u64>,
}

pub fn parse_radiotap(frame: &[u8]) -> Option<RadiotapInfo> {
    if frame.len() < 8 || frame[0] != 0 {
        return None;
    }
    let header_len = u16::from_le_bytes([frame[2], frame[3]]) as usize;
    if header_len < 8 || header_len > frame.len() {
        return None;
    }
    // Collect present bitmasks (following extended bit 31).
    let mut off = 4usize;
    let first_present = u32::from_le_bytes([frame[off], frame[off + 1], frame[off + 2], frame[off + 3]]);
    off += 4;
    let mut cur = first_present;
    while cur & 0x8000_0000 != 0 {
        if off + 4 > header_len {
            return None;
        }
        cur = u32::from_le_bytes([frame[off], frame[off + 1], frame[off + 2], frame[off + 3]]);
        off += 4;
    }

    let mut tsft = None;
    let mut flags = 0u8;
    let mut rssi = 0i8;

    let align = |pos: &mut usize, a: usize| {
        let rem = *pos % a;
        if rem != 0 {
            *pos += a - rem;
        }
    };

    if first_present & (1 << 0) != 0 {
        align(&mut off, 8);
        if off + 8 <= header_len {
            tsft = Some(u64::from_le_bytes(frame[off..off + 8].try_into().unwrap()));
            off += 8;
        }
    }
    if first_present & (1 << 1) != 0 && off < header_len {
        flags = frame[off];
        off += 1;
    }
    if first_present & (1 << 2) != 0 && off < header_len {
        off += 1; // rate
    }
    if first_present & (1 << 3) != 0 {
        align(&mut off, 2);
        off = off.saturating_add(4); // channel + flags
    }
    if first_present & (1 << 4) != 0 {
        align(&mut off, 2);
        off = off.saturating_add(2); // fhss
    }
    if first_present & (1 << 5) != 0 && off < header_len {
        rssi = frame[off] as i8;
    }

    Some(RadiotapInfo {
        header_len,
        flags,
        rssi,
        tsft,
    })
}

/// Minimal 9-byte radiotap header matching OWL (`RATE = 12 -> 6 Mbps`).
pub fn build_radiotap(out: &mut Vec<u8>) {
    out.extend_from_slice(&[0x00, 0x00, 0x09, 0x00, 0x04, 0x00, 0x00, 0x00, 12]);
}

#[derive(Debug)]
pub enum DecodedRadio<'a> {
    Action {
        src: [u8; 6],
        dst: [u8; 6],
        rssi: i8,
        tsft: Option<u64>,
        payload: &'a [u8],
    },
    Data(Vec<Vec<u8>>), // Ethernet II frames
    Ignore,
}

fn unwrap_rfc1042(mut body: &[u8]) -> &[u8] {
    // Apple A-MSDU bridge wraps inner 802.3 frame in aa aa 03 00 00 00 <be16 len>.
    if body.len() >= 16 && body[..6] == [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00] {
        let inner_len = u16::from_be_bytes([body[6], body[7]]) as usize;
        if inner_len >= 16 && inner_len < 0x0600 && 8 + inner_len <= body.len() {
            if body.get(8..11) == Some(&[0xaa, 0xaa, 0x03][..]) {
                body = &body[8..8 + inner_len];
            } else if inner_len >= 30 && body.get(22..25) == Some(&[0xaa, 0xaa, 0x03][..]) {
                let keep = inner_len - 14;
                body = &body[22..22 + keep];
            }
        }
    }
    body
}

fn decode_awdl_data_payload(src: [u8; 6], dst: [u8; 6], raw: &[u8]) -> Option<Vec<u8>> {
    let body = unwrap_rfc1042(raw);
    if body.len() < 16 || body[..8] != AWDL_LLC_HDR {
        return None;
    }
    let awdl_data = &body[8..16];
    let ethertype = u16::from_be_bytes([awdl_data[6], awdl_data[7]]);
    let payload = &body[16..];
    let mut eth = Vec::with_capacity(14 + payload.len());
    eth.extend_from_slice(&dst);
    eth.extend_from_slice(&src);
    eth.extend_from_slice(&ethertype.to_be_bytes());
    eth.extend_from_slice(payload);
    Some(eth)
}

pub fn decode_rx_frame<'a>(frame: &'a [u8], self_mac: &[u8; 6]) -> DecodedRadio<'a> {
    let Some(rt) = parse_radiotap(frame) else {
        return DecodedRadio::Ignore;
    };
    if rt.flags & RADIOTAP_F_BADFCS != 0 {
        return DecodedRadio::Ignore;
    }
    let end = if rt.flags & RADIOTAP_F_FCS != 0 {
        if frame.len() < rt.header_len + 4 {
            return DecodedRadio::Ignore;
        }
        frame.len() - 4
    } else {
        frame.len()
    };
    let mac_frame = &frame[rt.header_len..end];
    if mac_frame.len() < 24 {
        return DecodedRadio::Ignore;
    }
    let fc = u16::from_le_bytes([mac_frame[0], mac_frame[1]]);
    let dst: [u8; 6] = mac_frame[4..10].try_into().unwrap();
    let src: [u8; 6] = mac_frame[10..16].try_into().unwrap();
    if &src == self_mac {
        return DecodedRadio::Ignore;
    }

    let ftype_stype = fc & 0x00FC; // type (bits 2-3) + subtype (bits 4-7)
    let body = &mac_frame[24..];
    match ftype_stype {
        0x00D0 => DecodedRadio::Action {
            src,
            dst,
            rssi: rt.rssi,
            tsft: rt.tsft,
            payload: body,
        },
        0x0088 => {
            if body.len() < 2 {
                return DecodedRadio::Ignore;
            }
            let qosc = u16::from_le_bytes([body[0], body[1]]);
            let mut rest = &body[2..];
            if fc & 0x8000 != 0 {
                // +HTC 4-byte control field
                if rest.len() < 4 {
                    return DecodedRadio::Ignore;
                }
                rest = &rest[4..];
            }
            if qosc & 0x0080 != 0 {
                let mut out = Vec::new();
                let mut cur = rest;
                for _ in 0..MAX_AMSDU_SUBFRAMES {
                    if cur.len() < 14 {
                        break;
                    }
                    let sub_dst: [u8; 6] = cur[0..6].try_into().unwrap();
                    let sub_src: [u8; 6] = cur[6..12].try_into().unwrap();
                    let sub_len = u16::from_be_bytes([cur[12], cur[13]]) as usize;
                    cur = &cur[14..];
                    if sub_len > cur.len() {
                        break;
                    }
                    if let Some(eth) = decode_awdl_data_payload(sub_src, sub_dst, &cur[..sub_len]) {
                        out.push(eth);
                    }
                    cur = &cur[sub_len..];
                    let pad = (4 - ((14 + sub_len) % 4)) % 4;
                    if pad >= cur.len() {
                        break;
                    }
                    cur = &cur[pad..];
                }
                if out.is_empty() {
                    DecodedRadio::Ignore
                } else {
                    DecodedRadio::Data(out)
                }
            } else if let Some(eth) = decode_awdl_data_payload(src, dst, rest) {
                DecodedRadio::Data(vec![eth])
            } else {
                DecodedRadio::Ignore
            }
        }
        0x0008 => {
            if let Some(eth) = decode_awdl_data_payload(src, dst, body) {
                DecodedRadio::Data(vec![eth])
            } else {
                DecodedRadio::Ignore
            }
        }
        _ => DecodedRadio::Ignore,
    }
}

pub fn build_awdl_data_frame(
    src: &[u8; 6],
    dst: &[u8; 6],
    ieee_seq: u16,
    awdl_seq: u16,
    eth_frame: &[u8],
) -> Option<Vec<u8>> {
    if eth_frame.len() < 14 {
        return None;
    }
    let ethertype = u16::from_be_bytes([eth_frame[12], eth_frame[13]]);
    let payload = &eth_frame[14..];
    let mut out = Vec::with_capacity(9 + 24 + 8 + 8 + payload.len());
    build_radiotap(&mut out);
    // 802.11 Data (0x0008)
    out.extend_from_slice(&0x0008u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(dst);
    out.extend_from_slice(src);
    out.extend_from_slice(&AWDL_BSSID);
    out.extend_from_slice(&(ieee_seq << 4).to_le_bytes());
    // AWDL LLC/SNAP
    out.extend_from_slice(&AWDL_LLC_HDR);
    // awdl_data header: 0x0403, seq, 0x0000, be16 ethertype
    out.extend_from_slice(&0x0403u16.to_le_bytes());
    out.extend_from_slice(&awdl_seq.to_le_bytes());
    out.extend_from_slice(&0x0000u16.to_le_bytes());
    out.extend_from_slice(&ethertype.to_be_bytes());
    out.extend_from_slice(payload);
    Some(out)
}
