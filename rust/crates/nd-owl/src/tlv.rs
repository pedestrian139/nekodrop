// SPDX-License-Identifier: GPL-2.0-only
//! AWDL Action Frame header and TLV parser/serializer (PSF, MIF, Sync, Election, DataPath, VHT/HE80).

use crate::frame::AWDL_OUI;

pub const AWDL_CATEGORY_VENDOR: u8 = 127;
pub const AWDL_ACTION_TYPE: u8 = 8;
pub const AWDL_VERSION_1_0: u8 = 0x10;
pub const SUBTYPE_PSF: u8 = 0;
pub const SUBTYPE_MIF: u8 = 3;

pub const TLV_SERVICE_RESPONSE: u8 = 2;
pub const TLV_SYNC_PARAMS: u8 = 4;
pub const TLV_ELECTION_PARAMS: u8 = 5;
pub const TLV_SERVICE_PARAMS: u8 = 6;
pub const TLV_HT_CAPABILITIES: u8 = 7;
pub const TLV_DATA_PATH_STATE: u8 = 12;
pub const TLV_ARPA: u8 = 16;
pub const TLV_IEEE80211_CONTAINER: u8 = 17;
pub const TLV_CHAN_SEQ: u8 = 18;
pub const TLV_VERSION: u8 = 21;
pub const TLV_ELECTION_PARAMS_V2: u8 = 24;

#[derive(Debug, Clone)]
pub struct ActionFrame<'a> {
    pub subtype: u8,
    pub phy_tx: u32,
    pub target_tx: u32,
    pub tlvs: Vec<(u8, &'a [u8])>,
}

pub fn parse_action_frame(body: &[u8]) -> Option<ActionFrame<'_>> {
    if body.len() < 16 {
        return None;
    }
    if body[0] != AWDL_CATEGORY_VENDOR
        || body[1..4] != AWDL_OUI
        || body[4] != AWDL_ACTION_TYPE
        || body[5] != AWDL_VERSION_1_0
    {
        return None;
    }
    let subtype = body[6];
    if subtype != SUBTYPE_PSF && subtype != SUBTYPE_MIF {
        return None;
    }
    let phy_tx = u32::from_le_bytes(body[8..12].try_into().unwrap());
    let target_tx = u32::from_le_bytes(body[12..16].try_into().unwrap());

    let mut tlvs = Vec::new();
    let mut off = 16usize;
    while off + 3 <= body.len() {
        let t = body[off];
        let len = u16::from_le_bytes([body[off + 1], body[off + 2]]) as usize;
        off += 3;
        if off + len > body.len() {
            break;
        }
        tlvs.push((t, &body[off..off + len]));
        off += len;
    }
    Some(ActionFrame {
        subtype,
        phy_tx,
        target_tx,
        tlvs,
    })
}

pub fn put_tlv(out: &mut Vec<u8>, tlv_type: u8, value: &[u8]) {
    out.push(tlv_type);
    out.extend_from_slice(&(value.len() as u16).to_le_bytes());
    out.extend_from_slice(value);
}

#[derive(Clone, Copy, Debug)]
pub struct ElectionParamsV2 {
    pub master_addr: [u8; 6],
    pub sync_addr: [u8; 6],
    pub master_counter: u32,
    pub distance_to_master: u32,
    pub master_metric: u32,
    pub self_metric: u32,
    pub self_counter: u32,
}

impl ElectionParamsV2 {
    pub fn parse(v: &[u8]) -> Option<Self> {
        if v.len() < 40 {
            return None;
        }
        Some(ElectionParamsV2 {
            master_addr: v[0..6].try_into().unwrap(),
            sync_addr: v[6..12].try_into().unwrap(),
            master_counter: u32::from_le_bytes(v[12..16].try_into().unwrap()),
            distance_to_master: u32::from_le_bytes(v[16..20].try_into().unwrap()),
            master_metric: u32::from_le_bytes(v[20..24].try_into().unwrap()),
            self_metric: u32::from_le_bytes(v[24..28].try_into().unwrap()),
            self_counter: u32::from_le_bytes(v[36..40].try_into().unwrap()),
        })
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        let mut v = Vec::with_capacity(40);
        v.extend_from_slice(&self.master_addr);
        v.extend_from_slice(&self.sync_addr);
        v.extend_from_slice(&self.master_counter.to_le_bytes());
        v.extend_from_slice(&self.distance_to_master.to_le_bytes());
        v.extend_from_slice(&self.master_metric.to_le_bytes());
        v.extend_from_slice(&self.self_metric.to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&self.self_counter.to_le_bytes());
        put_tlv(out, TLV_ELECTION_PARAMS_V2, &v);
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ElectionParamsV1 {
    pub distance_top: u8,
    pub top_master_addr: [u8; 6],
    pub top_master_metric: u32,
    pub self_metric: u32,
}

impl ElectionParamsV1 {
    pub fn parse(v: &[u8]) -> Option<Self> {
        if v.len() < 21 {
            return None;
        }
        Some(ElectionParamsV1 {
            distance_top: v[3],
            top_master_addr: v[5..11].try_into().unwrap(),
            top_master_metric: u32::from_le_bytes(v[11..15].try_into().unwrap()),
            self_metric: u32::from_le_bytes(v[15..19].try_into().unwrap()),
        })
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        let mut v = Vec::with_capacity(21);
        v.push(0);
        v.extend_from_slice(&0u16.to_le_bytes());
        v.push(self.distance_top);
        v.push(0);
        v.extend_from_slice(&self.top_master_addr);
        v.extend_from_slice(&self.top_master_metric.to_le_bytes());
        v.extend_from_slice(&self.self_metric.to_le_bytes());
        v.extend_from_slice(&[0, 0]);
        put_tlv(out, TLV_ELECTION_PARAMS, &v);
    }
}

pub fn encode_action_header(out: &mut Vec<u8>, subtype: u8, phy_tx: u32, target_tx: u32) {
    out.push(AWDL_CATEGORY_VENDOR);
    out.extend_from_slice(&AWDL_OUI);
    out.push(AWDL_ACTION_TYPE);
    out.push(AWDL_VERSION_1_0);
    out.push(subtype);
    out.push(0);
    out.extend_from_slice(&phy_tx.to_le_bytes());
    out.extend_from_slice(&target_tx.to_le_bytes());
}

fn encode_chanseq_body(channel: u8, out: &mut Vec<u8>) {
    // 16-slot opclass channel sequence (count = 15, encoding = 3 (opclass), step_count = 3, fill = 0xffff)
    let opclass: u8 = if channel <= 14 { 0x51 } else if channel < 149 { 0x79 } else { 0x7d };
    out.extend_from_slice(&[15, 3, 0, 3, 0xff, 0xff]);
    for _ in 0..16 {
        out.push(channel);
        out.push(opclass);
    }
}

pub fn encode_sync_params_tlv(
    out: &mut Vec<u8>,
    channel: u8,
    master_addr: [u8; 6],
    aw_seq: u16,
    tx_down_counter: u16,
) {
    let mut v = Vec::with_capacity(72);
    v.push(channel);
    v.extend_from_slice(&tx_down_counter.to_le_bytes());
    v.push(channel);
    v.push(0); // guard_time
    v.extend_from_slice(&16u16.to_le_bytes()); // aw_period
    v.extend_from_slice(&110u16.to_le_bytes()); // af_period
    v.extend_from_slice(&0x1800u16.to_le_bytes());
    v.extend_from_slice(&16u16.to_le_bytes());
    v.extend_from_slice(&16u16.to_le_bytes());
    v.extend_from_slice(&16u16.to_le_bytes());
    v.extend_from_slice(&[3, 3, 3, 3]); // presence_mode - 1
    v.extend_from_slice(&master_addr);
    v.push(4); // presence_mode
    v.push(0);
    v.extend_from_slice(&aw_seq.to_le_bytes());
    v.extend_from_slice(&aw_seq.to_le_bytes());
    encode_chanseq_body(channel, &mut v);
    v.extend_from_slice(&[0, 0]);
    put_tlv(out, TLV_SYNC_PARAMS, &v);
}

pub fn encode_chanseq_tlv(out: &mut Vec<u8>, channel: u8) {
    let mut v = Vec::with_capacity(42);
    encode_chanseq_body(channel, &mut v);
    v.extend_from_slice(&[0, 0, 0]);
    put_tlv(out, TLV_CHAN_SEQ, &v);
}

pub fn encode_ht_caps_tlv(out: &mut Vec<u8>, width_mhz: u8, short_gi: bool, two_streams: bool) {
    let mut caps: u16 = 0x11ce;
    if width_mhz < 40 {
        caps &= !0x1042;
    }
    if short_gi {
        caps |= 0x0020;
    }
    let mut v = Vec::with_capacity(9);
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&caps.to_le_bytes());
    v.push(0x1b);
    v.push(0xff);
    v.push(if two_streams { 0xff } else { 0x00 });
    v.extend_from_slice(&[0, 0]);
    put_tlv(out, TLV_HT_CAPABILITIES, &v);
}

pub fn encode_vht_caps_tlv(out: &mut Vec<u8>, short_gi: bool, two_streams: bool) {
    let info: u32 = 0x0380_0000 | if short_gi { 0x0000_0020 } else { 0 };
    let rates: u16 = if two_streams { 0xfffa } else { 0xfffe };
    let mut v = [0u8; 14];
    v[0] = 191; // VHT Capabilities IE
    v[1] = 12;
    v[2..6].copy_from_slice(&info.to_le_bytes());
    v[6..8].copy_from_slice(&rates.to_le_bytes());
    v[10..12].copy_from_slice(&rates.to_le_bytes());
    put_tlv(out, TLV_IEEE80211_CONTAINER, &v);
}

pub fn encode_data_path_state_tlv(out: &mut Vec<u8>, self_mac: [u8; 6], channel: u8, enable_he: bool, width_mhz: u8) {
    let social: u16 = match channel {
        6 => 0x0001,
        44 => 0x0002,
        _ => 0x0004,
    };
    let ext_flags: u16 = if enable_he && width_mhz >= 80 { 0x0100 } else { 0x0000 };
    let mut v = Vec::with_capacity(15);
    v.extend_from_slice(&0x8f24u16.to_le_bytes());
    v.extend_from_slice(b"X0\0");
    v.extend_from_slice(&social.to_le_bytes());
    v.extend_from_slice(&self_mac);
    v.extend_from_slice(&ext_flags.to_le_bytes());
    put_tlv(out, TLV_DATA_PATH_STATE, &v);
}

pub fn encode_version_tlv(out: &mut Vec<u8>) {
    put_tlv(out, TLV_VERSION, &[0x32, 0x01]);
}

pub fn encode_service_params_tlv(out: &mut Vec<u8>) {
    put_tlv(out, TLV_SERVICE_PARAMS, &[0; 9]);
}

pub fn encode_arpa_tlv(out: &mut Vec<u8>, name: &str) {
    let raw = name.as_bytes();
    let n = raw.len().min(63);
    let mut v = Vec::with_capacity(4 + n);
    v.push(3);
    v.push(n as u8);
    v.extend_from_slice(&raw[..n]);
    v.extend_from_slice(&0xc00cu16.to_be_bytes());
    put_tlv(out, TLV_ARPA, &v);
}
