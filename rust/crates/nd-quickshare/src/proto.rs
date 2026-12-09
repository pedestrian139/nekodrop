// SPDX-License-Identifier: GPL-2.0-only
//! Minimal pure-Rust protobuf wire encoder/decoder + 4-byte BE TCP framing.

pub const MAX_FRAME_LENGTH: usize = 5 * 1024 * 1024;

pub fn pack_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub fn put_varint(buf: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut b = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            b |= 0x80;
        }
        buf.push(b);
        if val == 0 {
            break;
        }
    }
}

pub fn get_varint(data: &[u8], off: &mut usize) -> Result<u64, String> {
    let mut val = 0u64;
    for shift in (0..64).step_by(7) {
        if *off >= data.len() {
            return Err("truncated protobuf varint".into());
        }
        let b = data[*off];
        *off += 1;
        val |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
    }
    Err("oversized protobuf varint".into())
}

pub fn put_varint_field(buf: &mut Vec<u8>, field_no: u32, val: u64) {
    put_varint(buf, ((field_no as u64) << 3) | 0);
    put_varint(buf, val);
}

pub fn put_bytes_field(buf: &mut Vec<u8>, field_no: u32, bytes: &[u8]) {
    put_varint(buf, ((field_no as u64) << 3) | 2);
    put_varint(buf, bytes.len() as u64);
    buf.extend_from_slice(bytes);
}

pub fn parse_fields(data: &[u8]) -> Result<Vec<(u32, u8, &[u8], u64)>, String> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < data.len() {
        let tag = get_varint(data, &mut off)?;
        let field_no = (tag >> 3) as u32;
        let wire_type = (tag & 7) as u8;
        match wire_type {
            0 => {
                let v = get_varint(data, &mut off)?;
                out.push((field_no, wire_type, &[][..], v));
            }
            2 => {
                let len = get_varint(data, &mut off)? as usize;
                if off + len > data.len() {
                    return Err("truncated protobuf bytes field".into());
                }
                let slice = &data[off..off + len];
                off += len;
                out.push((field_no, wire_type, slice, len as u64));
            }
            1 => {
                if off + 8 > data.len() {
                    return Err("truncated fixed64".into());
                }
                let v = u64::from_le_bytes(data[off..off + 8].try_into().unwrap());
                let slice = &data[off..off + 8];
                off += 8;
                out.push((field_no, wire_type, slice, v));
            }
            5 => {
                if off + 4 > data.len() {
                    return Err("truncated fixed32".into());
                }
                let v = u32::from_le_bytes(data[off..off + 4].try_into().unwrap()) as u64;
                let slice = &data[off..off + 4];
                off += 4;
                out.push((field_no, wire_type, slice, v));
            }
            other => return Err(format!("unsupported wire type {other}")),
        }
    }
    Ok(out)
}
