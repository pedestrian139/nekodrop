// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust streaming ZIP_STORED reader & writer with CRC32 and UT (0x5455) timestamps.

use std::io::{Cursor, Read, Write};

#[derive(Clone, Debug)]
pub struct ZipEntrySpec {
    pub name: String,
    pub data: Vec<u8>,
    pub mtime_unix: Option<i64>,
}

pub fn build_zip_stored(entries: &[ZipEntrySpec]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for e in entries {
        let crc = crc32fast::hash(&e.data);
        let name_bytes = e.name.as_bytes();
        let offset = out.len() as u32;
        let size = e.data.len() as u32;
        let extra = ut_extra(e.mtime_unix);

        // Local file header (30 bytes + name + extra)
        out.extend_from_slice(&0x04034b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8
        out.extend_from_slice(&0u16.to_le_bytes()); // method = STORED
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0x5421u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&extra);
        out.extend_from_slice(&e.data);

        // Central directory header (46 bytes + name + extra)
        central.extend_from_slice(&0x02014b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0x0800u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0x5421u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central.extend_from_slice(&0u16.to_le_bytes()); // disk start
        central.extend_from_slice(&0u16.to_le_bytes()); // int attrs
        central.extend_from_slice(&0u32.to_le_bytes()); // ext attrs
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
        central.extend_from_slice(&extra);
    }

    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);

    // End of central directory
    out.extend_from_slice(&0x06054b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

pub fn extract_zip_stored(bytes: &[u8]) -> Result<Vec<ZipEntrySpec>, String> {
    let mut cur = Cursor::new(bytes);
    let mut out = Vec::new();
    let mut sig = [0u8; 4];
    while cur.read_exact(&mut sig).is_ok() {
        let tag = u32::from_le_bytes(sig);
        if tag == 0x02014b50 || tag == 0x06054b50 {
            break;
        }
        if tag != 0x04034b50 {
            return Err(format!("unexpected ZIP signature {tag:#010x}"));
        }
        let mut hdr = [0u8; 26];
        cur.read_exact(&mut hdr).map_err(|e| e.to_string())?;
        let method = u16::from_le_bytes([hdr[4], hdr[5]]);
        if method != 0 {
            return Err(format!("unsupported ZIP compression method {method}"));
        }
        let expected_crc = u32::from_le_bytes([hdr[10], hdr[11], hdr[12], hdr[13]]);
        let comp_size = u32::from_le_bytes([hdr[14], hdr[15], hdr[16], hdr[17]]) as usize;
        let name_len = u16::from_le_bytes([hdr[22], hdr[23]]) as usize;
        let extra_len = u16::from_le_bytes([hdr[24], hdr[25]]) as usize;

        let mut name_buf = vec![0u8; name_len];
        cur.read_exact(&mut name_buf).map_err(|e| e.to_string())?;
        let mut extra_buf = vec![0u8; extra_len];
        cur.read_exact(&mut extra_buf).map_err(|e| e.to_string())?;
        let mut data = vec![0u8; comp_size];
        cur.read_exact(&mut data).map_err(|e| e.to_string())?;

        if crc32fast::hash(&data) != expected_crc {
            return Err("ZIP CRC32 mismatch".into());
        }
        let mtime_unix = parse_ut_extra(&extra_buf);
        out.push(ZipEntrySpec {
            name: String::from_utf8_lossy(&name_buf).into_owned(),
            data,
            mtime_unix,
        });
    }
    Ok(out)
}

fn ut_extra(mtime_unix: Option<i64>) -> Vec<u8> {
    let Some(ts) = mtime_unix else {
        return Vec::new();
    };
    let mut v = Vec::with_capacity(9);
    let _ = v.write_all(&0x5455u16.to_le_bytes());
    let _ = v.write_all(&5u16.to_le_bytes());
    v.push(1);
    let _ = v.write_all(&(ts as i32).to_le_bytes());
    v
}

fn parse_ut_extra(extra: &[u8]) -> Option<i64> {
    let mut i = 0;
    while i + 4 <= extra.len() {
        let id = u16::from_le_bytes([extra[i], extra[i + 1]]);
        let len = u16::from_le_bytes([extra[i + 2], extra[i + 3]]) as usize;
        i += 4;
        if i + len > extra.len() {
            break;
        }
        if id == 0x5455 && len >= 5 && (extra[i] & 1) != 0 {
            return Some(i32::from_le_bytes([extra[i + 1], extra[i + 2], extra[i + 3], extra[i + 4]]) as i64);
        }
        i += len;
    }
    None
}
