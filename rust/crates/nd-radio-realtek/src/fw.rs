// SPDX-License-Identifier: GPL-2.0-only
//! Realtek `rtw89` MFW/firmware parser (`rtw89radio/src/rtw89_fw.h`) & embedded Kestrel FW accessors.

pub const MFW_SIGNATURE: u8 = 0xff;
pub const MFW_HEADER_SIZE: usize = 16;
pub const FW_ELEMENT_HEADER_SIZE: usize = 32;

pub const FW_8852B_U2: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fw_8852b_u2.bin"));
pub const FW_8852B_U3: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fw_8852b_u3.bin"));
pub const FW_8852C_U1: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fw_8852c_u1.bin"));
pub const FW_8852C_U2: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fw_8852c_u2.bin"));

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MfwEntry {
    pub cv: u8,
    pub fw_type: u8,
    pub mp: u8,
    pub offset: u32,
    pub size: u32,
}

pub fn parse_rtw89_mfw(data: &[u8]) -> Result<Vec<MfwEntry>, String> {
    if data.len() < MFW_HEADER_SIZE {
        return Err("rtw89 MFW header too short".into());
    }
    if data[0] != MFW_SIGNATURE {
        return Err(format!("bad MFW signature {:#04x}", data[0]));
    }
    let count = data[1] as usize;
    let needed = MFW_HEADER_SIZE + count * 16;
    if count == 0 || needed > data.len() {
        return Err("invalid MFW entry table size".into());
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let e = &data[MFW_HEADER_SIZE + i * 16..];
        let offset = u32::from_le_bytes(e[8..12].try_into().unwrap());
        let size = u32::from_le_bytes(e[12..16].try_into().unwrap());
        if (offset as usize).saturating_add(size as usize) > data.len() {
            return Err("MFW entry points past end of image".into());
        }
        out.push(MfwEntry {
            cv: e[0],
            fw_type: e[1],
            mp: e[2],
            offset,
            size,
        });
    }
    Ok(out)
}

pub fn firmware_halt_reason(report: u32) -> &'static str {
    match report >> 28 {
        1 => {
            if (report & 0x0fff_ffff) == 0x2010 {
                "RXI300 / HCI address hole"
            } else {
                "RXI300"
            }
        }
        2 => "WCPU CPU exception",
        3 => "WCPU assertion",
        _ => "SER",
    }
}
