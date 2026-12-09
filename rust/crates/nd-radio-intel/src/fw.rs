// SPDX-License-Identifier: GPL-2.0-only
//! Intel `iwlwifi` TLV `.ucode` firmware image parser (`iwxradio/src/fw.cpp` parity).

pub const IWX_TLV_UCODE_MAGIC: u32 = 0x0a4c5749; // "IWL\n"
pub const IWX_UCODE_TLV_SEC_RT: u32 = 19;
pub const IWX_UCODE_TLV_API_CHANGES_SET: u32 = 29;
pub const IWX_UCODE_TLV_ENABLED_CAPABILITIES: u32 = 30;
pub const IWX_UCODE_TLV_PNVM_DATA: u32 = 74;

#[derive(Clone, Debug)]
pub struct FwSection {
    pub devoff: u32,
    pub len: usize,
    pub offset_in_file: usize,
}

#[derive(Clone, Debug)]
pub struct ParsedIwlFirmware {
    pub major: u32,
    pub minor: u32,
    pub api: u32,
    pub sections: Vec<FwSection>,
    pub has_pnvm: bool,
    pub ucode_api_bits: Vec<u32>,
    pub capa_bits: Vec<u32>,
}

impl ParsedIwlFirmware {
    pub fn parse(raw: &[u8]) -> Result<Self, String> {
        // Header: zero(u32), magic(u32), human_readable[64], ver(u32), build(u32), data...
        if raw.len() < 80 {
            return Err("iwlwifi firmware file too short".into());
        }
        let zero = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        let magic = u32::from_le_bytes(raw[4..8].try_into().unwrap());
        if zero != 0 || magic != IWX_TLV_UCODE_MAGIC {
            return Err(format!("invalid iwlwifi TLV magic {magic:#010x}"));
        }
        let ver = u32::from_le_bytes(raw[72..76].try_into().unwrap());
        let major = (ver >> 24) & 0xff;
        let minor = (ver >> 16) & 0xff;
        let api = ver & 0xff;

        let mut sections = Vec::new();
        let mut has_pnvm = false;
        let mut ucode_api_bits = Vec::new();
        let mut capa_bits = Vec::new();

        let mut off = 80usize;
        while off + 8 <= raw.len() {
            let tlv_type = u32::from_le_bytes(raw[off..off + 4].try_into().unwrap());
            let tlv_len = u32::from_le_bytes(raw[off + 4..off + 8].try_into().unwrap()) as usize;
            off += 8;
            if off + tlv_len > raw.len() {
                return Err(format!("firmware truncated in TLV {tlv_type}"));
            }
            let val = &raw[off..off + tlv_len];
            match tlv_type {
                IWX_UCODE_TLV_SEC_RT if val.len() >= 4 => {
                    let devoff = u32::from_le_bytes(val[0..4].try_into().unwrap());
                    sections.push(FwSection {
                        devoff,
                        len: val.len() - 4,
                        offset_in_file: off + 4,
                    });
                }
                IWX_UCODE_TLV_API_CHANGES_SET if val.len() >= 8 => {
                    let bit = u32::from_le_bytes(val[4..8].try_into().unwrap());
                    ucode_api_bits.push(bit);
                }
                IWX_UCODE_TLV_ENABLED_CAPABILITIES if val.len() >= 8 => {
                    let bit = u32::from_le_bytes(val[4..8].try_into().unwrap());
                    capa_bits.push(bit);
                }
                IWX_UCODE_TLV_PNVM_DATA => {
                    has_pnvm = !val.is_empty();
                }
                _ => {}
            }
            // iwlwifi TLVs are 4-byte aligned
            let aligned = (tlv_len + 3) & !3;
            off += aligned.min(raw.len() - off);
        }

        Ok(Self {
            major,
            minor,
            api,
            sections,
            has_pnvm,
            ucode_api_bits,
            capa_bits,
        })
    }
}
