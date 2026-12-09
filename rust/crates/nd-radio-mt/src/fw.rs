// SPDX-License-Identifier: GPL-2.0-only
//! Connac2 / Connac3 ROM patch header (`mtkradio/src/mtk_patch.h`) & WFDMA TXD/RXD framing.

pub const MTK_PATCH_HEADER_SIZE: usize = 96;
pub const MTK_PATCH_DESCRIPTOR_SIZE: usize = 64;
pub const REG_HIF_REMAP_L1: u32 = 0xfe24c;
pub const REG_CONN_ON_LPCTL: u32 = 0x7c06_0010;
pub const REG_HW_CHIP_ID: u32 = 0x7001_0200;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PatchRegion {
    pub offset: u32,
    pub size: u32,
    pub address: u32,
    pub length: u32,
    pub key: u32,
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

pub fn parse_mt_patch(data: &[u8]) -> Result<Vec<PatchRegion>, String> {
    if data.len() < MTK_PATCH_HEADER_SIZE {
        return Err("patch header too short".into());
    }
    let count = be32(&data[44..48]) as usize;
    if count == 0 || count > (data.len() - MTK_PATCH_HEADER_SIZE) / MTK_PATCH_DESCRIPTOR_SIZE {
        return Err("invalid patch descriptor count".into());
    }
    let payload_start = MTK_PATCH_HEADER_SIZE + count * MTK_PATCH_DESCRIPTOR_SIZE;
    let mut regions = Vec::with_capacity(count);
    for i in 0..count {
        let d = &data[MTK_PATCH_HEADER_SIZE + i * MTK_PATCH_DESCRIPTOR_SIZE..];
        if (be32(&d[0..4]) & 0xffff) != 2 {
            return Err("unsupported patch section type".into());
        }
        let region = PatchRegion {
            offset: be32(&d[4..8]),
            size: be32(&d[8..12]),
            address: be32(&d[12..16]),
            length: be32(&d[16..20]),
            key: be32(&d[20..24]),
        };
        let off = region.offset as usize;
        let sz = region.size as usize;
        if off < payload_start || off > data.len() || sz > data.len() - off || region.length == 0 || region.length > region.size {
            return Err("invalid patch region bounds".into());
        }
        regions.push(region);
    }
    Ok(regions)
}

/// Connac2 WFDMA ring descriptor (4 x u32 little-endian: sdp0, info, sdp1, ctrl).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WfdmaDesc {
    pub sdp0: u32,
    pub info: u32,
    pub sdp1: u32,
    pub ctrl: u32,
}

impl WfdmaDesc {
    pub fn tx(dma_addr: u64, len: u16, last: bool) -> Self {
        let sdl0 = ((len as u32) & 0x3fff) << 16;
        let ls0 = if last { 1u32 << 30 } else { 0 };
        Self {
            sdp0: dma_addr as u32,
            info: sdl0 | ls0,
            sdp1: 0,
            ctrl: ((dma_addr >> 32) as u32) & 0xf,
        }
    }

    pub fn length(&self) -> u16 {
        ((self.info >> 16) & 0x3fff) as u16
    }

    pub fn is_done(&self) -> bool {
        (self.info & (1u32 << 31)) != 0
    }
}
