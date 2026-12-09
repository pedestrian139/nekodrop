// SPDX-License-Identifier: GPL-2.0-only
//! Client for the UMDF `winawdl_regproxy` driver (`driver/regproxy/regproxy_ioctl.h`).

use std::collections::BTreeMap;
use std::sync::Mutex;

pub const REGPROXY_VERSION: u32 = 2;
pub const REGPROXY_MAX_OPS: usize = 4096;
pub const REGPROXY_MAX_CLOSE_OPS: usize = 32;

// CTL_CODE(FILE_DEVICE_UNKNOWN=0x22, fn, METHOD_BUFFERED=0, FILE_ANY_ACCESS=0)
pub const IOCTL_REGPROXY_GET_INFO: u32 = (0x22 << 16) | (0x800 << 2);
pub const IOCTL_REGPROXY_BATCH: u32 = (0x22 << 16) | (0x801 << 2);
pub const IOCTL_REGPROXY_SET_CLOSE_OPS: u32 = (0x22 << 16) | (0x802 << 2);

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegOpKind {
    Read = 0,
    Write = 1,
    SetBits = 2,
    ClearBits = 3,
}

#[repr(C, packed)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RegProxyInfo {
    pub version: u32,
    pub bar_len: u32,
    pub bar_phys: u64,
    pub direct_mapped: u32,
}

#[repr(C, packed)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RegProxyOp {
    pub offset: u32,
    pub value: u32,
    pub width: u8,
    pub kind: u8,
    pub reserved: u16,
}

pub trait RegBus: Send + Sync {
    fn info(&self) -> Result<RegProxyInfo, String>;
    fn batch(&self, ops: &mut [RegProxyOp]) -> Result<(), String>;
    fn set_close_ops(&self, ops: &[RegProxyOp]) -> Result<(), String>;

    fn read32(&self, offset: u32) -> Result<u32, String> {
        let mut op = [RegProxyOp {
            offset,
            value: 0,
            width: 4,
            kind: RegOpKind::Read as u8,
            reserved: 0,
        }];
        self.batch(&mut op)?;
        Ok(op[0].value)
    }

    fn write32(&self, offset: u32, value: u32) -> Result<(), String> {
        let mut op = [RegProxyOp {
            offset,
            value,
            width: 4,
            kind: RegOpKind::Write as u8,
            reserved: 0,
        }];
        self.batch(&mut op)
    }
}

/// Deterministic in-memory BAR register space for hardware-free unit testing.
pub struct MockRegBus {
    info: RegProxyInfo,
    regs: Mutex<BTreeMap<u32, u32>>,
    close_ops: Mutex<Vec<RegProxyOp>>,
}

impl MockRegBus {
    pub fn new(bar_len: u32) -> Self {
        Self {
            info: RegProxyInfo {
                version: REGPROXY_VERSION,
                bar_len,
                bar_phys: 0xF000_0000,
                direct_mapped: 1,
            },
            regs: Mutex::new(BTreeMap::new()),
            close_ops: Mutex::new(Vec::new()),
        }
    }

    pub fn preset(&self, offset: u32, value: u32) {
        self.regs.lock().unwrap().insert(offset, value);
    }

    pub fn close_ops_len(&self) -> usize {
        self.close_ops.lock().unwrap().len()
    }
}

impl RegBus for MockRegBus {
    fn info(&self) -> Result<RegProxyInfo, String> {
        Ok(self.info)
    }

    fn batch(&self, ops: &mut [RegProxyOp]) -> Result<(), String> {
        if ops.len() > REGPROXY_MAX_OPS {
            return Err("too many regproxy ops".into());
        }
        let mut map = self.regs.lock().unwrap();
        for op in ops.iter_mut() {
            let off = op.offset;
            if off >= self.info.bar_len {
                return Err(format!("offset {off:#x} out of BAR"));
            }
            match op.kind {
                0 => op.value = *map.get(&off).unwrap_or(&0),
                1 => {
                    map.insert(off, op.value);
                }
                2 => {
                    let v = *map.get(&off).unwrap_or(&0) | op.value;
                    map.insert(off, v);
                    op.value = v;
                }
                3 => {
                    let v = *map.get(&off).unwrap_or(&0) & !op.value;
                    map.insert(off, v);
                    op.value = v;
                }
                other => return Err(format!("unknown regproxy op {other}")),
            }
        }
        Ok(())
    }

    fn set_close_ops(&self, ops: &[RegProxyOp]) -> Result<(), String> {
        if ops.len() > REGPROXY_MAX_CLOSE_OPS {
            return Err("too many close ops".into());
        }
        *self.close_ops.lock().unwrap() = ops.to_vec();
        Ok(())
    }
}
