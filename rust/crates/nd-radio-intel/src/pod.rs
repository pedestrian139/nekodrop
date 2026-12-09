// SPDX-License-Identifier: GPL-2.0-only
//! Plain-old-data helpers: the firmware structs of reg.rs are #[repr(C, packed)]
//! and travel as bytes, as the C++ memcpy'd them.

/// # Safety
/// Implementors must be `#[repr(C)]`/`#[repr(C, packed)]` types made only of
/// integers and arrays/structs of them, valid for every bit pattern.
pub unsafe trait Pod: Copy + 'static {
    fn zeroed() -> Self {
        unsafe { core::mem::zeroed() }
    }
    fn as_bytes(&self) -> &[u8] {
        unsafe { core::slice::from_raw_parts(self as *const Self as *const u8, core::mem::size_of::<Self>()) }
    }
    fn as_bytes_mut(&mut self) -> &mut [u8] {
        unsafe { core::slice::from_raw_parts_mut(self as *mut Self as *mut u8, core::mem::size_of::<Self>()) }
    }
    /// Reads one value from the start of `b` (zero-filled if `b` is short, as a
    /// memcpy of what is there into a zeroed struct).
    fn read_from(b: &[u8]) -> Self {
        let mut v = Self::zeroed();
        let n = b.len().min(core::mem::size_of::<Self>());
        v.as_bytes_mut()[..n].copy_from_slice(&b[..n]);
        v
    }
    fn size() -> usize {
        core::mem::size_of::<Self>()
    }
}

unsafe impl Pod for u8 {}
unsafe impl Pod for u16 {}
unsafe impl Pod for u32 {}
unsafe impl Pod for u64 {}
unsafe impl<T: Pod, const N: usize> Pod for [T; N] {}

#[inline]
pub fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
#[inline]
pub fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}
#[inline]
pub fn le64(b: &[u8], at: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(a)
}
#[inline]
pub fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
#[inline]
pub fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
#[inline]
pub fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

/// BSD find-last-set: 1-based index of the highest set bit, 0 for none.
#[inline]
pub fn fls(x: u64) -> i32 {
    64 - x.leading_zeros() as i32
}
#[inline]
pub fn setbit_u8(a: &mut [u8], i: usize) {
    a[i / 8] |= 1 << (i % 8);
}
#[inline]
pub fn isset_u8(a: &[u8], i: usize) -> bool {
    (a[i / 8] >> (i % 8)) & 1 != 0
}
#[inline]
pub fn roundup(x: usize, y: usize) -> usize {
    x.div_ceil(y) * y
}
