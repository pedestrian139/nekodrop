// SPDX-License-Identifier: GPL-2.0-only
#![no_std]
// IEEE CRC-32 used by the Intel AWDL receive path, compiled as a single COFF object.
const fn tables() -> [[u32;256];8] {
    let mut t=[[0;256];8];let mut i=0;
    while i<256 {let mut c=i as u32;let mut j=0;while j<8 {c=(c>>1) ^ (0xedb88320 & 0u32.wrapping_sub(c&1));j+=1}t[0][i]=c;i+=1}
    let mut k=1;while k<8{let mut i=0;while i<256{let c=t[k-1][i];t[k][i]=(c>>8)^t[0][(c as u8) as usize];i+=1}k+=1}t
}
static T:[[u32;256];8]=tables();
/// Caller owns n readable bytes for this call (null permitted only for empty input).
#[no_mangle]
pub unsafe extern "C" fn nekodrop_crc32_ieee(p:*const u8,n:usize)->u32{
    if n==0{return 0} let bytes=unsafe{core::slice::from_raw_parts(p,n)};
    let mut c=u32::MAX;let mut it=bytes.chunks_exact(8);
    for q in &mut it {c^=u32::from_le_bytes([q[0],q[1],q[2],q[3]]);
        c=T[7][c as u8 as usize]^T[6][(c>>8) as u8 as usize]^T[5][(c>>16) as u8 as usize]^T[4][(c>>24) as usize]^T[3][q[4] as usize]^T[2][q[5] as usize]^T[1][q[6] as usize]^T[0][q[7] as usize];}
    for &b in it.remainder(){c=(c>>8)^T[0][(c as u8^b) as usize]} !c
}
