// SPDX-License-Identifier: GPL-2.0-only
//! Lock-free SPSC shared-memory ring buffer for high-frequency IPC telemetry
//! and zero-copy frame passing between `nekod` and local session processes.

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};

const MAGIC: u32 = 0x4E44_5247; // "NDRG"
const VERSION: u32 = 1;
const SKIP_MARKER: u32 = u32::MAX;
const HEADER_SIZE: usize = 128;

#[repr(C)]
struct RingHeader {
    magic: u32,
    version: u32,
    capacity: u32,
    _pad0: u32,
    head: AtomicU64,
    _pad1: [u8; 40],
    tail: AtomicU64,
    _pad2: [u8; 56],
}

const _: () = assert!(std::mem::size_of::<RingHeader>() == HEADER_SIZE);

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

pub struct ShmRing {
    ptr: *mut u8,
    capacity: usize,
    #[cfg(windows)]
    handle: windows::Win32::Foundation::HANDLE,
    #[cfg(not(windows))]
    _backing: Vec<u8>,
}

unsafe impl Send for ShmRing {}
unsafe impl Sync for ShmRing {}

impl ShmRing {
    #[cfg(windows)]
    pub fn create(name: &str, capacity: usize) -> io::Result<Self> {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows::Win32::System::Memory::{
            CreateFileMappingW, MapViewOfFile, FILE_MAP_ALL_ACCESS, PAGE_READWRITE,
        };

        let cap = capacity.next_power_of_two().max(4096);
        let total = HEADER_SIZE + cap;
        let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        let handle = unsafe {
            CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                None,
                PAGE_READWRITE,
                (total >> 32) as u32,
                total as u32,
                PCWSTR(wide.as_ptr()),
            )
        }
        .map_err(|e| io::Error::from_raw_os_error(e.code().0 & 0xFFFF))?;

        let view = unsafe { MapViewOfFile(handle, FILE_MAP_ALL_ACCESS, 0, 0, total) };
        if view.Value.is_null() {
            let err = io::Error::last_os_error();
            unsafe {
                let _ = CloseHandle(handle);
            }
            return Err(err);
        }

        let ptr = view.Value as *mut u8;
        unsafe {
            let hdr = &mut *(ptr as *mut RingHeader);
            hdr.magic = MAGIC;
            hdr.version = VERSION;
            hdr.capacity = cap as u32;
            hdr.head = AtomicU64::new(0);
            hdr.tail = AtomicU64::new(0);
        }
        Ok(ShmRing {
            ptr,
            capacity: cap,
            handle,
        })
    }

    #[cfg(windows)]
    pub fn open(name: &str) -> io::Result<Self> {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Memory::{MapViewOfFile, OpenFileMappingW, FILE_MAP_ALL_ACCESS};

        let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        let handle = unsafe { OpenFileMappingW(FILE_MAP_ALL_ACCESS.0, false, PCWSTR(wide.as_ptr())) }
            .map_err(|e| io::Error::from_raw_os_error(e.code().0 & 0xFFFF))?;

        let hdr_view = unsafe { MapViewOfFile(handle, FILE_MAP_ALL_ACCESS, 0, 0, HEADER_SIZE) };
        if hdr_view.Value.is_null() {
            let err = io::Error::last_os_error();
            unsafe {
                let _ = CloseHandle(handle);
            }
            return Err(err);
        }
        let (magic, version, cap) = unsafe {
            let hdr = &*(hdr_view.Value as *const RingHeader);
            (hdr.magic, hdr.version, hdr.capacity as usize)
        };
        unsafe {
            let _ = windows::Win32::System::Memory::UnmapViewOfFile(hdr_view);
        }
        if magic != MAGIC || version != VERSION || !cap.is_power_of_two() {
            unsafe {
                let _ = CloseHandle(handle);
            }
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid SHM ring header"));
        }
        let full = unsafe { MapViewOfFile(handle, FILE_MAP_ALL_ACCESS, 0, 0, HEADER_SIZE + cap) };
        if full.Value.is_null() {
            let err = io::Error::last_os_error();
            unsafe {
                let _ = CloseHandle(handle);
            }
            return Err(err);
        }
        Ok(ShmRing {
            ptr: full.Value as *mut u8,
            capacity: cap,
            handle,
        })
    }

    #[cfg(not(windows))]
    pub fn create(_name: &str, capacity: usize) -> io::Result<Self> {
        let cap = capacity.next_power_of_two().max(4096);
        let mut backing = vec![0u8; HEADER_SIZE + cap];
        let ptr = backing.as_mut_ptr();
        unsafe {
            let hdr = &mut *(ptr as *mut RingHeader);
            hdr.magic = MAGIC;
            hdr.version = VERSION;
            hdr.capacity = cap as u32;
            hdr.head = AtomicU64::new(0);
            hdr.tail = AtomicU64::new(0);
        }
        Ok(ShmRing {
            ptr,
            capacity: cap,
            _backing: backing,
        })
    }

    fn header(&self) -> &RingHeader {
        unsafe { &*(self.ptr as *const RingHeader) }
    }

    fn data_ptr(&self) -> *mut u8 {
        unsafe { self.ptr.add(HEADER_SIZE) }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn push(&self, payload: &[u8]) -> bool {
        let need = 4 + align4(payload.len());
        if payload.is_empty() || payload.len() >= u32::MAX as usize || need > self.capacity {
            return false;
        }
        let hdr = self.header();
        let head = hdr.head.load(Ordering::Acquire);
        let mut tail = hdr.tail.load(Ordering::Relaxed);
        let mut idx = (tail as usize) & (self.capacity - 1);
        let contig = self.capacity - idx;

        if contig < need {
            // Need enough free space for the skip padding to end-of-ring plus the record at offset 0.
            let used = (tail - head) as usize;
            if self.capacity - used < contig + need {
                return false;
            }
            if contig >= 4 {
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        SKIP_MARKER.to_le_bytes().as_ptr(),
                        self.data_ptr().add(idx),
                        4,
                    );
                }
            }
            tail += contig as u64;
            idx = 0;
        } else {
            let used = (tail - head) as usize;
            if self.capacity - used < need {
                return false;
            }
        }

        let len_bytes = (payload.len() as u32).to_le_bytes();
        unsafe {
            std::ptr::copy_nonoverlapping(len_bytes.as_ptr(), self.data_ptr().add(idx), 4);
            std::ptr::copy_nonoverlapping(payload.as_ptr(), self.data_ptr().add(idx + 4), payload.len());
        }
        hdr.tail.store(tail + need as u64, Ordering::Release);
        true
    }

    pub fn pop(&self) -> Option<Vec<u8>> {
        let hdr = self.header();
        let mut head = hdr.head.load(Ordering::Relaxed);
        let tail = hdr.tail.load(Ordering::Acquire);
        loop {
            if head >= tail {
                return None;
            }
            let idx = (head as usize) & (self.capacity - 1);
            let contig = self.capacity - idx;
            if contig < 4 {
                head += contig as u64;
                hdr.head.store(head, Ordering::Release);
                continue;
            }
            let mut len_bytes = [0u8; 4];
            unsafe {
                std::ptr::copy_nonoverlapping(self.data_ptr().add(idx), len_bytes.as_mut_ptr(), 4);
            }
            let len = u32::from_le_bytes(len_bytes);
            if len == SKIP_MARKER {
                head += contig as u64;
                hdr.head.store(head, Ordering::Release);
                continue;
            }
            let len_usize = len as usize;
            let step = 4 + align4(len_usize);
            let mut out = vec![0u8; len_usize];
            unsafe {
                std::ptr::copy_nonoverlapping(self.data_ptr().add(idx + 4), out.as_mut_ptr(), len_usize);
            }
            hdr.head.store(head + step as u64, Ordering::Release);
            return Some(out);
        }
    }
}

#[cfg(windows)]
impl Drop for ShmRing {
    fn drop(&mut self) {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Memory::{UnmapViewOfFile, MEMORY_MAPPED_VIEW_ADDRESS};
        unsafe {
            let _ = UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                Value: self.ptr as *mut std::ffi::c_void,
            });
            let _ = CloseHandle(self.handle);
        }
    }
}
