// SPDX-License-Identifier: GPL-2.0-only
//! Optional in-process acceleration. Limits, authentication and disk I/O stay in the engine.
use libdeflater::{CompressionLvl, Compressor};
use pyo3::buffer::{PyBuffer, ReadOnlyCell};
use pyo3::prelude::*;
use pyo3::types::PyBytes;

const BLOCK: usize = 64 * 1024;
#[pyclass(unsendable)]
struct Encoder {
    compressor: Compressor,
    out: Vec<u8>,
    tail: Vec<u8>,
    streak: u8,
    skip: u8,
}

impl Encoder {
    fn emit(&mut self, py: Python<'_>, block: &[u8]) -> PyResult<Py<PyBytes>> {
        // Notice transitions from opaque media to low-alphabet metadata without waiting 2 MiB.
        // A false positive only costs one compression attempt; it never changes decoded bytes.
        let structured = self.skip > 0 && block.len() >= 256 && {
            let mut set = 0u64;
            for start in [0, block.len()/3, 2*block.len()/3, block.len()-32] {
                for &b in &block[start..start+32] { set |= 1u64 << (b & 63); }
            }
            set.count_ones() < 42
        };
        if structured { self.skip = 0; }
        let packed = if self.skip > 0 {
            self.skip -= 1;
            None
        } else {
            // Limiting the output to input size avoids work producing an unusable block.
            let n = self.compressor.zlib_compress(block, &mut self.out[..block.len()]).ok()
                .filter(|&n| n < block.len());
            if n.is_some() { self.streak = 0; } else {
                self.streak = self.streak.saturating_add(1);
                if self.streak >= 4 { self.skip = 32; }
            }
            n
        };
        let (flag, data) = match packed {
            Some(n) => (0, &self.out[..n]),
            None => (1u32 << 31, block),
        };
        Ok(PyBytes::new_with(py, data.len() + 4, |buf| {
            buf[..4].copy_from_slice(&(flag | data.len() as u32).to_be_bytes());
            buf[4..].copy_from_slice(data);
            Ok(())
        })?.unbind())
    }
}

#[pymethods]
impl Encoder {
    #[new]
    fn new() -> Self {
        Self { compressor: Compressor::new(CompressionLvl::new(1).unwrap()),
               out: vec![0; BLOCK], tail: Vec::with_capacity(BLOCK), skip: 0, streak: 0 }
    }
    fn feed(&mut self, py: Python<'_>, mut data: &[u8]) -> PyResult<Vec<Py<PyBytes>>> {
        let mut frames = Vec::new();
        if !self.tail.is_empty() {
            let n = data.len().min(BLOCK - self.tail.len());
            self.tail.extend_from_slice(&data[..n]);
            data = &data[n..];
            if self.tail.len() == BLOCK {
                let mut buf = std::mem::take(&mut self.tail);
                frames.push(self.emit(py, &buf)?);
                buf.clear(); self.tail = buf;
            }
        }
        let mut chunks = data.chunks_exact(BLOCK);
        for block in &mut chunks { frames.push(self.emit(py, block)?); }
        self.tail.extend_from_slice(chunks.remainder());
        Ok(frames)
    }
    fn finish(&mut self, py: Python<'_>) -> PyResult<Vec<Py<PyBytes>>> {
        let tail = std::mem::take(&mut self.tail);
        if tail.is_empty() { Ok(vec![]) } else { Ok(vec![self.emit(py, &tail)?]) }
    }
}

// Scan only complete canonical headers. An unfamiliar field, partial header or format
// returns control at that member's first byte so CPython retains its exact error semantics.
type Cell = ReadOnlyCell<u8>;
fn num(s: &[Cell], base: u64) -> Option<u64> {
    s.iter().try_fold(0u64, |n,c| {
        let d = (c.get() as char).to_digit(base as u32)?;
        Some(n * base + u64::from(d))
    })
}

#[pyfunction]
fn scan_prefix(py: Python<'_>, obj: PyBuffer<u8>) -> (usize,u64,bool) {
    let Some(data) = obj.as_slice(py) else { return (0,0,false) };
    let mut pos = 0;
    while data.len()-pos >= 76 {
        let s = &data[pos..];
        let magic: [u8;6] = std::array::from_fn(|i| s[i].get());
        let (header,align,n,size) = match &magic {
            b"070707" => {
                if num(&s[18..24],8).is_none() {break}
                (76,1,num(&s[59..65],8),num(&s[65..76],8))
            }
            b"070701"|b"070702" if s.len()>=110 => {
                let mut f = [0;13];
                let mut valid = true;
                for (i,item) in f.iter_mut().enumerate() {
                    if let Some(v)=num(&s[6+i*8..14+i*8],16) { *item=v; } else {valid=false;break}
                }
                if !valid {break}
                (110,4,Some(f[11]),Some(f[6]))
            }
            _ => break,
        };
        let (Some(n @ 1..=4096),Some(size))=(n,size) else {break};
        let end = header+n as usize;
        if s.len()<end {break}
        let name=&s[header..end];
        if name.len()>=10 && name[..10].iter().map(Cell::get).eq(b"TRAILER!!!".iter().copied())
            && name[10..].iter().all(|x| x.get()==0) {return (pos+end,0,true)}
        let full=(end as u64).next_multiple_of(align)+size.next_multiple_of(align);
        if full>s.len() as u64 {return (data.len(), full-s.len() as u64,false)}
        pos+=full as usize;
    }
    (pos,0,false)
}

#[pymodule]
fn nekodrop_fast(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Encoder>()?;
    m.add_function(wrap_pyfunction!(scan_prefix, m)?)?;
    Ok(())
}
