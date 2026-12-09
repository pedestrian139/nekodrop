// SPDX-License-Identifier: GPL-2.0-only
//! Self-extracting zstd archive format (`NDTURBO3` 48-byte footer + SHA-256 verification).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const MAGIC: &[u8; 8] = b"NDTURBO3";
pub const FOOTER_LEN: usize = 48; // 8 magic + 8 payload_len + 32 sha256

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ArchivedFile {
    pub rel_path: String,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ArchiveBundle {
    pub version: String,
    pub files: Vec<ArchivedFile>,
}

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<ArchivedFile>) -> Result<(), String> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|e| e.to_string())?
        .filter_map(|e| e.ok())
        .collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let p = entry.path();
        if p.is_dir() {
            collect_files(root, &p, out)?;
        } else if p.is_file() {
            let rel = p
                .strip_prefix(root)
                .map_err(|e| e.to_string())?
                .to_string_lossy()
                .replace('\\', "/");
            let bytes = fs::read(&p).map_err(|e| e.to_string())?;
            out.push(ArchivedFile {
                rel_path: rel,
                bytes,
            });
        }
    }
    Ok(())
}

pub fn pack_self_extracting(
    stub_exe: &Path,
    source_dir: &Path,
    out_exe: &Path,
    version: &str,
    zstd_level: i32,
) -> Result<(usize, u64, u64), String> {
    let stub = fs::read(stub_exe).map_err(|e| format!("read stub: {e}"))?;
    let mut files = Vec::new();
    collect_files(source_dir, source_dir, &mut files)?;
    if files.is_empty() {
        return Err(format!("no files found in {}", source_dir.display()));
    }

    let raw_total: u64 = files.iter().map(|f| f.bytes.len() as u64).sum();
    let bundle = ArchiveBundle {
        version: version.to_string(),
        files,
    };
    let encoded = postcard::to_allocvec(&bundle).map_err(|e| e.to_string())?;
    let compressed = zstd::bulk::compress(&encoded, zstd_level)
        .map_err(|e| format!("zstd compress: {e}"))?;
    let digest = Sha256::digest(&compressed);

    if let Some(parent) = out_exe.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let mut out = File::create(out_exe).map_err(|e| format!("create setup exe: {e}"))?;
    out.write_all(&stub).map_err(|e| e.to_string())?;
    out.write_all(&compressed).map_err(|e| e.to_string())?;
    out.write_all(MAGIC).map_err(|e| e.to_string())?;
    out.write_all(&(compressed.len() as u64).to_le_bytes())
        .map_err(|e| e.to_string())?;
    out.write_all(&digest).map_err(|e| e.to_string())?;
    out.flush().map_err(|e| e.to_string())?;

    Ok((bundle.files.len(), raw_total, compressed.len() as u64))
}

pub fn read_embedded_archive(exe_path: &Path) -> Result<Option<ArchiveBundle>, String> {
    let mut f = File::open(exe_path).map_err(|e| e.to_string())?;
    let file_len = f.metadata().map_err(|e| e.to_string())?.len();
    if file_len < FOOTER_LEN as u64 {
        return Ok(None);
    }
    f.seek(SeekFrom::End(-(FOOTER_LEN as i64)))
        .map_err(|e| e.to_string())?;
    let mut footer = [0u8; FOOTER_LEN];
    f.read_exact(&mut footer).map_err(|e| e.to_string())?;
    if &footer[..8] != MAGIC {
        return Ok(None);
    }
    let payload_len = u64::from_le_bytes(footer[8..16].try_into().unwrap());
    if payload_len + FOOTER_LEN as u64 > file_len {
        return Err("corrupt installer footer length".into());
    }
    let expected_sha = &footer[16..48];
    f.seek(SeekFrom::End(-(FOOTER_LEN as i64) - payload_len as i64))
        .map_err(|e| e.to_string())?;
    let mut compressed = vec![0u8; payload_len as usize];
    f.read_exact(&mut compressed).map_err(|e| e.to_string())?;

    let actual = Sha256::digest(&compressed);
    if actual.as_slice() != expected_sha {
        return Err("installer payload SHA-256 verification failed".into());
    }
    let raw = zstd::stream::decode_all(compressed.as_slice())
        .map_err(|e| format!("zstd decompress: {e}"))?;
    let bundle: ArchiveBundle = postcard::from_bytes(&raw).map_err(|e| e.to_string())?;
    Ok(Some(bundle))
}

pub fn extract_bundle(bundle: &ArchiveBundle, dest_dir: &Path) -> Result<Vec<PathBuf>, String> {
    fs::create_dir_all(dest_dir).map_err(|e| e.to_string())?;
    let mut written = Vec::with_capacity(bundle.files.len());
    for file in &bundle.files {
        if file.rel_path.contains("..") || Path::new(&file.rel_path).is_absolute() {
            return Err(format!("refusing unsafe archive path {}", file.rel_path));
        }
        let target = dest_dir.join(&file.rel_path);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let tmp = target.with_extension("tmp");
        fs::write(&tmp, &file.bytes).map_err(|e| e.to_string())?;
        fs::rename(&tmp, &target).map_err(|e| e.to_string())?;
        written.push(target);
    }
    Ok(written)
}
