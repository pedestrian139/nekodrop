// SPDX-License-Identifier: GPL-2.0-only
//! Packs a staged Turbo directory into a single self-extracting zstd `setup.exe`.

use nekoinstall::archive::pack_self_extracting;
use std::path::PathBuf;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 3 {
        eprintln!("usage: nekoinstall-pack <stub.exe> <dist-dir> <out-setup.exe> [zstd-level]");
        std::process::exit(2);
    }
    let stub = PathBuf::from(&args[0]);
    let dist = PathBuf::from(&args[1]);
    let out = PathBuf::from(&args[2]);
    let level: i32 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(19);

    match pack_self_extracting(&stub, &dist, &out, nd_migrate::TURBO_VERSION, level) {
        Ok((n, raw, comp)) => {
            println!(
                "packed {n} files into {} (raw={} bytes, zstd-{}={} bytes)",
                out.display(),
                raw,
                level,
                comp
            );
        }
        Err(e) => {
            eprintln!("pack error: {e}");
            std::process::exit(1);
        }
    }
}
