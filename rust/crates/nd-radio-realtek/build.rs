// SPDX-License-Identifier: GPL-2.0-only
//! Build script for nd-radio-realtek.
//!
//! The RTL8852BE/CE radio rides devourer's Kestrel HAL. Devourer itself does
//! not hand-port Realtek's baseband (halbb) and RF-calibration (halrf) planes:
//! it compiles the vendor C *verbatim* behind a small C glue
//! (`hal/hal{bb,rf}/g6/kestrel_*_glue.c`) whose only dependency on the host is
//! a table of callbacks (`struct kestrel_halbb_bridge`). We do exactly the same:
//! the ~86k lines of vendor C are compiled here with `cc`, and the bridge
//! callbacks are implemented in Rust (`src/kestrel/halbb.rs`).
//!
//! The 8852B/8852C firmware images are C arrays in devourer
//! (`hal/hal8852{b,c}_fw.c`); they are converted to binary files in OUT_DIR and
//! embedded with `include_bytes!`, so the exe needs no firmware beside it, as
//! the C++ build did.
//!
//! When the devourer checkout is missing (see README), the crate still builds:
//! cfg `nd_kestrel_vendor` is then unset, and the RTL radio reports
//! "bring-up failed: built without devourer's vendor HAL" at run time.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn devourer_dir() -> Option<PathBuf> {
    println!("cargo:rerun-if-env-changed=ND_DEVOURER_DIR");
    if let Ok(dir) = env::var("ND_DEVOURER_DIR") {
        let p = PathBuf::from(dir);
        if p.join("hal/halbb/g6/kestrel_halbb_glue.c").exists() {
            return Some(p);
        }
    }
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let p = manifest.join("../../../third_party/winawdl/upstream/devourer");
    if p.join("hal/halbb/g6/kestrel_halbb_glue.c").exists() {
        return Some(p);
    }
    None
}

fn glob_c(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().map(|x| x == "c").unwrap_or(false) {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

/// Extracts `const u8 NAME[] = { 0x.., ... };` into bytes.
fn extract_array(src: &str, name: &str) -> Option<Vec<u8>> {
    let key = format!("const u8 {}[] = {{", name);
    let start = src.find(&key)? + key.len();
    let end = start + src[start..].find("};")?;
    let mut out = Vec::new();
    for tok in src[start..end].split(',') {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        let v = if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
            u8::from_str_radix(h, 16).ok()?
        } else {
            t.parse::<u8>().ok()?
        };
        out.push(v);
    }
    Some(out)
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-check-cfg=cfg(nd_kestrel_vendor)");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let Some(dev) = devourer_dir() else {
        println!(
            "cargo:warning=devourer checkout not found (third_party/winawdl/upstream/devourer); \
             nekodrop-radio-rtl is built without the Kestrel vendor HAL and firmware"
        );
        for n in ["fw_8852b_u2.bin", "fw_8852b_u3.bin", "fw_8852c_u1.bin", "fw_8852c_u2.bin"] {
            fs::write(out.join(n), []).unwrap();
        }
        return;
    };

    // Firmware blobs.
    let fws = [
        ("hal/hal8852b_fw.c", "array_8852b_u2_nicce", "fw_8852b_u2.bin"),
        ("hal/hal8852b_fw.c", "array_8852b_u3_nicce", "fw_8852b_u3.bin"),
        ("hal/hal8852c_fw.c", "array_8852c_u1_nic", "fw_8852c_u1.bin"),
        ("hal/hal8852c_fw.c", "array_8852c_u2_nic", "fw_8852c_u2.bin"),
    ];
    let mut cache: std::collections::HashMap<&str, String> = Default::default();
    for (file, name, bin) in fws {
        let path = dev.join(file);
        println!("cargo:rerun-if-changed={}", path.display());
        let text = cache
            .entry(file)
            .or_insert_with(|| fs::read_to_string(&path).unwrap_or_default());
        let bytes = extract_array(text, name).unwrap_or_default();
        if bytes.is_empty() {
            println!("cargo:warning=firmware array {name} not found in {}", path.display());
        }
        fs::write(out.join(bin), bytes).unwrap();
    }

    let target_env_msvc = env::var("CARGO_CFG_TARGET_ENV").map(|e| e == "msvc").unwrap_or(false);
    let vendor_flags = |b: &mut cc::Build| {
        b.warnings(false);
        if target_env_msvc {
            b.flag("/W0").flag("/Gy");
        } else {
            b.flag("-w").flag("-ffunction-sections").flag("-fdata-sections").flag("-std=gnu11");
        }
        b.define("PLATFOM_IS_LITTLE_ENDIAN", "1");
        b.define("CONFIG_RTL8852B", "1");
        b.define("CONFIG_RTL8852C", "1");
        b.opt_level(2);
    };

    // halbb plane.
    let hal = dev.join("hal");
    let mut bb = cc::Build::new();
    vendor_flags(&mut bb);
    bb.define("BB_8852B_SUPPORT", "1").define("BB_8852C_SUPPORT", "1");
    for inc in [
        "halbb",
        "halbb/g6",
        "halbb/g6/vendor",
        "halbb/g6/vendor/halbb_8852b",
        "halbb/g6/vendor/halbb_8852c",
    ] {
        bb.include(hal.join(inc));
    }
    let mut bb_files = glob_c(&hal.join("halbb/g6/vendor"));
    bb_files.extend(glob_c(&hal.join("halbb/g6/vendor/halbb_8852b")));
    bb_files.extend(glob_c(&hal.join("halbb/g6/vendor/halbb_8852c")));
    bb_files.push(hal.join("halbb/g6/kestrel_halbb_glue.c"));
    bb_files.push(hal.join("halbb/g6/kestrel_halbb_helpers.c"));
    bb.files(&bb_files);
    bb.compile("kestrel_halbb");

    // halrf plane.
    let mut rf = cc::Build::new();
    vendor_flags(&mut rf);
    rf.define("RF_8852B_SUPPORT", "1")
        .define("RF_8852C_SUPPORT", "1")
        .define("KESTREL_HALRF_PRESENT", "1");
    for inc in [
        "halrf",
        "halbb",
        "halbb/g6",
        "halrf/g6/vendor",
        "halrf/g6/vendor/halrf_8852b",
        "halrf/g6/vendor/halrf_8852c",
        "halbb/g6/vendor",
        "halbb/g6/vendor/halbb_8852b",
        "halbb/g6/vendor/halbb_8852c",
    ] {
        rf.include(hal.join(inc));
    }
    let mut rf_files = glob_c(&hal.join("halrf/g6/vendor"));
    rf_files.extend(glob_c(&hal.join("halrf/g6/vendor/halrf_8852b")));
    rf_files.extend(glob_c(&hal.join("halrf/g6/vendor/halrf_8852c")));
    rf_files.push(hal.join("halrf/g6/kestrel_halrf_glue.c"));
    rf_files.push(hal.join("halrf/g6/kestrel_halrf_helpers.c"));
    rf.files(&rf_files);
    rf.compile("kestrel_halrf");

    println!("cargo:rustc-cfg=nd_kestrel_vendor");
}
