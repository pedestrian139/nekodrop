// SPDX-License-Identifier: GPL-2.0-only
//! `nekoinstall.exe`: single-file self-extracting zstd setup, Legacy -> Turbo in-place upgrader, and uninstaller.

use nekoinstall::archive::{extract_bundle, read_embedded_archive};
use nekoinstall::upgrade::{apply_upgrade_transaction, run_upgrade_selftest, LEGACY_BLOAT_DIRS, LEGACY_BLOAT_FILES, SERVICE_NAME, UNINSTALL_GUID_KEY};
use std::path::PathBuf;
use std::process::Command;

fn parse_dir_arg(args: &[String]) -> Option<PathBuf> {
    let pos = args.iter().position(|a| a == "--dir")?;
    args.get(pos + 1).map(PathBuf::from)
}

fn default_target_dir() -> PathBuf {
    std::env::var_os("ProgramFiles")
        .map(|p| PathBuf::from(p).join("nekodrop"))
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files\nekodrop"))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--upgrade-selftest" || a == "--selftest") {
        match run_upgrade_selftest() {
            Ok(msg) => {
                println!("{msg}");
                return;
            }
            Err(e) => {
                eprintln!("FAIL: {e}");
                std::process::exit(1);
            }
        }
    }

    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "nekoinstall (NekoDrop Turbo Installer)\n  --install (default)\n  --uninstall\n  --silent\n  --dir <path>\n  --dry-run\n  --upgrade-selftest"
        );
        return;
    }

    let target = parse_dir_arg(&args).unwrap_or_else(default_target_dir);
    let dry_run = args.iter().any(|a| a == "--dry-run");
    let uninstall = args.iter().any(|a| a == "--uninstall");

    let exe = std::env::current_exe().expect("current_exe");
    if uninstall {
        if dry_run {
            println!(
                "dry-run uninstall: target={}, service={SERVICE_NAME}, key=HKLM\\{UNINSTALL_GUID_KEY}",
                target.display()
            );
            return;
        }
        let nekod = target.join("nekod.exe");
        if nekod.exists() {
            let _ = Command::new(&nekod).arg("--give-back").status();
        }
        let _ = Command::new("sc.exe").args(["stop", SERVICE_NAME]).status();
        let _ = Command::new("sc.exe").args(["delete", SERVICE_NAME]).status();
        println!("nekodrop Turbo uninstall sequence complete; received files left intact.");
        return;
    }

    let bundle = match read_embedded_archive(&exe) {
        Ok(Some(b)) => b,
        Ok(None) => {
            if dry_run {
                println!("dry-run stub check ok (no embedded payload attached yet); target={}", target.display());
                return;
            }
            eprintln!("No embedded archive payload found; pack with nekoinstall-pack.exe first.");
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("Installer payload error: {e}");
            std::process::exit(1);
        }
    };

    if dry_run {
        println!(
            "dry-run install/upgrade: version={}, files={}, target={}, legacy_prune_dirs={:?}, legacy_prune_files={:?}",
            bundle.version,
            bundle.files.len(),
            target.display(),
            LEGACY_BLOAT_DIRS,
            LEGACY_BLOAT_FILES
        );
        return;
    }

    let prog_data = std::env::var_os("ProgramData")
        .map(|p| PathBuf::from(p).join("nekodrop"))
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData\nekodrop"));
    let local_app = std::env::var_os("LOCALAPPDATA")
        .map(|p| PathBuf::from(p).join("nekodrop"))
        .unwrap_or_else(|| PathBuf::from(r"C:\Users\Public\nekodrop"));

    // Preserve disabled state of NekoDropService if restore.ps1 previously disabled it
    let was_disabled = query_service_disabled();

    let _ = Command::new(target.join("nekodrop-flclash-link.exe")).arg("--stop").status();
    let _ = Command::new(target.join("nekodrop.exe")).arg("--unregister").status();
    let _ = Command::new("sc.exe").args(["stop", SERVICE_NAME]).status();

    match apply_upgrade_transaction(&bundle, &target, &prog_data, &local_app, "legacy") {
        Ok(rep) => {
            // Update NekoDropService binary path in-place if service exists, or create it
            let nekod_bin = format!("\"{}\"", target.join("nekod.exe").display());
            let cfg_st = Command::new("sc.exe")
                .args(["config", SERVICE_NAME, &format!("binPath= {nekod_bin}")])
                .status();
            if cfg_st.is_err() || !cfg_st.unwrap().success() {
                let start_type = if was_disabled { "start= disabled" } else { "start= auto" };
                let _ = Command::new("sc.exe")
                    .args(["create", SERVICE_NAME, &format!("binPath= {nekod_bin}"), start_type])
                    .status();
            } else if !was_disabled {
                let _ = Command::new("sc.exe").args(["start", SERVICE_NAME]).status();
            }

            let shell_dll = target.join("nekoshell.dll");
            if shell_dll.exists() {
                let _ = Command::new("regsvr32.exe").args(["/s", &shell_dll.to_string_lossy()]).status();
            }

            #[cfg(windows)]
            update_windows_registration(&target);

            let _ = extract_bundle;
            println!(
                "nekodrop Turbo {} installed ({} files, {} legacy items cleaned, {} themes converted).",
                bundle.version, rep.installed_files, rep.pruned_items.len(), rep.migrated_themes
            );
        }
        Err(e) => {
            eprintln!("Install failed: {e}");
            std::process::exit(1);
        }
    }
}

fn query_service_disabled() -> bool {
    #[cfg(windows)]
    {
        use windows::core::w;
        use windows::Win32::System::Registry::{RegCloseKey, RegGetValueW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RRF_RT_REG_DWORD};
        unsafe {
            let mut hkey = HKEY::default();
            if RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                w!(r"SYSTEM\CurrentControlSet\Services\NekoDropService"),
                0,
                KEY_READ,
                &mut hkey,
            )
            .is_ok()
            {
                let mut val: u32 = 0;
                let mut size: u32 = 4;
                let ok = RegGetValueW(
                    hkey,
                    None,
                    w!("Start"),
                    RRF_RT_REG_DWORD,
                    None,
                    Some(&mut val as *mut u32 as *mut core::ffi::c_void),
                    Some(&mut size),
                )
                .is_ok();
                let _ = RegCloseKey(hkey);
                if ok {
                    return val == 4; // SERVICE_DISABLED
                }
            }
        }
    }
    false
}

#[cfg(windows)]
fn update_windows_registration(target: &std::path::Path) {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        HKEY_LOCAL_MACHINE, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ,
    };

    let write_sz = |root: HKEY, subkey: &str, name: &str, value: &str| unsafe {
        let sk: Vec<u16> = format!("{subkey}\0").encode_utf16().collect();
        let mut h = HKEY::default();
        if RegCreateKeyExW(
            root,
            PCWSTR(sk.as_ptr()),
            0,
            None,
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut h,
            None,
        )
        .is_ok()
        {
            let nm: Vec<u16> = format!("{name}\0").encode_utf16().collect();
            let vl: Vec<u16> = format!("{value}\0").encode_utf16().collect();
            let bytes = std::slice::from_raw_parts(vl.as_ptr() as *const u8, vl.len() * 2);
            let nm_ptr = if name.is_empty() { PCWSTR::null() } else { PCWSTR(nm.as_ptr()) };
            let _ = RegSetValueExW(h, nm_ptr, 0, REG_SZ, Some(bytes));
            let _ = RegCloseKey(h);
        }
    };

    let unins_cmd = format!("\"{}\" --uninstall", target.join("nekoinstall.exe").display());
    write_sz(HKEY_LOCAL_MACHINE, UNINSTALL_GUID_KEY, "DisplayName", "nekodrop");
    write_sz(HKEY_LOCAL_MACHINE, UNINSTALL_GUID_KEY, "DisplayVersion", nd_migrate::TURBO_VERSION);
    write_sz(HKEY_LOCAL_MACHINE, UNINSTALL_GUID_KEY, "UninstallString", &unins_cmd);
    write_sz(HKEY_LOCAL_MACHINE, UNINSTALL_GUID_KEY, "Publisher", "nekodrop project");

    let run_cmd = format!("\"{}\" --background", target.join("nekotray.exe").display());
    write_sz(HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "nekodrop", &run_cmd);
}
