// SPDX-License-Identifier: GPL-2.0-only
//! Safe Legacy v1/v2 -> Turbo v3 in-place upgrade, bloat pruning, and sandboxed `--upgrade-selftest`.

use crate::archive::{extract_bundle, ArchiveBundle};
use std::fs;
use std::path::Path;

pub const UNINSTALL_GUID_KEY: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{6C1F2E7A-4B8E-4E57-9C61-5E2B1D0A9F31}_is1";
pub const SERVICE_NAME: &str = "NekoDropService";

/// Exact allowlist of legacy v1/v2 runtime bloat files/directories that Turbo replaces.
/// Everything outside this allowlist (e.g., user files or driver certificates) is untouched.
pub const LEGACY_BLOAT_DIRS: &[&str] = &["python", "airdrop", "huaweishare", "quickshare", "locales"];
pub const LEGACY_BLOAT_FILES: &[&str] = &[
    "quickshare-bridge.py",
    "NekoDropService.exe",
    "NekoDrop.dll",
    "NekoDropService.dll",
    "wintun.dll",
    "unins000.exe",
    "unins000.dat",
    "modules.json",
    "nekodrop-shell.dll",
];

fn is_reparse_point(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if let Ok(m) = fs::symlink_metadata(path) {
            return (m.file_attributes() & 0x0400) != 0; // FILE_ATTRIBUTE_REPARSE_POINT
        }
        false
    }
    #[cfg(not(windows))]
    {
        fs::symlink_metadata(path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
    }
}

fn is_legacy_dotnet_dll(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    low.ends_with(".dll")
        && (low.starts_with("system.")
            || low.starts_with("microsoft.")
            || low.starts_with("presentation")
            || low == "windowsbase.dll"
            || low == "kcpsharp.dll"
            || low == "google.protobuf.dll")
}

/// Safely removes only allowlisted legacy Python/.NET/Inno bloat without following reparse points.
pub fn prune_legacy_bloat(target_dir: &Path) -> Result<Vec<String>, String> {
    let mut removed = Vec::new();
    if !target_dir.exists() || is_reparse_point(target_dir) {
        return Ok(removed);
    }

    for dir_name in LEGACY_BLOAT_DIRS {
        let p = target_dir.join(dir_name);
        if p.exists() && !is_reparse_point(&p) && p.is_dir() {
            fs::remove_dir_all(&p).map_err(|e| format!("remove {}: {e}", p.display()))?;
            removed.push(dir_name.to_string());
        }
    }

    let rd = fs::read_dir(target_dir).map_err(|e| e.to_string())?;
    for entry in rd.flatten() {
        let p = entry.path();
        if is_reparse_point(&p) || !p.is_file() {
            continue;
        }
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if LEGACY_BLOAT_FILES.iter().any(|x| x.eq_ignore_ascii_case(&name))
            || is_legacy_dotnet_dll(&name)
        {
            fs::remove_file(&p).map_err(|e| format!("remove {}: {e}", p.display()))?;
            removed.push(name);
        }
    }
    Ok(removed)
}

#[derive(Clone, Debug)]
pub struct UpgradeReport {
    pub migrated_machine: bool,
    pub migrated_user: bool,
    pub migrated_themes: usize,
    pub pruned_items: Vec<String>,
    pub installed_files: usize,
}

/// Runs the in-place state + binary + theme upgrade against any root paths (used both live & in `--upgrade-selftest`).
pub fn apply_upgrade_transaction(
    bundle: &ArchiveBundle,
    install_dir: &Path,
    program_data_nekodrop: &Path,
    local_app_data_nekodrop: &Path,
    from_version: &str,
) -> Result<UpgradeReport, String> {
    let m = nd_migrate::migrate_machine_state(program_data_nekodrop, from_version)?;
    let u = nd_migrate::migrate_user_state(local_app_data_nekodrop, from_version)?;
    let themes = nd_themes::migrate_user_themes(local_app_data_nekodrop)?;
    let pruned = prune_legacy_bloat(install_dir)?;
    let written = extract_bundle(bundle, install_dir)?;

    Ok(UpgradeReport {
        migrated_machine: m.is_some(),
        migrated_user: u.is_some(),
        migrated_themes: themes.len(),
        pruned_items: pruned,
        installed_files: written.len(),
    })
}

pub fn run_upgrade_selftest() -> Result<String, String> {
    let tmp = std::env::temp_dir().join(format!("nd-upgrade-selftest-{}", std::process::id()));
    let install_dir = tmp.join("ProgramFiles_nekodrop");
    let prog_data = tmp.join("ProgramData_nekodrop");
    let local_app = tmp.join("LocalAppData_nekodrop");
    let _ = fs::remove_dir_all(&tmp);

    // 1. Construct realistic Legacy v2.9.3 install + user/machine state + keys
    fs::create_dir_all(install_dir.join("python")).unwrap();
    fs::write(install_dir.join("python/python.exe"), b"legacy-py").unwrap();
    fs::create_dir_all(install_dir.join("airdrop")).unwrap();
    fs::write(install_dir.join("airdrop/main.py"), b"legacy-airdrop").unwrap();
    fs::create_dir_all(install_dir.join("huaweishare")).unwrap();
    fs::write(install_dir.join("quickshare-bridge.py"), b"legacy-qs").unwrap();
    fs::write(install_dir.join("NekoDropService.exe"), b"legacy-svc").unwrap();
    fs::write(install_dir.join("System.Text.Json.dll"), b"dotnet-dll").unwrap();
    fs::write(install_dir.join("wintun.dll"), b"obsolete-wintun").unwrap();
    fs::write(install_dir.join("unins000.exe"), b"inno-unins").unwrap();
    fs::write(install_dir.join("vendor-inf.txt"), b"oem12.inf").unwrap();

    fs::create_dir_all(&prog_data).unwrap();
    fs::write(
        prog_data.join("service.json"),
        br#"{"Mode":"OnDemand","StartChannel":149,"VendorInf":"oem12.inf","WindowsMac":"AA:BB:CC:DD:EE:FF"}"#,
    )
    .unwrap();

    fs::create_dir_all(local_app.join("themes")).unwrap();
    fs::write(
        local_app.join("themes/custom.nekotheme"),
        br##"{"schemaVersion":1,"id":"custom","name":{"en":"Custom"},"accent":{"light":"#007AFF","dark":"#0A84FF"}}"##,
    )
    .unwrap();
    fs::write(
        local_app.join("settings.json"),
        br#"{"DeviceName":"MyPC","SaveFolder":"E:\\nekodrop","Ask":false,"AutoAcceptMode":"off","ServiceId":"feedface1234"}"#,
    )
    .unwrap();
    fs::write(
        local_app.join("history.json"),
        br#"[{"Id":"x1","Direction":"received","Peer":"iPhone","Name":"pic.jpg","Status":"done"}]"#,
    )
    .unwrap();

    let key_sentinel = local_app.join("localsend-identity.pfx");
    fs::write(&key_sentinel, b"DO-NOT-DELETE-IDENTITY").unwrap();

    // 2. Pack a synthetic Turbo bundle & execute the upgrade transaction
    let bundle = ArchiveBundle {
        version: nd_migrate::TURBO_VERSION.into(),
        files: vec![
            crate::archive::ArchivedFile { rel_path: "nekod.exe".into(), bytes: b"TURBO-SVC".to_vec() },
            crate::archive::ArchivedFile { rel_path: "nekotray.exe".into(), bytes: b"TURBO-TRAY".to_vec() },
            crate::archive::ArchivedFile { rel_path: "nekoui.exe".into(), bytes: b"TURBO-UI".to_vec() },
            crate::archive::ArchivedFile { rel_path: "nekodrop.exe".into(), bytes: b"TURBO-SHIM".to_vec() },
            crate::archive::ArchivedFile { rel_path: "nekoshell.dll".into(), bytes: b"TURBO-SHELL".to_vec() },
        ],
    };

    let rep = apply_upgrade_transaction(&bundle, &install_dir, &prog_data, &local_app, "2.9.3")?;

    // 3. Verify legacy bloat removed, preserved artifacts & backups intact, Turbo installed
    assert!(!install_dir.join("python").exists());
    assert!(!install_dir.join("NekoDropService.exe").exists());
    assert!(!install_dir.join("System.Text.Json.dll").exists());
    assert!(!install_dir.join("wintun.dll").exists());
    assert!(!install_dir.join("unins000.exe").exists());
    assert!(install_dir.join("vendor-inf.txt").exists(), "vendor-inf must survive");
    assert!(install_dir.join("nekod.exe").exists());
    assert!(install_dir.join("nekodrop.exe").exists());
    assert_eq!(fs::read(&key_sentinel).unwrap(), b"DO-NOT-DELETE-IDENTITY");
    assert!(local_app.join("themes-v3/custom/theme.css").exists());
    assert!(prog_data.join("migration.json").exists());
    assert!(local_app.join("migration.json").exists());

    let _ = fs::remove_dir_all(&tmp);
    Ok(format!(
        "upgrade selftest passed (pruned={} items, installed={} files, themes={} converted)",
        rep.pruned_items.len(),
        rep.installed_files,
        rep.migrated_themes
    ))
}
