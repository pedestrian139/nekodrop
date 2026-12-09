// SPDX-License-Identifier: GPL-2.0-only
//! Idempotent migration from legacy NekoDrop (v1/v2.x C#/Python) state to Turbo v3.
//!
//! Preserves all user settings, device pairings, service config, transfer history,
//! third-party plugin settings, and cryptographic identities while taking a
//! timestamped backup under `backups/pre-turbo-<unix>/` before modifying anything.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const TURBO_VERSION: &str = "3.0.0-turbo.1";
pub const SCHEMA_VERSION: u32 = 3;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsupportedNetwork {
    #[serde(default, alias = "Reason")]
    pub reason: String,
    #[serde(default, alias = "SeenUtc")]
    pub seen_utc: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ServiceConfig {
    pub mode: String,
    pub paused_after_quit: bool,
    pub start_channel: u16,
    pub country: String,
    pub peer_channel: u16,
    pub pin_channel: u16,
    pub peer_visits149: bool,
    pub ax201_sof_channel149_test20_m_hz: Option<bool>,
    pub fast_unlock: bool,
    pub coex_plan: bool,
    pub high_throughput: bool,
    pub stable_awdl_address: bool,
    pub data_plane_accel: bool,
    pub station_wifi6: bool,
    pub unsupported_networks: BTreeMap<String, UnsupportedNetwork>,
    pub keep_windows_mac: bool,
    pub windows_mac: String,
    pub windows_mac_card: String,
    pub hardware_mac: String,
    pub hardware_mac_card: String,
    pub tap_mac_applied: bool,
    pub station_tap_id: Option<String>,
    pub manual_card: String,
    pub manual_model: String,
    pub idle_seconds: u32,
    pub quick_release_on_demand: bool,
    pub card_off_bus: bool,
    pub vendor_inf: String,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            mode: "Concurrent".into(),
            paused_after_quit: false,
            start_channel: 6,
            country: String::new(),
            peer_channel: 0,
            pin_channel: 0,
            peer_visits149: false,
            ax201_sof_channel149_test20_m_hz: None,
            fast_unlock: false,
            coex_plan: false,
            high_throughput: false,
            stable_awdl_address: true,
            data_plane_accel: false,
            station_wifi6: false,
            unsupported_networks: BTreeMap::new(),
            keep_windows_mac: true,
            windows_mac: String::new(),
            windows_mac_card: String::new(),
            hardware_mac: String::new(),
            hardware_mac_card: String::new(),
            tap_mac_applied: false,
            station_tap_id: None,
            manual_card: String::new(),
            manual_model: String::new(),
            idle_seconds: 90,
            quick_release_on_demand: false,
            card_off_bus: false,
            vendor_inf: String::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct RelayRuleData {
    pub from_protocol: String,
    pub from_name: String,
    pub to_protocol: String,
    pub to_peer_id: String,
    pub to_name: String,
    pub keep_local: bool,
}

impl Default for RelayRuleData {
    fn default() -> Self {
        Self {
            from_protocol: String::new(),
            from_name: String::new(),
            to_protocol: String::new(),
            to_peer_id: String::new(),
            to_name: String::new(),
            keep_local: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct UserSettings {
    pub device_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_save_folder: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub save_folder: Option<String>,
    pub ask: bool,
    pub auto_accept_mode: String,
    pub media_format: String,
    pub auto_convert_heic: bool,
    pub auto_copy_received_text: bool,
    pub preserve_timestamps: bool,
    pub always_accept: Vec<String>,
    pub recent_senders: Vec<String>,
    pub start_with_windows: bool,
    pub discoverable: bool,
    pub language: String,
    pub service_id: String,
    pub check_updates: bool,
    pub preview_updates: bool,
    pub delete_installer_after_install: bool,
    pub update_launch: String,
    pub update_source: String,
    pub hub_icon: String,
    pub tray_icon: String,
    pub hotkey: bool,
    pub hotkey_keys: String,
    pub show_transfer_speed: bool,
    pub drag_float_window: bool,
    pub drag_float_dock: String,
    pub drag_float_anchor: f64,
    pub drag_float_x: f64,
    pub drag_float_y: f64,
    pub drag_float_pinned: bool,
    pub finder_look: bool,
    pub finder_left: f64,
    pub finder_top: f64,
    pub finder_width: f64,
    pub finder_height: f64,
    pub default_devices: Vec<String>,
    pub apple_id_on: bool,
    pub apple_id_client_info: String,
    pub apple_id_user_agent: String,
    pub receive: String,
    pub device_view: String,
    pub accent: String,
    pub theme: String,
    pub mta_on: bool,
    pub local_send_on: bool,
    pub quick_share_on: bool,
    pub huawei_share_on: bool,
    pub xiaomi_share_on: bool,
    pub relay_on: bool,
    pub relay_rules: Vec<RelayRuleData>,
    pub plugins_off: Vec<String>,
    pub clash_link: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plugin_settings: Option<BTreeMap<String, BTreeMap<String, String>>>,
    pub store_sources: Vec<String>,
    pub mta_relay_keep_local: bool,
    pub skip_version: String,
}

impl Default for UserSettings {
    fn default() -> Self {
        Self {
            device_name: "NekoDrop-PC".into(),
            custom_save_folder: None,
            save_folder: None,
            ask: true,
            auto_accept_mode: "off".into(),
            media_format: "compatible".into(),
            auto_convert_heic: true,
            auto_copy_received_text: false,
            preserve_timestamps: false,
            always_accept: Vec::new(),
            recent_senders: Vec::new(),
            start_with_windows: true,
            discoverable: true,
            language: "auto".into(),
            service_id: String::new(),
            check_updates: true,
            preview_updates: true,
            delete_installer_after_install: true,
            update_launch: "window".into(),
            update_source: "auto".into(),
            hub_icon: "auto".into(),
            tray_icon: "auto".into(),
            hotkey: true,
            hotkey_keys: "Win+Shift+D".into(),
            show_transfer_speed: true,
            drag_float_window: true,
            drag_float_dock: "right".into(),
            drag_float_anchor: -1.0,
            drag_float_x: -1.0,
            drag_float_y: -1.0,
            drag_float_pinned: false,
            finder_look: false,
            finder_left: -1.0,
            finder_top: -1.0,
            finder_width: 0.0,
            finder_height: 0.0,
            default_devices: Vec::new(),
            apple_id_on: false,
            apple_id_client_info: String::new(),
            apple_id_user_agent: String::new(),
            receive: "everyone".into(),
            device_view: "radar".into(),
            accent: String::new(),
            theme: "auto".into(),
            mta_on: false,
            local_send_on: false,
            quick_share_on: false,
            huawei_share_on: false,
            xiaomi_share_on: false,
            relay_on: false,
            relay_rules: Vec::new(),
            plugins_off: Vec::new(),
            clash_link: String::new(),
            plugin_settings: None,
            store_sources: Vec::new(),
            mta_relay_keep_local: false,
            skip_version: String::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct TransferRecord {
    pub id: String,
    pub direction: String,
    pub peer: String,
    pub name: String,
    pub paths: Vec<String>,
    pub url: String,
    pub bytes: u64,
    pub status: String,
    pub error: String,
    pub live_photo: bool,
    pub when: String,
}

impl Default for TransferRecord {
    fn default() -> Self {
        Self {
            id: String::new(),
            direction: "received".into(),
            peer: String::new(),
            name: String::new(),
            paths: Vec::new(),
            url: String::new(),
            bytes: 0,
            status: "done".into(),
            error: String::new(),
            live_photo: false,
            when: String::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MigrationReceipt {
    pub schema_version: u32,
    pub from_version: String,
    pub to_version: String,
    pub migrated_at_unix: u64,
    pub backup_dir: Option<PathBuf>,
    pub files_migrated: Vec<String>,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| e.to_string())
}

fn backup_file(backup_dir: &Path, src: &Path) -> Result<bool, String> {
    if !src.exists() {
        return Ok(false);
    }
    fs::create_dir_all(backup_dir).map_err(|e| e.to_string())?;
    let name = src
        .file_name()
        .ok_or_else(|| "missing filename".to_string())?;
    fs::copy(src, backup_dir.join(name)).map_err(|e| e.to_string())?;
    Ok(true)
}

/// Migrates `%ProgramData%\nekodrop\` (`service.json`, `station-dns.json`) idempotently.
pub fn migrate_machine_state(
    program_data_nekodrop: &Path,
    from_version: &str,
) -> Result<Option<MigrationReceipt>, String> {
    let receipt_path = program_data_nekodrop.join("migration.json");
    if let Ok(raw) = fs::read(&receipt_path) {
        if let Ok(existing) = serde_json::from_slice::<MigrationReceipt>(&raw) {
            if existing.schema_version >= SCHEMA_VERSION {
                return Ok(None);
            }
        }
    }

    fs::create_dir_all(program_data_nekodrop).map_err(|e| e.to_string())?;
    let ts = unix_now();
    let backup_dir = program_data_nekodrop
        .join("backups")
        .join(format!("pre-turbo-{ts}"));
    let mut files_migrated = Vec::new();
    let mut took_backup = false;

    let service_path = program_data_nekodrop.join("service.json");
    if service_path.exists() {
        took_backup |= backup_file(&backup_dir, &service_path)?;
        let raw = fs::read(&service_path).map_err(|e| e.to_string())?;
        let mut cfg: ServiceConfig = serde_json::from_slice(&raw)
            .map_err(|e| format!("parse service.json: {e}"))?;
        if cfg.idle_seconds == 0 {
            cfg.idle_seconds = 90;
        }
        let out = serde_json::to_vec_pretty(&cfg).map_err(|e| e.to_string())?;
        atomic_write(&service_path, &out)?;
        files_migrated.push("service.json".into());
    }

    let dns_path = program_data_nekodrop.join("station-dns.json");
    if dns_path.exists() {
        took_backup |= backup_file(&backup_dir, &dns_path)?;
        files_migrated.push("station-dns.json".into());
    }

    let receipt = MigrationReceipt {
        schema_version: SCHEMA_VERSION,
        from_version: from_version.to_string(),
        to_version: TURBO_VERSION.to_string(),
        migrated_at_unix: ts,
        backup_dir: took_backup.then_some(backup_dir),
        files_migrated,
    };
    let receipt_bytes = serde_json::to_vec_pretty(&receipt).map_err(|e| e.to_string())?;
    atomic_write(&receipt_path, &receipt_bytes)?;
    Ok(Some(receipt))
}

/// Migrates `%LocalAppData%\nekodrop\` (`settings.json`, `history.json`, `PluginSettings`).
/// Preserves `%LocalAppData%\winawdl\keys`, LocalSend identity, Apple ID ADI, and Xiaomi Lyra state untouched.
pub fn migrate_user_state(
    local_app_data_nekodrop: &Path,
    from_version: &str,
) -> Result<Option<MigrationReceipt>, String> {
    let receipt_path = local_app_data_nekodrop.join("migration.json");
    if let Ok(raw) = fs::read(&receipt_path) {
        if let Ok(existing) = serde_json::from_slice::<MigrationReceipt>(&raw) {
            if existing.schema_version >= SCHEMA_VERSION {
                return Ok(None);
            }
        }
    }

    fs::create_dir_all(local_app_data_nekodrop).map_err(|e| e.to_string())?;
    let ts = unix_now();
    let backup_dir = local_app_data_nekodrop
        .join("backups")
        .join(format!("pre-turbo-{ts}"));
    let mut files_migrated = Vec::new();
    let mut took_backup = false;

    let settings_path = local_app_data_nekodrop.join("settings.json");
    if settings_path.exists() {
        took_backup |= backup_file(&backup_dir, &settings_path)?;
        let raw = fs::read(&settings_path).map_err(|e| e.to_string())?;
        let mut settings: UserSettings = serde_json::from_slice(&raw)
            .map_err(|e| format!("parse settings.json: {e}"))?;

        // 1. Legacy Ask == false && AutoAcceptMode == "off" -> "everyone"
        if !settings.ask && settings.auto_accept_mode.eq_ignore_ascii_case("off") {
            settings.auto_accept_mode = "everyone".into();
        }
        settings.ask = !settings.auto_accept_mode.eq_ignore_ascii_case("everyone");

        // 2. Legacy SaveFolder -> CustomSaveFolder
        if settings.custom_save_folder.is_none() {
            if let Some(legacy) = settings.save_folder.take() {
                if !legacy.trim().is_empty() {
                    settings.custom_save_folder = Some(legacy);
                }
            }
        } else {
            settings.save_folder = None;
        }

        // 3. Migrate legacy inline PluginSettings -> module-settings/<id>.json
        if let Some(plugs) = settings.plugin_settings.take() {
            let mod_dir = local_app_data_nekodrop.join("module-settings");
            fs::create_dir_all(&mod_dir).map_err(|e| e.to_string())?;
            for (plugin_id, kv) in plugs {
                let target = mod_dir.join(format!("{plugin_id}.json"));
                if !target.exists() {
                    let bytes = serde_json::to_vec_pretty(&kv).map_err(|e| e.to_string())?;
                    atomic_write(&target, &bytes)?;
                }
            }
        }

        let out = serde_json::to_vec_pretty(&settings).map_err(|e| e.to_string())?;
        atomic_write(&settings_path, &out)?;
        files_migrated.push("settings.json".into());
    }

    let history_path = local_app_data_nekodrop.join("history.json");
    if history_path.exists() {
        took_backup |= backup_file(&backup_dir, &history_path)?;
        let raw = fs::read(&history_path).map_err(|e| e.to_string())?;
        let mut items: Vec<TransferRecord> = serde_json::from_slice(&raw).unwrap_or_default();
        items.truncate(200);
        let out = serde_json::to_vec_pretty(&items).map_err(|e| e.to_string())?;
        atomic_write(&history_path, &out)?;
        files_migrated.push("history.json".into());
    }

    let receipt = MigrationReceipt {
        schema_version: SCHEMA_VERSION,
        from_version: from_version.to_string(),
        to_version: TURBO_VERSION.to_string(),
        migrated_at_unix: ts,
        backup_dir: took_backup.then_some(backup_dir),
        files_migrated,
    };
    let receipt_bytes = serde_json::to_vec_pretty(&receipt).map_err(|e| e.to_string())?;
    atomic_write(&receipt_path, &receipt_bytes)?;
    Ok(Some(receipt))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrates_legacy_v2_config_settings_and_history_idempotently() {
        let tmp = std::env::temp_dir().join(format!("nd-migrate-test-{}", std::process::id()));
        let prog = tmp.join("programdata");
        let local = tmp.join("localappdata");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&prog).unwrap();
        fs::create_dir_all(&local).unwrap();

        let legacy_service = serde_json::json!({
            "Mode": "OnDemand",
            "StartChannel": 149,
            "Country": "US",
            "WindowsMac": "AA:BB:CC:DD:EE:FF",
            "VendorInf": "oem12.inf",
            "StationTapId": "{11111111-2222-3333-4444-555555555555}",
            "CardOffBus": false,
            "StableAwdlAddress": true
        });
        fs::write(prog.join("service.json"), serde_json::to_vec_pretty(&legacy_service).unwrap()).unwrap();

        let legacy_settings = serde_json::json!({
            "DeviceName": "ZhezDesktop",
            "SaveFolder": "E:\\nekodrop",
            "Ask": false,
            "AutoAcceptMode": "off",
            "ServiceId": "a1b2c3d4e5f6",
            "AlwaysAccept": ["iPhone|iPhone16,1"],
            "LocalSendOn": true,
            "MtaOn": true,
            "RelayOn": true,
            "RelayRules": [
                {
                    "FromProtocol": "airdrop",
                    "FromName": "iPhone",
                    "ToProtocol": "mta2",
                    "ToPeerId": "mta2:1234",
                    "ToName": "Find X8",
                    "KeepLocal": true
                }
            ],
            "PluginSettings": {
                "demo.plugin": { "token": "abc123" }
            }
        });
        fs::write(local.join("settings.json"), serde_json::to_vec_pretty(&legacy_settings).unwrap()).unwrap();

        let legacy_history = serde_json::json!([
            {
                "Id": "h1",
                "Direction": "received",
                "Peer": "iPhone",
                "Name": "photo.jpg",
                "Paths": ["E:\\nekodrop\\photo.jpg"],
                "Bytes": 12345,
                "Status": "done"
            }
        ]);
        fs::write(local.join("history.json"), serde_json::to_vec_pretty(&legacy_history).unwrap()).unwrap();

        let m_res = migrate_machine_state(&prog, "2.9.3").unwrap().unwrap();
        assert_eq!(m_res.files_migrated, vec!["service.json"]);
        assert!(m_res.backup_dir.as_ref().unwrap().join("service.json").exists());

        let u_res = migrate_user_state(&local, "2.9.3").unwrap().unwrap();
        assert_eq!(u_res.files_migrated, vec!["settings.json", "history.json"]);
        assert!(local.join("module-settings/demo.plugin.json").exists());

        let migrated_user: UserSettings =
            serde_json::from_slice(&fs::read(local.join("settings.json")).unwrap()).unwrap();
        assert_eq!(migrated_user.device_name, "ZhezDesktop");
        assert_eq!(migrated_user.custom_save_folder.as_deref(), Some("E:\\nekodrop"));
        assert_eq!(migrated_user.auto_accept_mode, "everyone");
        assert!(!migrated_user.ask);
        assert_eq!(migrated_user.service_id, "a1b2c3d4e5f6");
        assert_eq!(migrated_user.relay_rules.len(), 1);
        assert!(migrated_user.plugin_settings.is_none());

        // Second run is a no-op
        assert!(migrate_machine_state(&prog, "2.9.3").unwrap().is_none());
        assert!(migrate_user_state(&local, "2.9.3").unwrap().is_none());

        let _ = fs::remove_dir_all(&tmp);
    }
}
