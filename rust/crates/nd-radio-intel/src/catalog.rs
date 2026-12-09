// SPDX-License-Identifier: GPL-2.0-only
//! Intel Wi-Fi PCI card catalog matching `app/service/CardCatalog.cs` & `iwxradio/src/cards.h`.

use nd_bus::radio::RadioMode;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntelCardProfile {
    pub device_id: &'static str,
    pub family_name: &'static str,
    pub radio_family: &'static str,
    pub supports_concurrent: bool,
    pub supports_fast_send: bool,
    pub supports_aggregate: bool,
    pub min_bar_bytes: u32,
    pub ch149_20mhz_quirk: bool,
}

pub const INTEL_CARDS: &[IntelCardProfile] = &[
    // Qu / QuZ CNVi
    IntelCardProfile { device_id: "43F0", family_name: "AX201 / 9560 (Qu/QuZ)", radio_family: "qu", supports_concurrent: true, supports_fast_send: true, supports_aggregate: true, min_bar_bytes: 0x2000, ch149_20mhz_quirk: false },
    IntelCardProfile { device_id: "A0F0", family_name: "AX201 / 9560 (Qu/QuZ)", radio_family: "qu", supports_concurrent: true, supports_fast_send: true, supports_aggregate: true, min_bar_bytes: 0x2000, ch149_20mhz_quirk: false },
    IntelCardProfile { device_id: "02F0", family_name: "AX201 / 9560 (Qu/QuZ)", radio_family: "qu", supports_concurrent: true, supports_fast_send: true, supports_aggregate: true, min_bar_bytes: 0x2000, ch149_20mhz_quirk: false },
    IntelCardProfile { device_id: "06F0", family_name: "AX201 / 9560 (Qu/QuZ)", radio_family: "qu", supports_concurrent: true, supports_fast_send: true, supports_aggregate: true, min_bar_bytes: 0x2000, ch149_20mhz_quirk: false },
    IntelCardProfile { device_id: "34F0", family_name: "AX201 / 9560 (Qu/QuZ)", radio_family: "qu", supports_concurrent: true, supports_fast_send: true, supports_aggregate: true, min_bar_bytes: 0x2000, ch149_20mhz_quirk: false },
    IntelCardProfile { device_id: "3DF0", family_name: "AX201 / 9560 (Qu/QuZ)", radio_family: "qu", supports_concurrent: true, supports_fast_send: true, supports_aggregate: true, min_bar_bytes: 0x2000, ch149_20mhz_quirk: false },
    IntelCardProfile { device_id: "4DF0", family_name: "AX201 / 9560 (Qu/QuZ)", radio_family: "qu", supports_concurrent: true, supports_fast_send: true, supports_aggregate: true, min_bar_bytes: 0x2000, ch149_20mhz_quirk: false },
    // AX200
    IntelCardProfile { device_id: "2723", family_name: "AX200", radio_family: "ax200", supports_concurrent: true, supports_fast_send: true, supports_aggregate: true, min_bar_bytes: 0x2000, ch149_20mhz_quirk: false },
    // AX210 / AX211 / AX411
    IntelCardProfile { device_id: "2725", family_name: "AX210 / AX211 / AX411", radio_family: "ax210", supports_concurrent: true, supports_fast_send: true, supports_aggregate: true, min_bar_bytes: 0x2000, ch149_20mhz_quirk: false },
    IntelCardProfile { device_id: "7A70", family_name: "AX210 / AX211 / AX411", radio_family: "so", supports_concurrent: true, supports_fast_send: true, supports_aggregate: true, min_bar_bytes: 0x2000, ch149_20mhz_quirk: false },
    IntelCardProfile { device_id: "7AF0", family_name: "AX210 / AX211 / AX411", radio_family: "so", supports_concurrent: true, supports_fast_send: true, supports_aggregate: true, min_bar_bytes: 0x2000, ch149_20mhz_quirk: false },
    IntelCardProfile { device_id: "51F0", family_name: "AX210 / AX211 / AX411", radio_family: "so", supports_concurrent: true, supports_fast_send: true, supports_aggregate: true, min_bar_bytes: 0x2000, ch149_20mhz_quirk: false },
    IntelCardProfile { device_id: "51F1", family_name: "AX210 / AX211 / AX411", radio_family: "so", supports_concurrent: true, supports_fast_send: true, supports_aggregate: true, min_bar_bytes: 0x2000, ch149_20mhz_quirk: false },
    IntelCardProfile { device_id: "54F0", family_name: "AX210 / AX211 / AX411", radio_family: "so", supports_concurrent: true, supports_fast_send: true, supports_aggregate: true, min_bar_bytes: 0x2000, ch149_20mhz_quirk: false },
    IntelCardProfile { device_id: "7F70", family_name: "AX210 / AX211 / AX411", radio_family: "so", supports_concurrent: true, supports_fast_send: true, supports_aggregate: true, min_bar_bytes: 0x2000, ch149_20mhz_quirk: false },
    // AX203 (Bz), BE201, AX211 (Ma), BE200
    IntelCardProfile { device_id: "7740", family_name: "AX203 (Bz)", radio_family: "bz", supports_concurrent: true, supports_fast_send: true, supports_aggregate: true, min_bar_bytes: 0x2000, ch149_20mhz_quirk: false },
    IntelCardProfile { device_id: "A840", family_name: "BE201 (experimental)", radio_family: "bz", supports_concurrent: true, supports_fast_send: false, supports_aggregate: false, min_bar_bytes: 0x2000, ch149_20mhz_quirk: false },
    IntelCardProfile { device_id: "7E40", family_name: "AX211 (Ma, experimental)", radio_family: "ma", supports_concurrent: true, supports_fast_send: true, supports_aggregate: true, min_bar_bytes: 0x2000, ch149_20mhz_quirk: false },
    IntelCardProfile { device_id: "272B", family_name: "BE200 (experimental)", radio_family: "be200", supports_concurrent: false, supports_fast_send: false, supports_aggregate: false, min_bar_bytes: 0x2000, ch149_20mhz_quirk: false },
];

pub fn parse_pci_id(instance_id: &str) -> Option<(String, String)> {
    let upper = instance_id.to_ascii_uppercase();
    let rest = upper.strip_prefix("PCI\\VEN_")?;
    if rest.len() < 4 + 5 + 4 {
        return None;
    }
    let ven = &rest[..4];
    if !ven.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let after_ven = rest[4..].strip_prefix("&DEV_")?;
    if after_ven.len() < 4 {
        return None;
    }
    let dev = &after_ven[..4];
    if !dev.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    if after_ven.len() > 4 && !matches!(after_ven.as_bytes()[4], b'&' | b'\\') {
        return None;
    }
    Some((ven.to_string(), dev.to_string()))
}

pub fn classify_intel(instance_id: &str) -> Option<IntelCardProfile> {
    let (ven, dev) = parse_pci_id(instance_id)?;
    if ven != "8086" {
        return None;
    }
    let upper = instance_id.to_ascii_uppercase();
    if upper.starts_with("PCI\\VEN_8086&DEV_7AF0&SUBSYS_00748086") {
        return Some(IntelCardProfile {
            device_id: "7AF0",
            family_name: "AX201 (SoF/HR2)",
            radio_family: "so",
            supports_concurrent: true,
            supports_fast_send: true,
            supports_aggregate: true,
            min_bar_bytes: 0x2000,
            ch149_20mhz_quirk: true,
        });
    }
    if dev == "A840"
        && (upper.contains("SUBSYS_00908086")
            || upper.contains("SUBSYS_00948086")
            || upper.contains("SUBSYS_00988086")
            || upper.contains("SUBSYS_009C8086"))
    {
        return Some(IntelCardProfile {
            device_id: "A840",
            family_name: "AX211 (Bz, experimental)",
            radio_family: "bz",
            supports_concurrent: true,
            supports_fast_send: true,
            supports_aggregate: true,
            min_bar_bytes: 0x2000,
            ch149_20mhz_quirk: false,
        });
    }
    INTEL_CARDS.iter().find(|p| p.device_id == dev).cloned()
}

pub fn effective_mode(requested: RadioMode, profile: &IntelCardProfile) -> RadioMode {
    if requested == RadioMode::Concurrent && !profile.supports_concurrent {
        RadioMode::OnDemand
    } else {
        requested
    }
}
