// SPDX-License-Identifier: GPL-2.0-only
//! MediaTek Connac2 / Connac3 PCI card catalog matching `CardCatalog.cs`.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MtFamily {
    Mt7902,
    Mt7921,
    Mt7922,
    Mt7925,
    Mt7927,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MtCardProfile {
    pub device_id: &'static str,
    pub family_name: &'static str,
    pub family: MtFamily,
    pub supports_concurrent: bool,
    pub station_24ghz: bool,
    pub min_bar_bytes: u32,
}

pub const MT_CARDS: &[MtCardProfile] = &[
    MtCardProfile { device_id: "7902", family_name: "MT7902", family: MtFamily::Mt7902, supports_concurrent: true, station_24ghz: false, min_bar_bytes: 0x10000 },
    MtCardProfile { device_id: "7925", family_name: "MT7925", family: MtFamily::Mt7925, supports_concurrent: true, station_24ghz: false, min_bar_bytes: 0x200000 },
    MtCardProfile { device_id: "0717", family_name: "MT7925 (RZ717)", family: MtFamily::Mt7925, supports_concurrent: true, station_24ghz: false, min_bar_bytes: 0x200000 },
    MtCardProfile { device_id: "7927", family_name: "MT7927", family: MtFamily::Mt7927, supports_concurrent: false, station_24ghz: false, min_bar_bytes: 0x200000 },
    MtCardProfile { device_id: "6639", family_name: "MT7927", family: MtFamily::Mt7927, supports_concurrent: false, station_24ghz: false, min_bar_bytes: 0x200000 },
    MtCardProfile { device_id: "0738", family_name: "MT7927 (RZ738)", family: MtFamily::Mt7927, supports_concurrent: false, station_24ghz: false, min_bar_bytes: 0x200000 },
    MtCardProfile { device_id: "0616", family_name: "MT7922 (RZ616)", family: MtFamily::Mt7922, supports_concurrent: true, station_24ghz: false, min_bar_bytes: 0x100000 },
    MtCardProfile { device_id: "7922", family_name: "MT7922", family: MtFamily::Mt7922, supports_concurrent: true, station_24ghz: false, min_bar_bytes: 0x100000 },
    MtCardProfile { device_id: "7961", family_name: "MT7921", family: MtFamily::Mt7921, supports_concurrent: false, station_24ghz: false, min_bar_bytes: 0x100000 },
    MtCardProfile { device_id: "0608", family_name: "MT7921 (RZ608)", family: MtFamily::Mt7921, supports_concurrent: false, station_24ghz: false, min_bar_bytes: 0x100000 },
];

pub fn classify_mt(instance_id: &str) -> Option<&'static MtCardProfile> {
    let upper = instance_id.to_ascii_uppercase();
    let rest = upper.strip_prefix("PCI\\VEN_14C3&DEV_")?;
    let dev = rest.get(..4)?;
    if rest.len() > 4 && !matches!(rest.as_bytes()[4], b'&' | b'\\') {
        return None;
    }
    MT_CARDS.iter().find(|c| c.device_id == dev)
}
