// SPDX-License-Identifier: GPL-2.0-only
//! Realtek RTL8852BE/CE & RTL8922AE PCI card catalog matching `CardCatalog.cs`.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RtlChip {
    Rtl8852be,
    Rtl8852ce,
    Rtl8922ae,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RtlCardProfile {
    pub device_id: &'static str,
    pub family_name: &'static str,
    pub chip: RtlChip,
    pub min_bar_bytes: u32,
}

pub const RTL_CARDS: &[RtlCardProfile] = &[
    RtlCardProfile { device_id: "C852", family_name: "RTL8852CE", chip: RtlChip::Rtl8852ce, min_bar_bytes: 0x10000 },
    RtlCardProfile { device_id: "B852", family_name: "RTL8852BE", chip: RtlChip::Rtl8852be, min_bar_bytes: 0x10000 },
    RtlCardProfile { device_id: "B85B", family_name: "RTL8852BE", chip: RtlChip::Rtl8852be, min_bar_bytes: 0x10000 },
    RtlCardProfile { device_id: "8922", family_name: "RTL8922AE", chip: RtlChip::Rtl8922ae, min_bar_bytes: 0x100000 },
];

pub fn classify_rtl(instance_id: &str) -> Option<&'static RtlCardProfile> {
    let upper = instance_id.to_ascii_uppercase();
    let rest = upper.strip_prefix("PCI\\VEN_10EC&DEV_")?;
    let dev = rest.get(..4)?;
    if rest.len() > 4 && !matches!(rest.as_bytes()[4], b'&' | b'\\') {
        return None;
    }
    RTL_CARDS.iter().find(|c| c.device_id == dev)
}
