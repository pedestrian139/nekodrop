// SPDX-License-Identifier: GPL-2.0-only
//! Unified multi-vendor hardware catalog, `--dump-radio-launches`, and `--selftest`.

use nd_bus::radio::{RadioMode, RadioVendor};
use nd_radio_intel::catalog::{classify_intel, INTEL_CARDS};
use nd_radio_mt::catalog::{classify_mt, MT_CARDS};
use nd_radio_realtek::catalog::{classify_rtl, RTL_CARDS};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnifiedCardMatch {
    pub vendor: RadioVendor,
    pub family_name: String,
    pub supports_concurrent: bool,
    pub exe_name: &'static str,
    pub args: Vec<String>,
}

pub fn match_card(instance_id: &str) -> Option<UnifiedCardMatch> {
    if let Some(p) = classify_intel(instance_id) {
        let mut args = vec!["--channel".into(), "6".into()];
        if p.radio_family != "qu" {
            args.push("--family".into());
            args.push(p.radio_family.into());
        }
        return Some(UnifiedCardMatch {
            vendor: RadioVendor::Intel,
            family_name: p.family_name.to_string(),
            supports_concurrent: p.supports_concurrent,
            exe_name: "nekodrop-radio.exe",
            args,
        });
    }
    if let Some(p) = classify_mt(instance_id) {
        let (exe, fam_flag): (&'static str, Option<&str>) = match p.family {
            nd_radio_mt::catalog::MtFamily::Mt7902 => ("nekodrop-radio-mt.exe", None),
            nd_radio_mt::catalog::MtFamily::Mt7925 => ("nekodrop-radio-mt.exe", Some("--mt7925")),
            nd_radio_mt::catalog::MtFamily::Mt7927 => ("nekodrop-radio-mt.exe", Some("--mt7927")),
            nd_radio_mt::catalog::MtFamily::Mt7921 | nd_radio_mt::catalog::MtFamily::Mt7922 => {
                ("nekodrop-radio-mtk.exe", None)
            }
        };
        let mut args = vec!["--channel".into(), "149".into()];
        if let Some(f) = fam_flag {
            args.push(f.into());
        }
        return Some(UnifiedCardMatch {
            vendor: RadioVendor::MediaTek,
            family_name: p.family_name.to_string(),
            supports_concurrent: p.supports_concurrent,
            exe_name: exe,
            args,
        });
    }
    if let Some(p) = classify_rtl(instance_id) {
        let exe = match p.chip {
            nd_radio_realtek::catalog::RtlChip::Rtl8922ae => "nekodrop-radio-rtw89.exe",
            _ => "nekodrop-radio-rtl.exe",
        };
        return Some(UnifiedCardMatch {
            vendor: RadioVendor::Realtek,
            family_name: p.family_name.to_string(),
            supports_concurrent: false,
            exe_name: exe,
            args: vec!["--channel".into(), "6".into()],
        });
    }
    None
}

pub fn effective_mode(requested: RadioMode, supports_concurrent: bool) -> RadioMode {
    if requested == RadioMode::Concurrent && !supports_concurrent {
        RadioMode::OnDemand
    } else {
        requested
    }
}

pub fn total_profile_count() -> usize {
    INTEL_CARDS.len() + MT_CARDS.len() + RTL_CARDS.len()
}

pub fn dump_radio_launches() -> Vec<String> {
    let mut lines = Vec::new();
    for c in INTEL_CARDS {
        lines.push(format!(
            "8086:{} {} -> nekodrop-radio.exe --channel 6 --family {} concurrent={}",
            c.device_id, c.family_name, c.radio_family, c.supports_concurrent
        ));
    }
    for c in MT_CARDS {
        let exe = match c.family {
            nd_radio_mt::catalog::MtFamily::Mt7921 | nd_radio_mt::catalog::MtFamily::Mt7922 => "nekodrop-radio-mtk.exe",
            _ => "nekodrop-radio-mt.exe",
        };
        lines.push(format!(
            "14C3:{} {} -> {} --channel 149 concurrent={}",
            c.device_id, c.family_name, exe, c.supports_concurrent
        ));
    }
    for c in RTL_CARDS {
        let exe = match c.chip {
            nd_radio_realtek::catalog::RtlChip::Rtl8922ae => "nekodrop-radio-rtw89.exe",
            _ => "nekodrop-radio-rtl.exe",
        };
        lines.push(format!(
            "10EC:{} {} -> {} --channel 6 concurrent=false",
            c.device_id, c.family_name, exe
        ));
    }
    lines
}

pub fn run_self_test() -> Result<String, String> {
    let intel = match_card(r"PCI\VEN_8086&DEV_7AF0&SUBSYS_00748086\3&1")
        .ok_or("missing AX201 SoF/HR2 match")?;
    if !intel.supports_concurrent || intel.vendor != RadioVendor::Intel {
        return Err("invalid Intel SoF/HR2 capabilities".into());
    }
    let mt = match_card(r"PCI\VEN_14C3&DEV_7925\3&1").ok_or("missing MT7925 match")?;
    if mt.vendor != RadioVendor::MediaTek || mt.exe_name != "nekodrop-radio-mt.exe" {
        return Err("invalid MT7925 profile".into());
    }
    let rtl = match_card(r"PCI\VEN_10EC&DEV_C852\3&1").ok_or("missing RTL8852CE match")?;
    if rtl.vendor != RadioVendor::Realtek
        || effective_mode(RadioMode::Concurrent, rtl.supports_concurrent) != RadioMode::OnDemand
    {
        return Err("invalid Realtek OnDemand normalization".into());
    }
    Ok(format!(
        "nekod self-test passed ({} card profiles across Intel/MediaTek/Realtek; mode & catalog checks ok)",
        total_profile_count()
    ))
}
