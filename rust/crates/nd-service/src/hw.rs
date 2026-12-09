// SPDX-License-Identifier: GPL-2.0-only
//! Real Win32 SetupAPI PCI Wi-Fi adapter enumeration and config inspection.

use crate::catalog::{match_card, UnifiedCardMatch};
use nd_migrate::ServiceConfig;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct DetectedCard {
    pub instance_id: String,
    pub service: String,
    pub description: String,
    pub inf_path: String,
    pub matched: Option<UnifiedCardMatch>,
    pub bound_to_proxy: bool,
}

pub fn load_service_config(program_data_dir: &Path) -> ServiceConfig {
    std::fs::read(program_data_dir.join("service.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

#[cfg(windows)]
pub fn detect_wifi_cards() -> Vec<DetectedCard> {
    use windows::core::w;
    use windows::Win32::Devices::DeviceAndDriverInstallation::{
        SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo, SetupDiGetClassDevsW,
        SetupDiGetDeviceInstanceIdW, SetupDiGetDeviceRegistryPropertyW, DIGCF_ALLCLASSES,
        DIGCF_PRESENT, SPDRP_DEVICEDESC, SPDRP_SERVICE, SP_DEVINFO_DATA,
    };

    let mut out = Vec::new();
    unsafe {
        let Ok(dev_info) = SetupDiGetClassDevsW(
            None,
            w!("PCI"),
            None,
            DIGCF_PRESENT | DIGCF_ALLCLASSES,
        ) else {
            return out;
        };

        let mut idx = 0u32;
        loop {
            let mut data = SP_DEVINFO_DATA {
                cbSize: std::mem::size_of::<SP_DEVINFO_DATA>() as u32,
                ..Default::default()
            };
            if SetupDiEnumDeviceInfo(dev_info, idx, &mut data).is_err() {
                break;
            }
            idx += 1;

            let mut id_buf = [0u16; 512];
            if SetupDiGetDeviceInstanceIdW(dev_info, &data, Some(&mut id_buf), None).is_err() {
                continue;
            }
            let len = id_buf.iter().position(|&c| c == 0).unwrap_or(id_buf.len());
            let instance_id = String::from_utf16_lossy(&id_buf[..len]);
            let Some(matched) = match_card(&instance_id) else {
                continue;
            };

            let read_prop = |prop| -> String {
                let mut buf = [0u8; 512];
                if SetupDiGetDeviceRegistryPropertyW(
                    dev_info,
                    &data,
                    prop,
                    None,
                    Some(&mut buf),
                    None,
                )
                .is_ok()
                {
                    let u16s: Vec<u16> = buf
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .take_while(|&w| w != 0)
                        .collect();
                    String::from_utf16_lossy(&u16s)
                } else {
                    String::new()
                }
            };

            let service = read_prop(SPDRP_SERVICE);
            let description = read_prop(SPDRP_DEVICEDESC);
            let bound_to_proxy = service.eq_ignore_ascii_case("WUDFRd");
            out.push(DetectedCard {
                instance_id,
                service,
                description,
                inf_path: String::new(),
                matched: Some(matched),
                bound_to_proxy,
            });
        }
        let _ = SetupDiDestroyDeviceInfoList(dev_info);
    }
    out
}

#[cfg(not(windows))]
pub fn detect_wifi_cards() -> Vec<DetectedCard> {
    Vec::new()
}
