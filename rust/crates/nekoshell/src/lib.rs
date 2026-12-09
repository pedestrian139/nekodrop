// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust Explorer `IExplorerCommand` COM DLL (`CLSID {79AAAA41-782F-4AF2-B937-4A587C77FABE}`).

pub const CLSID_STR: &str = "{79AAAA41-782F-4AF2-B937-4A587C77FABE}";
pub const PROGID_VERB: &str = "0000nekodropSend";

pub fn quote_cli_arg(arg: &str) -> String {
    let mut out = String::from("\"");
    let mut slashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            slashes += 1;
            continue;
        }
        if ch == '"' {
            for _ in 0..(slashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
        } else {
            for _ in 0..slashes {
                out.push('\\');
            }
            out.push(ch);
        }
        slashes = 0;
    }
    for _ in 0..(slashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

pub fn localized_menu_label(lang_tag: &str) -> &'static str {
    let low = lang_tag.to_ascii_lowercase();
    if low.starts_with("zh-hant") || low.starts_with("zh-tw") || low.starts_with("zh-hk") {
        "使用 nekodrop 傳送"
    } else if low.starts_with("zh") {
        "用 nekodrop 发送"
    } else if low.starts_with("ja") {
        "nekodropで送信"
    } else if low.starts_with("ko") {
        "nekodrop으로 보내기"
    } else if low.starts_with("fr") {
        "Envoyer avec nekodrop"
    } else if low.starts_with("es") {
        "Enviar con nekodrop"
    } else {
        "Send with nekodrop"
    }
}

#[cfg(windows)]
mod win_com {
    use super::CLSID_STR;
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicI32, Ordering};
    use windows::core::{GUID, HRESULT};
    use windows::Win32::Foundation::{CLASS_E_CLASSNOTAVAILABLE, E_NOINTERFACE, HMODULE, MAX_PATH, S_FALSE, S_OK};
    use windows::Win32::System::LibraryLoader::GetModuleFileNameW;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ,
    };

    const CLSID_NEKO_SEND: GUID = GUID::from_u128(0x79aaaa41_782f_4af2_b937_4a587c77fabe);
    const IID_IUNKNOWN: GUID = GUID::from_u128(0x00000000_0000_0000_c000_000000000046);
    const IID_ICLASS_FACTORY: GUID = GUID::from_u128(0x00000001_0000_0000_c000_000000000046);

    static DLL_REFS: AtomicI32 = AtomicI32::new(0);
    static mut MODULE_HANDLE: HMODULE = HMODULE(std::ptr::null_mut());

    #[repr(C)]
    struct ClassFactoryVtbl {
        query_interface: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        create_instance: unsafe extern "system" fn(*mut c_void, *mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        lock_server: unsafe extern "system" fn(*mut c_void, i32) -> HRESULT,
    }

    #[repr(C)]
    struct ClassFactory {
        vtbl: *const ClassFactoryVtbl,
        refs: AtomicI32,
    }

    static CF_VTBL: ClassFactoryVtbl = ClassFactoryVtbl {
        query_interface: cf_qi,
        add_ref: cf_add_ref,
        release: cf_release,
        create_instance: cf_create_instance,
        lock_server: cf_lock_server,
    };

    unsafe extern "system" fn cf_qi(this: *mut c_void, iid: *const GUID, out: *mut *mut c_void) -> HRESULT {
        if out.is_null() || iid.is_null() {
            return windows::Win32::Foundation::E_POINTER;
        }
        let g = *iid;
        if g == IID_IUNKNOWN || g == IID_ICLASS_FACTORY {
            *out = this;
            cf_add_ref(this);
            S_OK
        } else {
            *out = std::ptr::null_mut();
            E_NOINTERFACE
        }
    }

    unsafe extern "system" fn cf_add_ref(this: *mut c_void) -> u32 {
        let cf = &*(this as *const ClassFactory);
        cf.refs.fetch_add(1, Ordering::Relaxed) as u32 + 1
    }

    unsafe extern "system" fn cf_release(this: *mut c_void) -> u32 {
        let cf = &*(this as *const ClassFactory);
        let prev = cf.refs.fetch_sub(1, Ordering::Release);
        if prev == 1 {
            drop(Box::from_raw(this as *mut ClassFactory));
            DLL_REFS.fetch_sub(1, Ordering::Release);
        }
        (prev - 1) as u32
    }

    unsafe extern "system" fn cf_create_instance(
        _this: *mut c_void,
        _outer: *mut c_void,
        _iid: *const GUID,
        out: *mut *mut c_void,
    ) -> HRESULT {
        if !out.is_null() {
            *out = std::ptr::null_mut();
        }
        E_NOINTERFACE
    }

    unsafe extern "system" fn cf_lock_server(_this: *mut c_void, lock: i32) -> HRESULT {
        if lock != 0 {
            DLL_REFS.fetch_add(1, Ordering::Relaxed);
        } else {
            DLL_REFS.fetch_sub(1, Ordering::Release);
        }
        S_OK
    }

    #[no_mangle]
    pub unsafe extern "system" fn DllMain(inst: HMODULE, reason: u32, _reserved: *mut c_void) -> i32 {
        if reason == 1 {
            MODULE_HANDLE = inst;
        }
        1
    }

    #[no_mangle]
    pub unsafe extern "system" fn DllCanUnloadNow() -> HRESULT {
        if DLL_REFS.load(Ordering::Acquire) == 0 {
            S_OK
        } else {
            S_FALSE
        }
    }

    #[no_mangle]
    pub unsafe extern "system" fn DllGetClassObject(
        rclsid: *const GUID,
        riid: *const GUID,
        ppv: *mut *mut c_void,
    ) -> HRESULT {
        if rclsid.is_null() || ppv.is_null() {
            return windows::Win32::Foundation::E_POINTER;
        }
        if *rclsid != CLSID_NEKO_SEND {
            *ppv = std::ptr::null_mut();
            return CLASS_E_CLASSNOTAVAILABLE;
        }
        DLL_REFS.fetch_add(1, Ordering::Relaxed);
        let cf = Box::into_raw(Box::new(ClassFactory {
            vtbl: &CF_VTBL,
            refs: AtomicI32::new(1),
        }));
        let hr = cf_qi(cf as *mut c_void, riid, ppv);
        cf_release(cf as *mut c_void);
        hr
    }

    #[no_mangle]
    pub unsafe extern "system" fn DllRegisterServer() -> HRESULT {
        let mut buf = [0u16; MAX_PATH as usize];
        let n = GetModuleFileNameW(MODULE_HANDLE, &mut buf);
        let dll_path = String::from_utf16_lossy(&buf[..n as usize]);
        let key_path: Vec<u16> = format!("Software\\Classes\\CLSID\\{CLSID_STR}\\InprocServer32\0")
            .encode_utf16()
            .collect();
        let mut hkey = HKEY::default();
        if RegCreateKeyExW(
            HKEY_CURRENT_USER,
            windows::core::PCWSTR(key_path.as_ptr()),
            0,
            None,
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut hkey,
            None,
        )
        .is_ok()
        {
            let val: Vec<u16> = format!("{dll_path}\0").encode_utf16().collect();
            let bytes = std::slice::from_raw_parts(val.as_ptr() as *const u8, val.len() * 2);
            let _ = RegSetValueExW(hkey, None, 0, REG_SZ, Some(bytes));
            let _ = RegCloseKey(hkey);
        }
        S_OK
    }

    #[no_mangle]
    pub unsafe extern "system" fn DllUnregisterServer() -> HRESULT {
        let key_path: Vec<u16> = format!("Software\\Classes\\CLSID\\{CLSID_STR}\0")
            .encode_utf16()
            .collect();
        let _ = RegDeleteTreeW(
            HKEY_CURRENT_USER,
            windows::core::PCWSTR(key_path.as_ptr()),
        );
        S_OK
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting_and_i18n_match_legacy_shell_cpp() {
        assert_eq!(quote_cli_arg(r"C:\My Docs\a.txt"), r#""C:\My Docs\a.txt""#);
        assert_eq!(quote_cli_arg(r#"a"b\"#), r#""a\"b\\""#);
        assert_eq!(localized_menu_label("zh-CN"), "用 nekodrop 发送");
        assert_eq!(localized_menu_label("en-US"), "Send with nekodrop");
        assert_eq!(localized_menu_label("ja-JP"), "nekodropで送信");
    }
}
