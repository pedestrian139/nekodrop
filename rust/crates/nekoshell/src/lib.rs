// SPDX-License-Identifier: GPL-2.0-only
//! Full Win32 Explorer `IExplorerCommand` COM DLL (`CLSID {79AAAA41-782F-4AF2-B937-4A587C77FABE}`).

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
    use super::{localized_menu_label, quote_cli_arg, CLSID_STR};
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicI32, Ordering};
    use windows::core::{GUID, HRESULT, PWSTR};
    use windows::Win32::Foundation::{
        CLASS_E_CLASSNOTAVAILABLE, E_NOINTERFACE, E_NOTIMPL, E_POINTER, HMODULE, MAX_PATH, S_FALSE,
        S_OK,
    };
    use windows::Win32::System::Com::{CoTaskMemAlloc, CoTaskMemFree};
    use windows::Win32::System::LibraryLoader::GetModuleFileNameW;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegGetValueW, RegSetValueExW, HKEY,
        HKEY_CURRENT_USER, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ, RRF_RT_REG_SZ,
    };
    use windows::Win32::UI::Shell::{IShellItemArray, SIGDN_FILESYSPATH};

    const CLSID_NEKO_SEND: GUID = GUID::from_u128(0x79aaaa41_782f_4af2_b937_4a587c77fabe);
    const IID_IUNKNOWN: GUID = GUID::from_u128(0x00000000_0000_0000_c000_000000000046);
    const IID_ICLASS_FACTORY: GUID = GUID::from_u128(0x00000001_0000_0000_c000_000000000046);
    // IExplorerCommand {a08ce4d0-fa25-44ab-b57c-c7b1c323e0b9}
    const IID_IEXPLORER_COMMAND: GUID = GUID::from_u128(0xa08ce4d0_fa25_44ab_b57c_c7b1c323e0b9);

    static DLL_REFS: AtomicI32 = AtomicI32::new(0);
    static mut MODULE_HANDLE: HMODULE = HMODULE(std::ptr::null_mut());

    unsafe fn module_dir() -> String {
        let mut buf = [0u16; MAX_PATH as usize];
        let n = GetModuleFileNameW(MODULE_HANDLE, &mut buf);
        let s = String::from_utf16_lossy(&buf[..n as usize]);
        match s.rfind('\\') {
            Some(pos) => s[..pos].to_string(),
            None => ".".into(),
        }
    }

    unsafe fn alloc_cotask_wstr(s: &str) -> PWSTR {
        let wide: Vec<u16> = s.encode_utf16().chain(std::iter::once(0)).collect();
        let bytes = wide.len() * 2;
        let ptr = CoTaskMemAlloc(bytes) as *mut u16;
        if !ptr.is_null() {
            std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
        }
        PWSTR(ptr)
    }

    unsafe fn read_title_string() -> String {
        let mut buf = [0u16; 96];
        let mut sz = (buf.len() * 2) as u32;
        let subkey: Vec<u16> = "Software\\nekodrop\0".encode_utf16().collect();
        let val_name: Vec<u16> = "SendMenuTitle\0".encode_utf16().collect();
        if RegGetValueW(
            HKEY_CURRENT_USER,
            windows::core::PCWSTR(subkey.as_ptr()),
            windows::core::PCWSTR(val_name.as_ptr()),
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr() as *mut c_void),
            Some(&mut sz),
        )
        .is_ok()
        {
            let s = String::from_utf16_lossy(&buf[..(sz as usize / 2).saturating_sub(1)]);
            if !s.is_empty() {
                return s;
            }
        }
        let lang_name: Vec<u16> = "Language\0".encode_utf16().collect();
        let mut lbuf = [0u16; 16];
        let mut lsz = (lbuf.len() * 2) as u32;
        if RegGetValueW(
            HKEY_CURRENT_USER,
            windows::core::PCWSTR(subkey.as_ptr()),
            windows::core::PCWSTR(lang_name.as_ptr()),
            RRF_RT_REG_SZ,
            None,
            Some(lbuf.as_mut_ptr() as *mut c_void),
            Some(&mut lsz),
        )
        .is_ok()
        {
            let tag = String::from_utf16_lossy(&lbuf[..(lsz as usize / 2).saturating_sub(1)]);
            if !tag.is_empty() {
                return localized_menu_label(&tag).to_string();
            }
        }
        localized_menu_label("zh").to_string()
    }

    #[repr(C)]
    struct ExplorerCommandVtbl {
        query_interface: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        get_title: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut PWSTR) -> HRESULT,
        get_icon: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut PWSTR) -> HRESULT,
        get_tooltip: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut PWSTR) -> HRESULT,
        get_canonical_name: unsafe extern "system" fn(*mut c_void, *mut GUID) -> HRESULT,
        get_state: unsafe extern "system" fn(*mut c_void, *mut c_void, i32, *mut u32) -> HRESULT,
        invoke: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void) -> HRESULT,
        get_flags: unsafe extern "system" fn(*mut c_void, *mut u32) -> HRESULT,
        enum_sub_commands: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
    }

    #[repr(C)]
    struct NekoExplorerCommand {
        vtbl: *const ExplorerCommandVtbl,
        refs: AtomicI32,
    }

    static CMD_VTBL: ExplorerCommandVtbl = ExplorerCommandVtbl {
        query_interface: cmd_qi,
        add_ref: cmd_add_ref,
        release: cmd_release,
        get_title: cmd_get_title,
        get_icon: cmd_get_icon,
        get_tooltip: cmd_get_tooltip,
        get_canonical_name: cmd_get_canonical,
        get_state: cmd_get_state,
        invoke: cmd_invoke,
        get_flags: cmd_get_flags,
        enum_sub_commands: cmd_enum_sub,
    };

    unsafe extern "system" fn cmd_qi(this: *mut c_void, iid: *const GUID, out: *mut *mut c_void) -> HRESULT {
        if out.is_null() || iid.is_null() {
            return E_POINTER;
        }
        let g = *iid;
        if g == IID_IUNKNOWN || g == IID_IEXPLORER_COMMAND {
            *out = this;
            cmd_add_ref(this);
            S_OK
        } else {
            *out = std::ptr::null_mut();
            E_NOINTERFACE
        }
    }

    unsafe extern "system" fn cmd_add_ref(this: *mut c_void) -> u32 {
        let o = &*(this as *const NekoExplorerCommand);
        o.refs.fetch_add(1, Ordering::Relaxed) as u32 + 1
    }

    unsafe extern "system" fn cmd_release(this: *mut c_void) -> u32 {
        let o = &*(this as *const NekoExplorerCommand);
        let prev = o.refs.fetch_sub(1, Ordering::Release);
        if prev == 1 {
            drop(Box::from_raw(this as *mut NekoExplorerCommand));
            DLL_REFS.fetch_sub(1, Ordering::Release);
        }
        (prev - 1) as u32
    }

    unsafe extern "system" fn cmd_get_title(_: *mut c_void, _: *mut c_void, name: *mut PWSTR) -> HRESULT {
        if name.is_null() {
            return E_POINTER;
        }
        *name = alloc_cotask_wstr(&read_title_string());
        S_OK
    }

    unsafe extern "system" fn cmd_get_icon(_: *mut c_void, _: *mut c_void, icon: *mut PWSTR) -> HRESULT {
        if icon.is_null() {
            return E_POINTER;
        }
        let exe = format!("{}\\nekodrop.exe,0", module_dir());
        *icon = alloc_cotask_wstr(&exe);
        S_OK
    }

    unsafe extern "system" fn cmd_get_tooltip(_: *mut c_void, _: *mut c_void, tip: *mut PWSTR) -> HRESULT {
        if !tip.is_null() {
            *tip = PWSTR::null();
        }
        E_NOTIMPL
    }

    unsafe extern "system" fn cmd_get_canonical(_: *mut c_void, guid: *mut GUID) -> HRESULT {
        if guid.is_null() {
            return E_POINTER;
        }
        *guid = CLSID_NEKO_SEND;
        S_OK
    }

    unsafe extern "system" fn cmd_get_state(_: *mut c_void, items: *mut c_void, _: i32, state: *mut u32) -> HRESULT {
        if state.is_null() {
            return E_POINTER;
        }
        if items.is_null() {
            *state = 2; // ECS_HIDDEN
        } else {
            *state = 0; // ECS_ENABLED
        }
        S_OK
    }

    unsafe extern "system" fn cmd_invoke(_: *mut c_void, items: *mut c_void, _: *mut c_void) -> HRESULT {
        if items.is_null() {
            return S_OK;
        }
        let mut paths = Vec::new();
        // Borrow IShellItemArray without decrementing refcount (Borrowed::from_raw keeps ref intact).
        let arr: &IShellItemArray = &*(&items as *const *mut c_void as *const IShellItemArray);
        if let Ok(cnt) = arr.GetCount() {
            for i in 0..cnt {
                if let Ok(item) = arr.GetItemAt(i) {
                    if let Ok(p) = item.GetDisplayName(SIGDN_FILESYSPATH) {
                        if let Ok(s) = p.to_string() {
                            if !s.is_empty() {
                                paths.push(s);
                            }
                        }
                        CoTaskMemFree(Some(p.0 as *const c_void));
                    }
                }
            }
        }
        if !paths.is_empty() {
            let exe = format!("{}\\nekodrop.exe", module_dir());
            let mut cmd = std::process::Command::new(exe);
            cmd.arg("--send");
            for p in &paths {
                let _ = quote_cli_arg(p);
                cmd.arg(p);
            }
            let _ = cmd.spawn();
        }
        S_OK
    }

    unsafe extern "system" fn cmd_get_flags(_: *mut c_void, flags: *mut u32) -> HRESULT {
        if flags.is_null() {
            return E_POINTER;
        }
        *flags = 0;
        S_OK
    }

    unsafe extern "system" fn cmd_enum_sub(_: *mut c_void, out: *mut *mut c_void) -> HRESULT {
        if !out.is_null() {
            *out = std::ptr::null_mut();
        }
        E_NOTIMPL
    }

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
            return E_POINTER;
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
        outer: *mut c_void,
        iid: *const GUID,
        out: *mut *mut c_void,
    ) -> HRESULT {
        if !outer.is_null() {
            return windows::Win32::Foundation::CLASS_E_NOAGGREGATION;
        }
        DLL_REFS.fetch_add(1, Ordering::Relaxed);
        let obj = Box::into_raw(Box::new(NekoExplorerCommand {
            vtbl: &CMD_VTBL,
            refs: AtomicI32::new(1),
        }));
        let hr = cmd_qi(obj as *mut c_void, iid, out);
        cmd_release(obj as *mut c_void);
        hr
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
            return E_POINTER;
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
            let tm_name: Vec<u16> = "ThreadingModel\0".encode_utf16().collect();
            let tm_val: Vec<u16> = "STA\0".encode_utf16().collect();
            let tm_bytes = std::slice::from_raw_parts(tm_val.as_ptr() as *const u8, tm_val.len() * 2);
            let _ = RegSetValueExW(hkey, windows::core::PCWSTR(tm_name.as_ptr()), 0, REG_SZ, Some(tm_bytes));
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
