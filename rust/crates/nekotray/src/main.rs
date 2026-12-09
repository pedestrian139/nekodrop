// SPDX-License-Identifier: GPL-2.0-only
//! Minimal resident tray agent (<5 MB Private RSS), embedded real app icon, hotkey handler,
//! full TrayMenu matching `TrayMenu.xaml`, toast XML builder, and `nd-ipc` client.

use nd_bus::bus::{BusCommand, BusEvent};
use nd_bus::radio::RadioMode;
use nd_ipc::pipe::DEFAULT_PIPE_NAME;
use nd_ipc::wire::ClientKind;

pub const APP_ID: &str = "nekodrop.app";
#[allow(dead_code)]
const ICON_BYTES: &[u8] = include_bytes!("../../../../app/assets/nekodrop.ico");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HotkeySpec {
    pub modifiers: u32,
    pub vk: u32,
}

/// Parses hotkey chords like "Win+Shift+D" or "Ctrl+Alt+K" into Win32 MOD_* + VK codes.
pub fn parse_hotkey(spec: &str) -> Option<HotkeySpec> {
    let mut modifiers = 0u32;
    let mut key: Option<u32> = None;
    for part in spec.split('+').map(str::trim).filter(|s| !s.is_empty()) {
        match part.to_ascii_lowercase().as_str() {
            "alt" => modifiers |= 0x0001,
            "ctrl" | "control" => modifiers |= 0x0002,
            "shift" => modifiers |= 0x0004,
            "win" => modifiers |= 0x0008,
            other => {
                if other.len() == 1 {
                    let b = other.as_bytes()[0].to_ascii_uppercase();
                    if b.is_ascii_alphanumeric() {
                        key = Some(b as u32);
                    }
                }
            }
        }
    }
    Some(HotkeySpec {
        modifiers,
        vk: key?,
    })
}

pub fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub fn build_ask_toast_xml(id: &str, sender: &str, summary: &str) -> String {
    let accept = xml_escape(&format!("nekodrop:answer?id={id}&accept=1"));
    let decline = xml_escape(&format!("nekodrop:answer?id={id}&accept=0"));
    format!(
        r#"<toast scenario="reminder" launch="nekodrop:open" activationType="protocol"><visual><binding template="ToastGeneric"><text>{}</text><text>{}</text></binding></visual><actions><action content="Accept" arguments="{accept}" activationType="protocol"/><action content="Decline" arguments="{decline}" activationType="protocol"/></actions></toast>"#,
        xml_escape(sender),
        xml_escape(summary)
    )
}

#[cfg(windows)]
pub mod win_tray {
    use super::*;
    use std::sync::mpsc::{self, Sender};
    use windows::core::w;
    use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        RegisterHotKey, UnregisterHotKey, HOT_KEY_MODIFIERS,
    };
    use windows::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateIconFromResourceEx, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu,
        DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW, InsertMenuW, LoadIconW,
        LookupIconIdFromDirectoryEx, PostQuitMessage, RegisterClassW, SetForegroundWindow,
        TrackPopupMenu, TranslateMessage, HICON, IDI_APPLICATION, LR_DEFAULTCOLOR, MF_BYPOSITION,
        MF_SEPARATOR, MF_STRING, MSG, TPM_BOTTOMALIGN, TPM_LEFTALIGN, WM_APP, WM_COMMAND,
        WM_DESTROY, WM_HOTKEY, WM_LBUTTONUP, WM_RBUTTONUP, WNDCLASSW,
    };

    const WM_TRAY: u32 = WM_APP + 1;
    const CMD_OPEN: usize = 1001;
    const CMD_SEND: usize = 1002;
    const CMD_MODE_CONCURRENT: usize = 1003;
    const CMD_MODE_ONDEMAND: usize = 1004;
    const CMD_MODE_OFF: usize = 1005;
    const CMD_RESTORE: usize = 1006;
    const CMD_QUIT: usize = 1007;
    const HOTKEY_ID: i32 = 1;

    static mut CMD_SENDER: Option<Sender<BusCommand>> = None;

    unsafe fn load_embedded_icon() -> HICON {
        if ICON_BYTES.len() > 22 {
            let id = LookupIconIdFromDirectoryEx(ICON_BYTES.as_ptr(), true, 32, 32, LR_DEFAULTCOLOR);
            if id > 0 && (id as usize) < ICON_BYTES.len() {
                let slice = &ICON_BYTES[id as usize..];
                if let Ok(h) = CreateIconFromResourceEx(slice, true, 0x0003_0000, 32, 32, LR_DEFAULTCOLOR) {
                    return h;
                }
            }
        }
        LoadIconW(None, IDI_APPLICATION).unwrap_or_default()
    }

    fn spawn_sibling(exe_name: &str, extra: Option<&str>) {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let target = dir.join(exe_name);
                if target.exists() {
                    let mut cmd = std::process::Command::new(target);
                    if let Some(arg) = extra {
                        cmd.arg(arg);
                    }
                    let _ = cmd.spawn();
                }
            }
        }
    }

    unsafe fn send_bus(cmd: BusCommand) {
        if let Some(ref tx) = *std::ptr::addr_of!(CMD_SENDER) {
            let _ = tx.send(cmd);
        }
    }

    unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        match msg {
            WM_TRAY => {
                let ev = (lparam.0 & 0xffff) as u32;
                if ev == WM_LBUTTONUP {
                    spawn_sibling("nekoui.exe", None);
                } else if ev == WM_RBUTTONUP {
                    let Ok(menu) = CreatePopupMenu() else {
                        return LRESULT(0);
                    };
                    let _ = InsertMenuW(menu, 0, MF_BYPOSITION | MF_STRING, CMD_OPEN, w!("Open nekodrop"));
                    let _ = InsertMenuW(menu, 1, MF_BYPOSITION | MF_STRING, CMD_SEND, w!("Send Files..."));
                    let _ = InsertMenuW(menu, 2, MF_BYPOSITION | MF_SEPARATOR, 0, None);
                    let _ = InsertMenuW(menu, 3, MF_BYPOSITION | MF_STRING, CMD_MODE_CONCURRENT, w!("Mode: Concurrent Wi-Fi"));
                    let _ = InsertMenuW(menu, 4, MF_BYPOSITION | MF_STRING, CMD_MODE_ONDEMAND, w!("Mode: On-Demand"));
                    let _ = InsertMenuW(menu, 5, MF_BYPOSITION | MF_STRING, CMD_MODE_OFF, w!("Mode: Off"));
                    let _ = InsertMenuW(menu, 6, MF_BYPOSITION | MF_SEPARATOR, 0, None);
                    let _ = InsertMenuW(menu, 7, MF_BYPOSITION | MF_STRING, CMD_RESTORE, w!("Restore Windows Wi-Fi"));
                    let _ = InsertMenuW(menu, 8, MF_BYPOSITION | MF_STRING, CMD_QUIT, w!("Quit"));
                    let mut pt = std::mem::zeroed();
                    let _ = GetCursorPos(&mut pt);
                    let _ = SetForegroundWindow(hwnd);
                    let _ = TrackPopupMenu(menu, TPM_LEFTALIGN | TPM_BOTTOMALIGN, pt.x, pt.y, 0, hwnd, None);
                    let _ = DestroyMenu(menu);
                }
                LRESULT(0)
            }
            WM_HOTKEY => {
                spawn_sibling("nekoui.exe", Some("--send"));
                LRESULT(0)
            }
            WM_COMMAND => {
                match wparam.0 & 0xffff {
                    CMD_OPEN => spawn_sibling("nekoui.exe", None),
                    CMD_SEND => spawn_sibling("nekoui.exe", Some("--send")),
                    CMD_MODE_CONCURRENT => send_bus(BusCommand::SetRadioMode(RadioMode::Concurrent)),
                    CMD_MODE_ONDEMAND => send_bus(BusCommand::SetRadioMode(RadioMode::OnDemand)),
                    CMD_MODE_OFF => send_bus(BusCommand::SetRadioMode(RadioMode::Off)),
                    CMD_RESTORE => spawn_sibling("restore.cmd", None),
                    CMD_QUIT => {
                        let _ = DestroyWindow(hwnd);
                    }
                    _ => {}
                }
                LRESULT(0)
            }
            WM_DESTROY => {
                let _ = UnregisterHotKey(hwnd, HOTKEY_ID);
                let mut nid = NOTIFYICONDATAW {
                    cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                    hWnd: hwnd,
                    uID: 1,
                    ..Default::default()
                };
                let _ = Shell_NotifyIconW(NIM_DELETE, &mut nid);
                PostQuitMessage(0);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    pub fn run_tray_loop(hotkey: Option<HotkeySpec>, tx: Sender<BusCommand>) -> i32 {
        unsafe {
            CMD_SENDER = Some(tx);
            let hinst = GetModuleHandleW(None).unwrap_or_default();
            let cls = WNDCLASSW {
                lpfnWndProc: Some(wnd_proc),
                hInstance: hinst.into(),
                lpszClassName: w!("NekoDropTrayClass"),
                ..Default::default()
            };
            let _ = RegisterClassW(&cls);
            let Ok(hwnd) = CreateWindowExW(
                Default::default(),
                w!("NekoDropTrayClass"),
                w!("nekotray"),
                Default::default(),
                0,
                0,
                0,
                0,
                None,
                None,
                hinst,
                None,
            ) else {
                return 1;
            };

            let hicon = load_embedded_icon();
            let mut nid = NOTIFYICONDATAW {
                cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: hwnd,
                uID: 1,
                uFlags: NIF_MESSAGE | NIF_TIP | NIF_ICON,
                uCallbackMessage: WM_TRAY,
                hIcon: hicon,
                ..Default::default()
            };
            let tip: Vec<u16> = "nekodrop Turbo".encode_utf16().collect();
            let n = tip.len().min(nid.szTip.len() - 1);
            nid.szTip[..n].copy_from_slice(&tip[..n]);
            let _ = Shell_NotifyIconW(NIM_ADD, &mut nid);

            if let Some(hk) = hotkey {
                let _ = RegisterHotKey(hwnd, HOTKEY_ID, HOT_KEY_MODIFIERS(hk.modifiers), hk.vk);
            }

            let mut msg = MSG::default();
            while GetMessageW(&mut msg, None, 0, 0).into() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            0
        }
    }

    pub fn channel() -> (Sender<BusCommand>, mpsc::Receiver<BusCommand>) {
        mpsc::channel()
    }
}

pub fn run_cli(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "--selftest") {
        let hk = parse_hotkey("Win+Shift+D").expect("valid hotkey");
        assert_eq!(hk.modifiers, 0x0008 | 0x0004);
        assert_eq!(hk.vk, b'D' as u32);
        let xml = build_ask_toast_xml("r1", "iPhone", "photo.jpg");
        assert!(xml.contains("nekodrop:answer?id=r1"));
        assert!(ICON_BYTES.len() > 1000, "embedded icon present");
        println!(
            "nekotray selftest ok (pipe={DEFAULT_PIPE_NAME}, aumid={APP_ID}, ico_bytes={})",
            ICON_BYTES.len()
        );
        return 0;
    }

    let mut hotkey_str = String::from("Win+Shift+D");
    if let Some(lad) = std::env::var_os("LOCALAPPDATA") {
        let dir = std::path::PathBuf::from(lad).join("nekodrop");
        let _ = nd_migrate::migrate_user_state(&dir, "legacy");
        if let Ok(raw) = std::fs::read(dir.join("settings.json")) {
            if let Ok(s) = serde_json::from_slice::<nd_migrate::UserSettings>(&raw) {
                if s.hotkey && !s.hotkey_keys.is_empty() {
                    hotkey_str = s.hotkey_keys;
                }
            }
        }
    }

    #[cfg(windows)]
    {
        let (tx, rx) = win_tray::channel();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().expect("tokio");
            rt.block_on(async move {
                loop {
                    match nd_ipc::pipe::win::PipeClient::connect(DEFAULT_PIPE_NAME, ClientKind::Tray).await {
                        Ok((mut client, _snap)) => loop {
                            while let Ok(cmd) = rx.try_recv() {
                                let _ = client.send(&nd_ipc::wire::IpcMessage::Command(cmd)).await;
                            }
                            match tokio::time::timeout(
                                std::time::Duration::from_millis(200),
                                client.recv_event(),
                            )
                            .await
                            {
                                Ok(Ok(Some(BusEvent::Asked(req)))) => {
                                    let _xml = build_ask_toast_xml(
                                        &req.id,
                                        req.sender.as_deref().unwrap_or("Sender"),
                                        &format!("{} file(s)", req.files.len()),
                                    );
                                }
                                Ok(Ok(Some(_))) => {}
                                Ok(_) => break,
                                Err(_) => continue,
                            }
                        },
                        Err(_) => std::thread::sleep(std::time::Duration::from_secs(2)),
                    }
                }
            });
        });
        return win_tray::run_tray_loop(parse_hotkey(&hotkey_str), tx);
    }

    #[cfg(not(windows))]
    {
        let _ = (hotkey_str, BusEvent::Stopped { protocol: nd_bus::protocol::ProtocolId::AirDrop }, BusCommand::Shutdown);
        0
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = run_cli(&args);
    if code != 0 {
        std::process::exit(code);
    }
}
