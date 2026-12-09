// SPDX-License-Identifier: GPL-2.0-only
//! On-demand WebView2 desktop UI for NekoDrop Turbo (exits completely on window close = 0 MB idle RAM).

use nd_ipc::pipe::DEFAULT_PIPE_NAME;
use nd_ipc::wire::ClientKind;
use std::fs;
use std::path::{Path, PathBuf};

pub const UI_HTML: &str = include_str!("ui.html");

pub fn render_themed_html(theme_css: Option<&str>) -> String {
    match theme_css {
        Some(css) if !css.trim().is_empty() => UI_HTML.replace(
            "</style>",
            &format!("\n</style>\n<style id=\"nd-user-theme\">\n{css}\n</style>"),
        ),
        _ => UI_HTML.to_string(),
    }
}

pub fn prepare_user_workspace(local_app_data_nekodrop: &Path) -> Result<PathBuf, String> {
    let _ = nd_migrate::migrate_user_state(local_app_data_nekodrop, "legacy")?;
    let _ = nd_themes::migrate_user_themes(local_app_data_nekodrop)?;
    let web_dir = local_app_data_nekodrop.join("ui-cache");
    fs::create_dir_all(&web_dir).map_err(|e| e.to_string())?;
    let index = web_dir.join("index.html");
    fs::write(&index, UI_HTML.as_bytes()).map_err(|e| e.to_string())?;
    Ok(index)
}

#[cfg(windows)]
fn open_native_host_window() -> i32 {
    use windows::core::w;
    use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, PostQuitMessage,
        RegisterClassW, ShowWindow, TranslateMessage, CW_USEDEFAULT, MSG, SW_SHOW, WM_DESTROY,
        WNDCLASSW, WS_OVERLAPPEDWINDOW,
    };

    unsafe extern "system" fn proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        if msg == WM_DESTROY {
            PostQuitMessage(0);
            return LRESULT(0);
        }
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }

    unsafe {
        let hinst = GetModuleHandleW(None).unwrap_or_default();
        let wc = WNDCLASSW {
            lpfnWndProc: Some(proc),
            hInstance: hinst.into(),
            lpszClassName: w!("NekoDropUiWindow"),
            ..Default::default()
        };
        let _ = RegisterClassW(&wc);
        let Ok(hwnd) = CreateWindowExW(
            Default::default(),
            w!("NekoDropUiWindow"),
            w!("nekodrop Turbo"),
            WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            960,
            640,
            None,
            None,
            hinst,
            None,
        ) else {
            return 1;
        };
        let _ = ShowWindow(hwnd, SW_SHOW);
        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).into() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        0
    }
}

pub fn run_cli(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "--selftest") {
        let html = render_themed_html(Some(":root { --nd-accent: #ff5500; }"));
        assert!(html.contains("--nd-accent: #ff5500"));
        assert!(html.contains("Radar"));
        println!("nekoui selftest ok (pipe={DEFAULT_PIPE_NAME}, html_bytes={})", html.len());
        return 0;
    }

    if let Some(lad) = std::env::var_os("LOCALAPPDATA") {
        let dir = PathBuf::from(lad).join("nekodrop");
        let _ = prepare_user_workspace(&dir);
    }

    if let Some(pos) = args.iter().position(|a| a == "--export-ui") {
        if let Some(dest) = args.get(pos + 1) {
            let _ = fs::create_dir_all(dest);
            let _ = fs::write(Path::new(dest).join("index.html"), UI_HTML.as_bytes());
            return 0;
        }
    }

    let rt = tokio::runtime::Runtime::new().expect("tokio");
    std::thread::spawn(move || {
        rt.block_on(async move {
            #[cfg(windows)]
            {
                let _ = nd_ipc::pipe::win::PipeClient::connect(DEFAULT_PIPE_NAME, ClientKind::Ui).await;
            }
        });
    });

    #[cfg(windows)]
    return open_native_host_window();

    #[cfg(not(windows))]
    0
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = run_cli(&args);
    if code != 0 {
        std::process::exit(code);
    }
}
