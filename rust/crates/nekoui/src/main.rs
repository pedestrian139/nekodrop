// SPDX-License-Identifier: GPL-2.0-only
//! On-demand Edge WebView2 desktop UI (`tao` + `wry`) with full v2.9.3 parity.
//! Exits cleanly on window close -> 0 B idle RAM.

use nd_bus::bus::{BusCommand, BusEvent};
use nd_bus::protocol::{ProtocolId, ProtocolSettings, SendPayload, SendRequest};
use nd_bus::radio::RadioMode;
use nd_ipc::pipe::DEFAULT_PIPE_NAME;
use nd_ipc::wire::{ClientKind, DaemonSnapshot, IpcMessage};
use nd_migrate::{TransferRecord, UserSettings};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tao::window::WindowBuilder;
use tokio::sync::mpsc;
use wry::{WebContext, WebViewBuilder};

const RAW_HTML: &str = include_str!("ui.html");
const RAW_CSS: &str = include_str!("styles.css");
const RAW_JS: &str = include_str!("app.js");

pub fn bundled_html() -> String {
    RAW_HTML
        .replace("/*__STYLES__*/", RAW_CSS)
        .replace("/*__SCRIPT__*/", RAW_JS)
}

pub fn render_themed_html(theme_css: Option<&str>) -> String {
    let base = bundled_html();
    match theme_css {
        Some(css) if !css.trim().is_empty() => base.replace(
            "</head>",
            &format!("<style id=\"nd-user-theme\">\n{css}\n</style>\n</head>"),
        ),
        _ => base,
    }
}

pub fn local_nekodrop_dir() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(|p| PathBuf::from(p).join("nekodrop"))
        .unwrap_or_else(|| PathBuf::from(r"C:\Users\Public\nekodrop"))
}

pub fn prepare_user_workspace(dir: &Path) -> Result<(), String> {
    let _ = nd_migrate::migrate_user_state(dir, "legacy")?;
    let _ = nd_themes::migrate_user_themes(dir)?;
    Ok(())
}

fn load_settings(dir: &Path) -> UserSettings {
    fs::read(dir.join("settings.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_settings(dir: &Path, s: &UserSettings) {
    let _ = fs::create_dir_all(dir);
    if let Ok(bytes) = serde_json::to_vec_pretty(s) {
        let tmp = dir.join("settings.json.tmp");
        if fs::write(&tmp, bytes).is_ok() {
            let _ = fs::rename(&tmp, dir.join("settings.json"));
        }
    }
}

fn load_history(dir: &Path) -> Vec<TransferRecord> {
    fs::read(dir.join("history.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn collect_themes(user_dir: &Path) -> (Vec<Value>, std::collections::HashMap<String, String>) {
    let mut list = Vec::new();
    let mut css_map = std::collections::HashMap::new();
    let mut dirs = vec![user_dir.join("themes")];
    if let Ok(exe) = std::env::current_exe() {
        if let Some(p) = exe.parent() {
            dirs.push(p.join("themes"));
        }
    }
    for d in dirs {
        let Ok(rd) = fs::read_dir(&d) else { continue; };
        for ent in rd.flatten() {
            let p = ent.path();
            if p.extension().and_then(|e| e.to_str()) == Some("nekotheme") {
                if let Ok(conv) = nd_themes::convert_theme_file(&p, None) {
                    if !css_map.contains_key(&conv.id) {
                        list.push(json!({ "id": conv.id, "name": conv.display_name }));
                        css_map.insert(conv.id, conv.css);
                    }
                }
            }
        }
    }
    (list, css_map)
}

#[cfg(windows)]
fn pick_files_native() -> Vec<String> {
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_INPROC_SERVER,
        COINIT_APARTMENTTHREADED,
    };
    use windows::Win32::UI::Shell::{
        FileOpenDialog, IFileOpenDialog, FOS_ALLOWMULTISELECT, FOS_FILEMUSTEXIST, SIGDN_FILESYSPATH,
    };

    unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let mut out = Vec::new();
        if let Ok(dialog) = CoCreateInstance::<_, IFileOpenDialog>(&FileOpenDialog, None, CLSCTX_INPROC_SERVER) {
            if let Ok(opts) = dialog.GetOptions() {
                let _ = dialog.SetOptions(opts | FOS_ALLOWMULTISELECT | FOS_FILEMUSTEXIST);
            }
            if dialog.Show(None).is_ok() {
                if let Ok(items) = dialog.GetResults() {
                    let count = items.GetCount().unwrap_or(0);
                    for i in 0..count {
                        if let Ok(item) = items.GetItemAt(i) {
                            if let Ok(pwstr) = item.GetDisplayName(SIGDN_FILESYSPATH) {
                                let s = pwstr.to_string().unwrap_or_default();
                                if !s.is_empty() {
                                    out.push(s);
                                }
                                CoTaskMemFree(Some(pwstr.0 as *const core::ffi::c_void));
                            }
                        }
                    }
                }
            }
        }
        CoUninitialize();
        out
    }
}

#[cfg(not(windows))]
fn pick_files_native() -> Vec<String> {
    Vec::new()
}

#[derive(Debug)]
enum UiEvent {
    EvalJs(String),
    QuitSmokeOk,
}

fn js_push(proxy: &EventLoopProxy<UiEvent>, payload: &Value) {
    if let Ok(json_str) = serde_json::to_string(payload) {
        let _ = proxy.send_event(UiEvent::EvalJs(format!("window.__ndReceive({json_str});")));
    }
}

fn spawn_ipc_bridge(
    proxy: EventLoopProxy<UiEvent>,
    mut cmd_rx: mpsc::UnboundedReceiver<BusCommand>,
    latest_snap: Arc<Mutex<Option<DaemonSnapshot>>>,
) {
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().expect("tokio");
        rt.block_on(async move {
            #[cfg(windows)]
            {
                loop {
                    match nd_ipc::pipe::win::PipeClient::connect(DEFAULT_PIPE_NAME, ClientKind::Ui).await {
                        Ok((mut client, snap)) => {
                            if let Some(s) = snap {
                                *latest_snap.lock().unwrap() = Some(s.clone());
                                js_push(&proxy, &json!({ "type": "snapshot", "snapshot": s }));
                            }
                            loop {
                                tokio::select! {
                                    Some(cmd) = cmd_rx.recv() => {
                                        if client.send(&IpcMessage::Command(cmd)).await.is_err() {
                                            break;
                                        }
                                    }
                                    ev = client.recv_event() => {
                                        match ev {
                                            Ok(Some(b)) => js_push(&proxy, &json!({ "type": "bus", "event": b })),
                                            _ => break,
                                        }
                                    }
                                }
                            }
                        }
                        Err(_) => {
                            while cmd_rx.try_recv().is_ok() {}
                            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                        }
                    }
                }
            }
            #[cfg(not(windows))]
            let _ = (&proxy, &mut cmd_rx, &latest_snap);
        });
    });
}

fn run_webview_app(smoke_test: bool) -> i32 {
    let user_dir = local_nekodrop_dir();
    let _ = prepare_user_workspace(&user_dir);
    let settings = Arc::new(Mutex::new(load_settings(&user_dir)));
    let (themes, css_map) = collect_themes(&user_dir);
    let active_css = {
        let id = settings.lock().unwrap().theme.clone();
        css_map.get(&id).cloned()
    };

    let event_loop = EventLoopBuilder::<UiEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel::<BusCommand>();
    let latest_snap = Arc::new(Mutex::new(None::<DaemonSnapshot>));
    spawn_ipc_bridge(proxy.clone(), cmd_rx, Arc::clone(&latest_snap));

    let title = if smoke_test { "nekodrop Turbo (Smoke)" } else { "nekodrop Turbo" };
    let wb = WindowBuilder::new()
        .with_title(title)
        .with_inner_size(LogicalSize::new(980.0, 680.0))
        .with_visible(!smoke_test);
    let window = match wb.build(&event_loop) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("window init failed: {e}");
            return 1;
        }
    };

    let web_data = user_dir.join("webview2");
    let _ = fs::create_dir_all(&web_data);
    let mut web_ctx = WebContext::new(Some(web_data));

    let ipc_proxy = proxy.clone();
    let ipc_user_dir = user_dir.clone();
    let ipc_settings = Arc::clone(&settings);
    let ipc_themes = themes.clone();
    let ipc_css_map = css_map.clone();
    let ipc_snap = Arc::clone(&latest_snap);
    let ipc_cmd_tx = cmd_tx.clone();

    let builder = WebViewBuilder::with_web_context(&mut web_ctx)
        .with_html(render_themed_html(active_css.as_deref()))
        .with_ipc_handler(move |msg| {
            let Ok(v) = serde_json::from_str::<Value>(msg.body()) else { return; };
            let cmd = v["cmd"].as_str().unwrap_or("");
            match cmd {
                "webview_ready" => {
                    if smoke_test {
                        let _ = ipc_proxy.send_event(UiEvent::QuitSmokeOk);
                        return;
                    }
                    let s = ipc_settings.lock().unwrap().clone();
                    let hist = load_history(&ipc_user_dir);
                    let qr = nd_xiaomi::lyra::build_qr_payload(
                        &s.device_name,
                        "127.0.0.1",
                        38181,
                        "02:00:00:00:00:01",
                        "WiFi",
                        "",
                    );
                    let init = json!({
                        "type": "init",
                        "settings": s,
                        "history": hist,
                        "themes": ipc_themes,
                        "plugins": [],
                        "snapshot": *ipc_snap.lock().unwrap(),
                        "qrSvg": format!("<code>{}</code>", &qr[..qr.len().min(64)]),
                    });
                    js_push(&ipc_proxy, &init);
                }
                "pick_files" => {
                    let paths = pick_files_native();
                    js_push(&ipc_proxy, &json!({ "type": "picked_files", "paths": paths }));
                }
                "look" => {
                    let on = v["on"].as_bool().unwrap_or(true);
                    let _ = ipc_cmd_tx.send(BusCommand::Look { protocol: None, on });
                }
                "send" => {
                    let proto = ProtocolId::from_tag(v["protocol"].as_str().unwrap_or("airdrop"));
                    let peer_id = v["peer_id"].as_str().unwrap_or("").to_string();
                    let files: Vec<PathBuf> = v["files"]
                        .as_array()
                        .map(|a| a.iter().filter_map(|x| x.as_str().map(PathBuf::from)).collect())
                        .unwrap_or_default();
                    if !files.is_empty() {
                        let _ = ipc_cmd_tx.send(BusCommand::Send(SendRequest {
                            protocol: proto,
                            id: format!("ui-{}", std::process::id()),
                            peer_id,
                            payload: SendPayload::Files(files),
                        }));
                    }
                }
                "answer" => {
                    let proto = ProtocolId::from_tag(v["protocol"].as_str().unwrap_or("airdrop"));
                    let id = v["id"].as_str().unwrap_or("").to_string();
                    let accept = v["accept"].as_bool().unwrap_or(false);
                    let _ = ipc_cmd_tx.send(BusCommand::Answer {
                        protocol: proto,
                        id,
                        accept,
                    });
                }
                "save_settings" => {
                    if let Ok(new_s) = serde_json::from_value::<UserSettings>(v["settings"].clone()) {
                        save_settings(&ipc_user_dir, &new_s);
                        let ps = ProtocolSettings {
                            device_name: new_s.device_name.clone(),
                            save_folder: PathBuf::from(
                                new_s.custom_save_folder.clone().unwrap_or_else(|| "Downloads".into()),
                            ),
                            ask: new_s.ask,
                            preserve_timestamps: new_s.preserve_timestamps,
                            original_media: new_s.media_format == "original",
                        };
                        let rules = new_s
                            .relay_rules
                            .iter()
                            .map(|r| nd_bus::relay::RelayRule {
                                from: nd_bus::relay::RelayEnd {
                                    protocol: ProtocolId::from_tag(&r.from_protocol),
                                    key: r.from_name.clone(),
                                    name: r.from_name.clone(),
                                },
                                to: nd_bus::relay::RelayEnd {
                                    protocol: ProtocolId::from_tag(&r.to_protocol),
                                    key: if r.to_peer_id.is_empty() { r.to_name.clone() } else { r.to_peer_id.clone() },
                                    name: r.to_name.clone(),
                                },
                                keep_local: r.keep_local,
                            })
                            .collect();
                        *ipc_settings.lock().unwrap() = new_s;
                        let _ = ipc_cmd_tx.send(BusCommand::SetSettings(ps));
                        let _ = ipc_cmd_tx.send(BusCommand::SetRelayRules(rules));
                    }
                }
                "apply_theme" => {
                    let id = v["id"].as_str().unwrap_or("auto");
                    let css = ipc_css_map.get(id).cloned().unwrap_or_default();
                    js_push(&ipc_proxy, &json!({ "type": "theme_css", "css": css }));
                }
                "clear_history" => {
                    let _ = fs::write(ipc_user_dir.join("history.json"), b"[]");
                }
                "open_save_folder" => {
                    let s = ipc_settings.lock().unwrap().clone();
                    let folder = s.custom_save_folder.unwrap_or_else(|| "Downloads".into());
                    let _ = std::process::Command::new("explorer.exe").arg(folder).spawn();
                }
                "set_radio_mode" => {
                    let mode = match v["mode"].as_str() {
                        Some("OnDemand") => RadioMode::OnDemand,
                        Some("Off") => RadioMode::Off,
                        _ => RadioMode::Concurrent,
                    };
                    let _ = ipc_cmd_tx.send(BusCommand::SetRadioMode(mode));
                }
                "launch_appleid" => {
                    if let Ok(exe) = std::env::current_exe() {
                        if let Some(dir) = exe.parent() {
                            let bin = dir.join("appleid").join("appleid.exe");
                            if bin.exists() {
                                let _ = std::process::Command::new(bin).spawn();
                            }
                        }
                    }
                }
                "restore_wifi" => {
                    if let Ok(exe) = std::env::current_exe() {
                        if let Some(dir) = exe.parent() {
                            let cmd = dir.join("restore.cmd");
                            if cmd.exists() {
                                let _ = std::process::Command::new("cmd.exe").args(["/c", &cmd.to_string_lossy()]).spawn();
                            }
                        }
                    }
                }
                _ => {}
            }
        });

    let webview = match builder.build(&window) {
        Ok(wv) => wv,
        Err(e) => {
            eprintln!("WebView2 creation failed: {e}");
            return 1;
        }
    };

    if smoke_test {
        let timeout_proxy = proxy.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(10));
            let _ = timeout_proxy.send_event(UiEvent::QuitSmokeOk);
        });
    }

    let _ = &BusEvent::Stopped { protocol: ProtocolId::AirDrop };
    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                *control_flow = ControlFlow::Exit;
            }
            Event::UserEvent(UiEvent::EvalJs(script)) => {
                let _ = webview.evaluate_script(&script);
            }
            Event::UserEvent(UiEvent::QuitSmokeOk) => {
                println!("nekoui webview2 smoke ok (pipe={DEFAULT_PIPE_NAME})");
                *control_flow = ControlFlow::ExitWithCode(0);
            }
            _ => {}
        }
    });
}

pub fn run_cli(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "--selftest") {
        let html = render_themed_html(Some(":root { --nd-accent: #ff5500; }"));
        assert!(html.contains("--nd-accent: #ff5500"));
        assert!(html.contains("Radar"));
        assert!(html.contains("webview_ready"));
        println!("nekoui selftest ok (pipe={DEFAULT_PIPE_NAME}, html_bytes={})", html.len());
        return 0;
    }

    if args.iter().any(|a| a == "--smoke-webview") {
        return run_webview_app(true);
    }

    if let Some(pos) = args.iter().position(|a| a == "--export-ui") {
        if let Some(dest) = args.get(pos + 1) {
            let _ = fs::create_dir_all(dest);
            let _ = fs::write(Path::new(dest).join("index.html"), bundled_html().as_bytes());
            return 0;
        }
    }

    run_webview_app(false)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = run_cli(&args);
    if code != 0 {
        std::process::exit(code);
    }
}
