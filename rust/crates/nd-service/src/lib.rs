// SPDX-License-Identifier: GPL-2.0-only
//! NekoDrop Turbo Windows SCM (`NekoDropService`) & CLI entrypoint (`nekod.exe`).

pub mod airdrop_proto;
pub mod catalog;
pub mod daemon;
pub mod hw;
pub mod supervisor;

use daemon::{DaemonOptions, ServiceDaemon};
use nd_bus::protocol::ProtocolSettings;
use std::path::PathBuf;
use tokio::sync::watch;

pub fn default_settings() -> ProtocolSettings {
    let device_name = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "NekoDrop-PC".into());
    let save_folder = std::env::var_os("USERPROFILE")
        .map(|p| PathBuf::from(p).join("Downloads"))
        .unwrap_or_else(|| PathBuf::from(r"C:\Users\Public\Downloads"));
    ProtocolSettings {
        device_name,
        save_folder,
        ask: true,
        preserve_timestamps: false,
        original_media: false,
    }
}

pub fn run_cli(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "--selftest") {
        match catalog::run_self_test() {
            Ok(msg) => {
                println!("{msg}");
                return 0;
            }
            Err(e) => {
                eprintln!("FAIL: {e}");
                return 1;
            }
        }
    }

    if args.iter().any(|a| a == "--dump-radio-launches") {
        for line in catalog::dump_radio_launches() {
            println!("{line}");
        }
        return 0;
    }

    if args.iter().any(|a| a == "--give-back") {
        let opts = DaemonOptions::default();
        return supervisor::run_give_back(&opts.install_dir);
    }

    if args.iter().any(|a| a == "--status") {
        let opts = DaemonOptions::default();
        let cards = hw::detect_wifi_cards();
        let cfg = hw::load_service_config(&opts.program_data_dir);
        println!(
            "nekod status: pipe={}, program_data={}, profiles={}, mode={}, ch={}",
            opts.pipe_name,
            opts.program_data_dir.display(),
            catalog::total_profile_count(),
            cfg.mode,
            cfg.start_channel,
        );
        if cards.is_empty() {
            println!("card: none found");
        } else {
            for c in cards {
                let fam = c.matched.as_ref().map(|m| m.family_name.as_str()).unwrap_or("Unknown");
                println!(
                    "card: {}\n  desc: {}\n  driver service: {}, taken by nekodrop: {}, profile: {}",
                    c.instance_id, c.description, c.service, c.bound_to_proxy, fam
                );
            }
        }
        return 0;
    }

    if args.iter().any(|a| a == "--foreground") {
        return run_foreground();
    }

    #[cfg(windows)]
    {
        if !try_run_windows_service() {
            return run_foreground();
        }
        return 0;
    }

    #[cfg(not(windows))]
    run_foreground()
}

fn run_foreground() -> i32 {
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    let opts = DaemonOptions::default();
    let daemon = ServiceDaemon::new(&opts);
    let (stop_tx, stop_rx) = watch::channel(false);

    rt.spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = stop_tx.send(true);
    });

    if let Err(e) = rt.block_on(daemon.start_all(&opts, default_settings(), stop_rx)) {
        eprintln!("nekod error: {e}");
        return 1;
    }
    0
}

#[cfg(windows)]
static SCM_STOP: std::sync::OnceLock<watch::Sender<bool>> = std::sync::OnceLock::new();
#[cfg(windows)]
static mut STATUS_HANDLE: windows::Win32::System::Services::SERVICE_STATUS_HANDLE =
    windows::Win32::System::Services::SERVICE_STATUS_HANDLE(std::ptr::null_mut());

#[cfg(windows)]
unsafe extern "system" fn service_ctrl_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut core::ffi::c_void,
    _context: *mut core::ffi::c_void,
) -> u32 {
    use windows::Win32::System::Services::{
        SetServiceStatus, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_STATUS,
        SERVICE_STOP_PENDING, SERVICE_WIN32_OWN_PROCESS,
    };
    if control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN {
        let st = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: SERVICE_STOP_PENDING,
            dwControlsAccepted: 0,
            dwWin32ExitCode: 0,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: 5000,
        };
        let _ = SetServiceStatus(STATUS_HANDLE, &st);
        if let Some(tx) = SCM_STOP.get() {
            let _ = tx.send(true);
        }
    }
    0
}

#[cfg(windows)]
unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows::core::PWSTR) {
    use windows::core::w;
    use windows::Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SetServiceStatus, SERVICE_ACCEPT_SHUTDOWN,
        SERVICE_ACCEPT_STOP, SERVICE_RUNNING, SERVICE_STATUS, SERVICE_STOPPED,
        SERVICE_WIN32_OWN_PROCESS,
    };
    let Ok(handle) = RegisterServiceCtrlHandlerExW(
        w!("NekoDropService"),
        Some(service_ctrl_handler),
        None,
    ) else {
        return;
    };
    STATUS_HANDLE = handle;
    let running = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: SERVICE_RUNNING,
        dwControlsAccepted: SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 0,
    };
    let _ = SetServiceStatus(handle, &running);

    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    let opts = DaemonOptions::default();
    let daemon = ServiceDaemon::new(&opts);
    let (stop_tx, stop_rx) = watch::channel(false);
    let _ = SCM_STOP.set(stop_tx);
    let _ = rt.block_on(daemon.start_all(&opts, default_settings(), stop_rx));

    let stopped = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: SERVICE_STOPPED,
        dwControlsAccepted: 0,
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 0,
    };
    let _ = SetServiceStatus(handle, &stopped);
}

#[cfg(windows)]
fn try_run_windows_service() -> bool {
    use windows::core::PWSTR;
    use windows::Win32::System::Services::{StartServiceCtrlDispatcherW, SERVICE_TABLE_ENTRYW};
    let mut name: Vec<u16> = "NekoDropService\0".encode_utf16().collect();
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(name.as_mut_ptr()),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr()).is_ok() }
}
