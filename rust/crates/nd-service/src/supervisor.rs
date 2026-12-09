// SPDX-License-Identifier: GPL-2.0-only
//! Supervises the real hardware-proven C++ radio binary (`radio/<exe>`), `awdld.exe`,
//! mode transitions (`Concurrent` / `OnDemand` / `Off`), and legacy `\\.\pipe\nekodrop`.

use crate::hw::{detect_wifi_cards, load_service_config, DetectedCard};
use nd_bus::bus::{BusCommand, BusEvent, EventBus};
use nd_bus::radio::{RadioLifecycle, RadioMode, RadioStatus};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{watch, Mutex};

pub struct HardwareSupervisor {
    install_dir: PathBuf,
    program_data_dir: PathBuf,
    bus: EventBus,
    state: Mutex<SupervisorInner>,
}

struct SupervisorInner {
    effective_mode: RadioMode,
    card: Option<DetectedCard>,
    radio_child: Option<Child>,
    awdl_child: Option<Child>,
    status: RadioStatus,
}

impl HardwareSupervisor {
    pub fn new(install_dir: PathBuf, program_data_dir: PathBuf, bus: EventBus) -> Arc<Self> {
        let cfg = load_service_config(&program_data_dir);
        let req_mode = match cfg.mode.as_str() {
            "OnDemand" => RadioMode::OnDemand,
            "Off" => RadioMode::Off,
            _ => RadioMode::Concurrent,
        };
        let cards = detect_wifi_cards();
        let first = cards.into_iter().next();
        let (card_name, eff_mode, vendor) = if let Some(ref c) = first {
            if let Some(ref m) = c.matched {
                let eff = if req_mode == RadioMode::Concurrent && !m.supports_concurrent {
                    RadioMode::OnDemand
                } else {
                    req_mode
                };
                (m.family_name.clone(), eff, Some(m.vendor))
            } else {
                ("Unknown".into(), req_mode, None)
            }
        } else {
            ("No supported card".into(), req_mode, None)
        };

        let status = RadioStatus {
            vendor,
            card_name,
            mode: req_mode,
            effective_mode: eff_mode,
            lifecycle: RadioLifecycle::Off,
            channel: cfg.start_channel,
            wifi: "Ready".into(),
            ssid: String::new(),
            deaf: false,
            detail: None,
            concurrent_fallback: None,
        };

        Arc::new(Self {
            install_dir,
            program_data_dir,
            bus,
            state: Mutex::new(SupervisorInner {
                effective_mode: eff_mode,
                card: first,
                radio_child: None,
                awdl_child: None,
                status,
            }),
        })
    }

    pub async fn status(&self) -> RadioStatus {
        self.state.lock().await.status.clone()
    }

    /// Launches `<install_dir>/radio/<exe_name>` and `<install_dir>/awdld.exe` when present on disk.
    pub async fn start_radio_if_present(&self) -> Result<(), String> {
        let mut st = self.state.lock().await;
        if st.effective_mode == RadioMode::Off {
            return Ok(());
        }
        let Some(ref card) = st.card else {
            return Ok(());
        };
        if !card.bound_to_proxy {
            return Ok(());
        }
        let Some(ref matched) = card.matched else {
            return Ok(());
        };
        let radio_bin = self.install_dir.join("radio").join(matched.exe_name);
        if !radio_bin.exists() {
            return Ok(());
        }
        let cfg = load_service_config(&self.program_data_dir);
        let mut cmd = Command::new(&radio_bin);
        cmd.args(&matched.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if !cfg.country.is_empty() {
            cmd.arg("--country").arg(&cfg.country);
        }
        if let Ok(child) = cmd.spawn() {
            st.radio_child = Some(child);
            st.status.lifecycle = RadioLifecycle::On;
            let awdl = self.install_dir.join("awdld.exe");
            if awdl.exists() {
                if let Ok(ac) = Command::new(&awdl)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                {
                    st.awdl_child = Some(ac);
                }
            }
            self.bus.publish(BusEvent::Radio(st.status.clone()));
        }
        Ok(())
    }

    pub async fn stop_all(&self) {
        let mut st = self.state.lock().await;
        if let Some(mut c) = st.awdl_child.take() {
            let _ = c.kill().await;
        }
        if let Some(mut c) = st.radio_child.take() {
            let _ = c.kill().await;
        }
        st.status.lifecycle = RadioLifecycle::Off;
        self.bus.publish(BusEvent::Radio(st.status.clone()));
    }
}

/// Runs the legacy JSON-line pipe `\\.\pipe\nekodrop` alongside `\\.\pipe\nekodrop-turbo`
/// so `report.ps1` and existing diagnostic scripts continue to work unchanged.
#[cfg(windows)]
pub async fn run_legacy_pipe(sup: Arc<HardwareSupervisor>, bus: EventBus, mut stop: watch::Receiver<bool>) {
    use tokio::net::windows::named_pipe::ServerOptions;
    let pipe_name = r"\\.\pipe\nekodrop";
    let Ok(mut server) = ServerOptions::new().first_pipe_instance(true).create(pipe_name) else {
        return;
    };
    loop {
        tokio::select! {
            _ = stop.changed() => break,
            res = server.connect() => {
                if res.is_err() { break; }
                let conn = server;
                let Ok(next) = ServerOptions::new().create(pipe_name) else { break; };
                server = next;
                let s = Arc::clone(&sup);
                let b = bus.clone();
                tokio::spawn(async move {
                    let (rd, mut wr) = tokio::io::split(conn);
                    let mut reader = BufReader::new(rd);
                    let snap = s.status().await;
                    let init = json!({
                        "event": "state",
                        "card": snap.card_name,
                        "mode": format!("{:?}", snap.mode),
                        "channel": snap.channel,
                        "state": format!("{:?}", snap.lifecycle),
                    })
                    .to_string()
                        + "\n";
                    let _ = wr.write_all(init.as_bytes()).await;
                    let mut line = String::new();
                    while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                        if let Ok(v) = serde_json::from_str::<Value>(line.trim()) {
                            match v["do"].as_str() {
                                Some("status") => {
                                    let st = s.status().await;
                                    let resp = json!({
                                        "event": "state",
                                        "card": st.card_name,
                                        "mode": format!("{:?}", st.mode),
                                        "channel": st.channel,
                                    })
                                    .to_string()
                                        + "\n";
                                    let _ = wr.write_all(resp.as_bytes()).await;
                                }
                                Some("mode") => {
                                    let m = match v["mode"].as_str() {
                                        Some("ondemand") => RadioMode::OnDemand,
                                        Some("off") => RadioMode::Off,
                                        _ => RadioMode::Concurrent,
                                    };
                                    let _ = b.dispatch(BusCommand::SetRadioMode(m)).await;
                                }
                                Some("stop") => s.stop_all().await,
                                _ => {}
                            }
                        }
                        line.clear();
                    }
                });
            }
        }
    }
}

pub fn run_give_back(install_dir: &Path) -> i32 {
    let restore = install_dir.join("restore.ps1");
    if restore.exists() {
        let _ = std::process::Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                &restore.to_string_lossy(),
            ])
            .status();
    }
    println!("nekod: card hand-back complete");
    0
}
