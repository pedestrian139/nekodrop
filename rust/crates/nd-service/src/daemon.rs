// SPDX-License-Identifier: GPL-2.0-only
//! Core `ServiceDaemon` coordinating EventBus, all 6 protocols, RelayGraph, PluginHost, Radio HAL, and nd-ipc.

use crate::airdrop_proto::AirDropProtocol;
use crate::supervisor::HardwareSupervisor;
use nd_bus::bus::{BusCommand, BusEvent, EventBus};
use nd_bus::plugin::PluginHost;
use nd_bus::protocol::{Protocol, ProtocolSettings};
use nd_bus::radio::{RadioLifecycle, RadioMode, RadioStatus};
use nd_bus::relay::RelayGraph;
use nd_huawei::HuaweiProtocol;
use nd_ipc::pipe::win::PipeServer;
use nd_ipc::pipe::DEFAULT_PIPE_NAME;
use nd_ipc::wire::DaemonSnapshot;
use nd_localsend::LocalSendProtocol;
use nd_mta::MtaProtocol;
use nd_quickshare::QuickShareProtocol;
use nd_xiaomi::XiaomiProtocol;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use tokio::sync::{mpsc, watch, Mutex};

pub struct DaemonOptions {
    pub pipe_name: String,
    pub install_dir: PathBuf,
    pub program_data_dir: PathBuf,
    pub local_app_data_dir: PathBuf,
    pub bind_ephemeral_ports: bool,
    pub enable_legacy_pipe: bool,
}

impl Default for DaemonOptions {
    fn default() -> Self {
        let pd = std::env::var_os("ProgramData")
            .map(|p| PathBuf::from(p).join("nekodrop"))
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData\nekodrop"));
        let lad = std::env::var_os("LOCALAPPDATA")
            .map(|p| PathBuf::from(p).join("nekodrop"))
            .unwrap_or_else(|| PathBuf::from(r"C:\Users\Public\nekodrop"));
        let inst = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from(r"C:\Program Files\nekodrop"));
        Self {
            pipe_name: DEFAULT_PIPE_NAME.to_string(),
            install_dir: inst,
            program_data_dir: pd,
            local_app_data_dir: lad,
            bind_ephemeral_ports: false,
            enable_legacy_pipe: true,
        }
    }
}

pub struct ServiceDaemon {
    pub bus: EventBus,
    pub protocols: Vec<Arc<dyn Protocol>>,
    pub relay: Arc<RelayGraph>,
    pub plugins: PluginHost,
    pub supervisor: Arc<HardwareSupervisor>,
    pub snapshot: Arc<StdMutex<DaemonSnapshot>>,
    cmd_rx: Mutex<Option<mpsc::Receiver<BusCommand>>>,
}

impl ServiceDaemon {
    pub fn new(opts: &DaemonOptions) -> Arc<Self> {
        let (bus, cmd_rx) = EventBus::new();

        let airdrop: Arc<dyn Protocol> = Arc::new(AirDropProtocol::new(bus.clone()));
        let localsend: Arc<dyn Protocol> = if opts.bind_ephemeral_ports {
            Arc::new(LocalSendProtocol::with_options(
                bus.clone(),
                Some(opts.local_app_data_dir.clone()),
                0,
                false,
            ))
        } else {
            Arc::new(LocalSendProtocol::new(bus.clone()))
        };
        let mta: Arc<dyn Protocol> = Arc::new(MtaProtocol::new(bus.clone()));
        let xiaomi: Arc<dyn Protocol> = if opts.bind_ephemeral_ports {
            Arc::new(XiaomiProtocol::with_port(bus.clone(), Some(0)))
        } else {
            Arc::new(XiaomiProtocol::new(bus.clone()))
        };
        let quickshare: Arc<dyn Protocol> = if opts.bind_ephemeral_ports {
            Arc::new(QuickShareProtocol::with_port(bus.clone(), 0))
        } else {
            Arc::new(QuickShareProtocol::new(bus.clone()))
        };
        let huawei: Arc<dyn Protocol> = if opts.bind_ephemeral_ports {
            Arc::new(HuaweiProtocol::with_port(bus.clone(), Some(0)))
        } else {
            Arc::new(HuaweiProtocol::new(bus.clone()))
        };

        let protocols = vec![airdrop, localsend, mta, xiaomi, quickshare, huawei];

        let supervisor = HardwareSupervisor::new(
            opts.install_dir.clone(),
            opts.program_data_dir.clone(),
            bus.clone(),
        );
        let initial_snap = DaemonSnapshot {
            version: nd_migrate::TURBO_VERSION.to_string(),
            radio: RadioStatus {
                vendor: None,
                card_name: "System".into(),
                mode: RadioMode::Concurrent,
                effective_mode: RadioMode::Concurrent,
                lifecycle: RadioLifecycle::On,
                channel: 6,
                wifi: "Ready".into(),
                ssid: String::new(),
                deaf: false,
                detail: None,
                concurrent_fallback: None,
            },
            peers: Vec::new(),
        };

        let relay = RelayGraph::new(bus.clone());

        Arc::new(Self {
            bus,
            protocols,
            relay,
            plugins: PluginHost::new(),
            supervisor,
            snapshot: Arc::new(StdMutex::new(initial_snap)),
            cmd_rx: Mutex::new(Some(cmd_rx)),
        })
    }

    pub async fn start_all(
        self: &Arc<Self>,
        opts: &DaemonOptions,
        settings: ProtocolSettings,
        mut stop: watch::Receiver<bool>,
    ) -> Result<(), String> {
        let _ = nd_migrate::migrate_machine_state(&opts.program_data_dir, "legacy");

        for p in &self.protocols {
            if let Err(e) = p.start(settings.clone()).await {
                self.bus.publish(BusEvent::Error {
                    source: p.id().as_str().to_string(),
                    message: e,
                });
            }
        }

        // Run automatic RelayGraph worker
        let relay = Arc::clone(&self.relay);
        tokio::spawn(async move {
            relay.run().await;
        });

        // Start nd-ipc Named Pipe server
        let snap_ref = Arc::clone(&self.snapshot);
        let pipe = PipeServer::new(
            &opts.pipe_name,
            self.bus.clone(),
            Arc::new(move || snap_ref.lock().unwrap().clone()),
        );
        let pipe_stop = stop.clone();
        tokio::spawn(async move {
            let _ = pipe.run(pipe_stop).await;
        });

        #[cfg(windows)]
        if opts.enable_legacy_pipe {
            let sup = Arc::clone(&self.supervisor);
            let bus_l = self.bus.clone();
            let l_stop = stop.clone();
            tokio::spawn(async move {
                crate::supervisor::run_legacy_pipe(sup, bus_l, l_stop).await;
            });
        }
        let _ = self.supervisor.start_radio_if_present().await;

        // Mirror Peer / PeerGone / Radio updates into DaemonSnapshot
        let snap_upd = Arc::clone(&self.snapshot);
        let mut ev_rx = self.bus.subscribe();
        let mut ev_stop = stop.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = ev_stop.changed() => break,
                    ev = ev_rx.recv() => {
                        let Ok(ev) = ev else { break; };
                        let mut s = snap_upd.lock().unwrap();
                        match ev {
                            BusEvent::Peer(p) => {
                                s.peers.retain(|x| x.id != p.id);
                                s.peers.push(p);
                            }
                            BusEvent::PeerGone { id, .. } => {
                                s.peers.retain(|x| x.id != id);
                            }
                            BusEvent::Radio(r) => {
                                s.radio = r;
                            }
                            _ => {}
                        }
                    }
                }
            }
        });

        let Some(mut rx) = self.cmd_rx.lock().await.take() else {
            return Ok(());
        };
        loop {
            tokio::select! {
                _ = stop.changed() => break,
                cmd = rx.recv() => {
                    let Some(cmd) = cmd else { break; };
                    if matches!(cmd, BusCommand::Shutdown) {
                        break;
                    }
                    self.handle_command(cmd).await;
                }
            }
        }

        self.supervisor.stop_all().await;
        self.plugins.stop_all().await;
        for p in &self.protocols {
            p.stop().await;
        }
        Ok(())
    }

    async fn handle_command(&self, cmd: BusCommand) {
        match cmd {
            BusCommand::Look { protocol, on } => {
                for p in &self.protocols {
                    if protocol.as_ref().is_none_or(|target| target == &p.id()) {
                        let _ = p.set_looking(on).await;
                    }
                }
            }
            BusCommand::Send(req) => {
                if let Some(p) = self.protocols.iter().find(|x| x.id() == req.protocol) {
                    let p_clone = Arc::clone(p);
                    let bus = self.bus.clone();
                    tokio::spawn(async move {
                        if let Err(err) = p_clone.send(req).await {
                            bus.publish(BusEvent::Error {
                                source: p_clone.id().as_str().to_string(),
                                message: err,
                            });
                        }
                    });
                }
            }
            BusCommand::Answer { protocol, id, accept } => {
                if let Some(p) = self.protocols.iter().find(|x| x.id() == protocol) {
                    let _ = p.answer(&id, accept).await;
                }
            }
            BusCommand::Cancel { protocol, id } => {
                if let Some(p) = self.protocols.iter().find(|x| x.id() == protocol) {
                    let _ = p.cancel(&id).await;
                }
            }
            BusCommand::SetSettings(settings) => {
                for p in &self.protocols {
                    let _ = p.apply_settings(settings.clone()).await;
                }
            }
            BusCommand::SetRadioMode(mode) => {
                let radio_status = {
                    let mut snap = self.snapshot.lock().unwrap();
                    snap.radio.mode = mode;
                    snap.radio.effective_mode = mode;
                    snap.radio.clone()
                };
                self.bus.publish(BusEvent::Radio(radio_status));
            }
            BusCommand::SetRelayRules(rules) => {
                self.relay.set_rules(rules);
            }
            BusCommand::Shutdown => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nd_bus::protocol::ProtocolId;
    use nd_ipc::pipe::win::PipeClient;
    use nd_ipc::wire::{ClientKind, IpcMessage};

    #[tokio::test]
    async fn daemon_starts_hosts_ipc_and_handles_commands() {
        let tmp = std::env::temp_dir().join(format!("nd-svc-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let opts = DaemonOptions {
            pipe_name: format!(r"\\.\pipe\nekodrop-turbo-test-{}", std::process::id()),
            install_dir: tmp.join("inst"),
            program_data_dir: tmp.join("prog"),
            local_app_data_dir: tmp.join("local"),
            bind_ephemeral_ports: true,
            enable_legacy_pipe: false,
        };

        let daemon = ServiceDaemon::new(&opts);
        let (stop_tx, stop_rx) = watch::channel(false);
        let d_run = Arc::clone(&daemon);
        let opts_clone = DaemonOptions {
            pipe_name: opts.pipe_name.clone(),
            install_dir: opts.install_dir.clone(),
            program_data_dir: opts.program_data_dir.clone(),
            local_app_data_dir: opts.local_app_data_dir.clone(),
            bind_ephemeral_ports: true,
            enable_legacy_pipe: false,
        };
        let save_dir = tmp.join("rx");
        std::fs::create_dir_all(&save_dir).unwrap();
        let h = tokio::spawn(async move {
            d_run
                .start_all(
                    &opts_clone,
                    ProtocolSettings {
                        device_name: "TurboNode".into(),
                        save_folder: save_dir,
                        ask: false,
                        preserve_timestamps: true,
                        original_media: true,
                    },
                    stop_rx,
                )
                .await
                .unwrap();
        });

        let (mut client, snap) = PipeClient::connect(&opts.pipe_name, ClientKind::Ui).await.unwrap();
        assert!(snap.is_some());

        client
            .send(&IpcMessage::Command(BusCommand::Look {
                protocol: Some(ProtocolId::LocalSend),
                on: true,
            }))
            .await
            .unwrap();

        let mut saw_looking = false;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(BusEvent::Looking {
                protocol: ProtocolId::LocalSend,
                on: true,
                ..
            })) = client.recv_event().await
            {
                saw_looking = true;
                break;
            }
        }
        assert!(saw_looking);
        assert_eq!(daemon.protocols.len(), 6);

        let _ = stop_tx.send(true);
        let _ = h.await;
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
