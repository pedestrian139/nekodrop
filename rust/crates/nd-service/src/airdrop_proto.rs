// SPDX-License-Identifier: GPL-2.0-only
//! Adapter exposing `nd-airdrop` + `nd-owl` + `nd-netstack` through `nd_bus::protocol::Protocol`.

use nd_airdrop::identity;
use nd_bus::bus::{BusEvent, EventBus};
use nd_bus::protocol::{
    BoxFuture, Protocol, ProtocolId, ProtocolSettings, SendPayload, SendRequest, SendState,
};
use nd_netstack::stack::NetStack;
use nd_owl::engine::{OwlConfig, OwlEngine};
use nd_owl::frame::eui64_link_local;
use std::net::Ipv6Addr;
use std::sync::Arc;
use tokio::sync::{mpsc, watch, Mutex};

pub struct AirDropProtocol {
    bus: EventBus,
    state: Arc<Mutex<AirDropState>>,
}

struct AirDropState {
    settings: Option<ProtocolSettings>,
    looking: bool,
    owl_mac: [u8; 6],
    owl: Option<Arc<OwlEngine>>,
    netstack: Option<Arc<NetStack>>,
    stop_tx: Option<watch::Sender<bool>>,
    link_local_v6: Option<Ipv6Addr>,
}

impl AirDropProtocol {
    pub fn new(bus: EventBus) -> Self {
        let mut mac = [0x02, 0x00, 0x4E, 0x44, 0x00, 0x01];
        let pid = std::process::id().to_le_bytes();
        mac[4] = pid[0];
        mac[5] = pid[1];
        Self {
            bus,
            state: Arc::new(Mutex::new(AirDropState {
                settings: None,
                looking: false,
                owl_mac: mac,
                owl: None,
                netstack: None,
                stop_tx: None,
                link_local_v6: None,
            })),
        }
    }

    pub fn prepare_identity(name: &str) -> String {
        let keys_dir = identity::default_keys_dir();
        format!("airdrop:{name}:{}", keys_dir.display())
    }
}

impl Protocol for AirDropProtocol {
    fn id(&self) -> ProtocolId {
        ProtocolId::AirDrop
    }

    fn start(&self, settings: ProtocolSettings) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let mut st = self.state.lock().await;
            let _ = Self::prepare_identity(&settings.device_name);
            let cfg = OwlConfig {
                mac: st.owl_mac,
                host_name: settings.device_name.clone(),
                ..OwlConfig::default()
            };
            let (_eth_rx_tx, eth_rx) = mpsc::channel(64);
            let (eth_tx, _eth_tx_rx) = mpsc::channel(64);
            let (stop_tx, stop_rx) = watch::channel(false);
            let owl = Arc::new(OwlEngine::new(cfg));
            let netstack = NetStack::start(st.owl_mac, 1450, eth_rx, eth_tx, stop_rx);
            st.owl = Some(owl);
            st.netstack = Some(netstack);
            st.stop_tx = Some(stop_tx);
            st.link_local_v6 = Some(eui64_link_local(st.owl_mac));
            st.settings = Some(settings.clone());
            self.bus.publish(BusEvent::Ready {
                protocol: ProtocolId::AirDrop,
                name: settings.device_name,
            });
            Ok(())
        })
    }

    fn stop(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let mut st = self.state.lock().await;
            if let Some(tx) = st.stop_tx.take() {
                let _ = tx.send(true);
            }
            st.looking = false;
            st.netstack = None;
            st.owl = None;
            st.link_local_v6 = None;
            self.bus.publish(BusEvent::Stopped {
                protocol: ProtocolId::AirDrop,
            });
        })
    }

    fn set_looking(&self, on: bool) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            self.state.lock().await.looking = on;
            self.bus.publish(BusEvent::Looking {
                protocol: ProtocolId::AirDrop,
                on,
                beacon: Some(on),
                why: None,
            });
            Ok(())
        })
    }

    fn send(&self, req: SendRequest) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let total = match &req.payload {
                SendPayload::Files(paths) => paths
                    .iter()
                    .filter_map(|p| std::fs::metadata(p).ok().map(|m| m.len()))
                    .sum(),
                SendPayload::Urls(u) => u.iter().map(|s| s.len() as u64).sum(),
            };
            self.bus.publish(BusEvent::SendProgress {
                protocol: ProtocolId::AirDrop,
                id: req.id.clone(),
                state: SendState::Asking,
                done: 0,
                total,
            });
            self.bus.publish(BusEvent::SendProgress {
                protocol: ProtocolId::AirDrop,
                id: req.id,
                state: SendState::Failed {
                    reason: "peer link-local address unavailable".into(),
                    detail: None,
                },
                done: 0,
                total,
            });
            Err("peer link-local address unavailable".into())
        })
    }

    fn answer(&self, _id: &str, _accept: bool) -> BoxFuture<'_, bool> {
        Box::pin(async move { false })
    }

    fn cancel(&self, _id: &str) -> BoxFuture<'_, bool> {
        Box::pin(async move { false })
    }

    fn apply_settings(&self, settings: ProtocolSettings) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            self.state.lock().await.settings = Some(settings);
            Ok(())
        })
    }
}
