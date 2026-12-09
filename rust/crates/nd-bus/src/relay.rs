// SPDX-License-Identifier: GPL-2.0-only
//! Rule-based cross-protocol relay graph on top of `EventBus`.
//!
//! Matches incoming transfers (`Asked` / `Stored`) against configured
//! `(source -> destination)` rules and automatically dispatches forwarding
//! `SendRequest`s onto the bus when files arrive.

use crate::bus::{BusCommand, BusEvent, EventBus};
use crate::protocol::{PeerInfo, ProtocolId, SendPayload, SendRequest, StoredResult, TransferRequest};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::sync::broadcast;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayEnd {
    pub protocol: ProtocolId,
    /// LocalSend uses fingerprint ID; other protocols match display name case-insensitively.
    pub key: String,
    pub name: String,
}

impl RelayEnd {
    pub fn from_peer(peer: &PeerInfo) -> Self {
        let key = if peer.protocol == ProtocolId::LocalSend {
            peer.id.clone()
        } else {
            peer.name.clone()
        };
        RelayEnd {
            protocol: peer.protocol.clone(),
            key,
            name: peer.name.clone(),
        }
    }

    pub fn same(&self, other: &RelayEnd) -> bool {
        if self.protocol != other.protocol {
            return false;
        }
        if self.protocol == ProtocolId::LocalSend {
            self.key == other.key
        } else {
            self.key.eq_ignore_ascii_case(&other.key)
        }
    }

    pub fn matches_sender(&self, protocol: &ProtocolId, peer_id: Option<&str>, sender: Option<&str>) -> bool {
        if &self.protocol != protocol {
            return false;
        }
        if self.protocol == ProtocolId::LocalSend {
            peer_id.is_some_and(|p| p == self.key)
        } else {
            sender.is_some_and(|s| s.trim().eq_ignore_ascii_case(self.key.trim()))
        }
    }

    pub fn matches_peer(&self, peer: &PeerInfo) -> bool {
        self.same(&Self::from_peer(peer))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayRule {
    pub from: RelayEnd,
    pub to: RelayEnd,
    pub keep_local: bool,
}

#[derive(Default)]
struct RelayState {
    rules: Vec<RelayRule>,
    peers: HashMap<(ProtocolId, String), PeerInfo>,
    /// Transfer ID -> matched rule when `Asked` triggered auto-accept.
    active: HashMap<(ProtocolId, String), RelayRule>,
}

pub struct RelayGraph {
    bus: EventBus,
    state: Arc<Mutex<RelayState>>,
    seq: std::sync::atomic::AtomicU64,
}

impl RelayGraph {
    pub fn new(bus: EventBus) -> Arc<Self> {
        Arc::new(RelayGraph {
            bus,
            state: Arc::new(Mutex::new(RelayState::default())),
            seq: std::sync::atomic::AtomicU64::new(1),
        })
    }

    pub fn set_rules(&self, rules: Vec<RelayRule>) {
        let mut deduped: Vec<RelayRule> = Vec::new();
        for rule in rules {
            if rule.from.same(&rule.to) {
                continue;
            }
            if let Some(pos) = deduped.iter().position(|r| r.from.same(&rule.from)) {
                deduped[pos] = rule;
            } else {
                deduped.push(rule);
            }
        }
        self.state.lock().unwrap().rules = deduped;
    }

    pub fn rules(&self) -> Vec<RelayRule> {
        self.state.lock().unwrap().rules.clone()
    }

    pub fn target_for(&self, protocol: &ProtocolId, peer_id: Option<&str>, sender: Option<&str>) -> Option<RelayRule> {
        let g = self.state.lock().unwrap();
        g.rules
            .iter()
            .find(|r| !r.from.same(&r.to) && r.from.matches_sender(protocol, peer_id, sender))
            .cloned()
    }

    pub async fn run(self: Arc<Self>) {
        let mut rx = self.bus.subscribe();
        loop {
            match rx.recv().await {
                Ok(ev) => self.on_event(ev).await,
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    }

    pub async fn on_event(&self, event: BusEvent) {
        match event {
            BusEvent::Peer(p) => {
                self.state
                    .lock()
                    .unwrap()
                    .peers
                    .insert((p.protocol.clone(), p.id.clone()), p);
            }
            BusEvent::PeerGone { protocol, id } => {
                self.state.lock().unwrap().peers.remove(&(protocol, id));
            }
            BusEvent::Asked(req) => self.handle_asked(&req).await,
            BusEvent::Stored(res) => self.handle_stored(&res).await,
            BusEvent::Lost { protocol, id, .. } => {
                self.state.lock().unwrap().active.remove(&(protocol, id));
            }
            _ => {}
        }
    }

    async fn handle_asked(&self, req: &TransferRequest) {
        // Never auto-relay untrusted unauthenticated LAN offers unless explicitly trusted.
        if matches!(req.protocol, ProtocolId::QuickShare | ProtocolId::Huawei | ProtocolId::Plugin(_))
            && !req.trusted
        {
            return;
        }
        let Some(rule) = self.target_for(&req.protocol, req.peer_id.as_deref(), req.sender.as_deref()) else {
            return;
        };
        self.state
            .lock()
            .unwrap()
            .active
            .insert((req.protocol.clone(), req.id.clone()), rule.clone());
        if req.waits {
            let _ = self
                .bus
                .dispatch(BusCommand::Answer {
                    protocol: req.protocol.clone(),
                    id: req.id.clone(),
                    accept: true,
                })
                .await;
        }
        let _ = self
            .bus
            .dispatch(BusCommand::Look {
                protocol: Some(rule.to.protocol),
                on: true,
            })
            .await;
    }

    async fn handle_stored(&self, res: &StoredResult) {
        let rule = {
            let mut g = self.state.lock().unwrap();
            g.active
                .remove(&(res.protocol.clone(), res.id.clone()))
                .or_else(|| {
                    g.rules
                        .iter()
                        .find(|r| r.from.matches_sender(&res.protocol, res.peer_id.as_deref(), res.sender.as_deref()))
                        .cloned()
                })
        };
        let Some(rule) = rule else { return };

        let mut seen = HashSet::new();
        let mut files: Vec<PathBuf> = Vec::new();
        for name in &res.names {
            if name.to_ascii_lowercase().ends_with(".url") {
                continue;
            }
            if seen.insert(name.to_ascii_lowercase()) {
                files.push(res.folder.join(name));
            }
        }
        if files.is_empty() {
            return;
        }

        let target_peer = {
            let g = self.state.lock().unwrap();
            g.peers.values().find(|p| rule.to.matches_peer(p)).cloned()
        };
        let Some(peer) = target_peer else {
            self.bus.publish(BusEvent::Error {
                source: "relay".into(),
                message: format!("relay target {} not currently discovered", rule.to.name),
            });
            return;
        };

        let send_id = format!("relay-{}", self.seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
        self.bus.publish(BusEvent::RelayTriggered {
            from_protocol: res.protocol.clone(),
            from_sender: res.sender.clone().unwrap_or_else(|| rule.from.name.clone()),
            to_protocol: peer.protocol.clone(),
            to_peer_id: peer.id.clone(),
            files: files.iter().map(|p| p.to_string_lossy().into_owned()).collect(),
        });
        let _ = self
            .bus
            .dispatch(BusCommand::Send(SendRequest {
                protocol: peer.protocol,
                id: send_id,
                peer_id: peer.id,
                payload: SendPayload::Files(files),
            }))
            .await;
    }
}
