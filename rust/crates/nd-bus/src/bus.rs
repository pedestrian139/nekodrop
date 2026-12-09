// SPDX-License-Identifier: GPL-2.0-only
//! Process-wide pub/sub event bus connecting protocols, radio HAL, relay, plugins, and UI IPC.

use crate::protocol::{
    PeerInfo, ProtocolId, ProtocolSettings, SendRequest, SendState, StoredResult, TransferRequest,
};
use crate::radio::{RadioMode, RadioStatus};
use crate::relay::RelayRule;
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, mpsc};

pub const DEFAULT_EVENT_CAPACITY: usize = 1024;
pub const DEFAULT_COMMAND_CAPACITY: usize = 256;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum BusEvent {
    Ready {
        protocol: ProtocolId,
        name: String,
    },
    Stopped {
        protocol: ProtocolId,
    },
    Link {
        protocol: ProtocolId,
        up: bool,
    },
    Looking {
        protocol: ProtocolId,
        on: bool,
        beacon: Option<bool>,
        why: Option<String>,
    },
    Peer(PeerInfo),
    PeerGone {
        protocol: ProtocolId,
        id: String,
    },
    Unwilling {
        protocol: ProtocolId,
        count: u32,
    },
    Asked(TransferRequest),
    Answered {
        protocol: ProtocolId,
        id: String,
        how: String,
    },
    Incoming {
        protocol: ProtocolId,
        id: String,
        done: u64,
        total: Option<u64>,
    },
    Stored(StoredResult),
    Lost {
        protocol: ProtocolId,
        id: String,
        reason: String,
    },
    SendProgress {
        protocol: ProtocolId,
        id: String,
        state: SendState,
        done: u64,
        total: u64,
    },
    Radio(RadioStatus),
    RelayTriggered {
        from_protocol: ProtocolId,
        from_sender: String,
        to_protocol: ProtocolId,
        to_peer_id: String,
        files: Vec<String>,
    },
    Error {
        source: String,
        message: String,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum BusCommand {
    Look {
        protocol: Option<ProtocolId>,
        on: bool,
    },
    Send(SendRequest),
    Answer {
        protocol: ProtocolId,
        id: String,
        accept: bool,
    },
    Cancel {
        protocol: ProtocolId,
        id: String,
    },
    SetSettings(ProtocolSettings),
    SetRadioMode(RadioMode),
    SetRelayRules(Vec<RelayRule>),
    Shutdown,
}

#[derive(Clone)]
pub struct EventBus {
    events: broadcast::Sender<BusEvent>,
    commands: mpsc::Sender<BusCommand>,
}

impl EventBus {
    pub fn new() -> (Self, mpsc::Receiver<BusCommand>) {
        Self::with_capacity(DEFAULT_EVENT_CAPACITY, DEFAULT_COMMAND_CAPACITY)
    }

    pub fn with_capacity(event_cap: usize, cmd_cap: usize) -> (Self, mpsc::Receiver<BusCommand>) {
        let (events, _) = broadcast::channel(event_cap);
        let (cmd_tx, cmd_rx) = mpsc::channel(cmd_cap);
        (
            EventBus {
                events,
                commands: cmd_tx,
            },
            cmd_rx,
        )
    }

    pub fn publish(&self, event: BusEvent) {
        let _ = self.events.send(event);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<BusEvent> {
        self.events.subscribe()
    }

    pub async fn dispatch(&self, cmd: BusCommand) -> Result<(), mpsc::error::SendError<BusCommand>> {
        self.commands.send(cmd).await
    }

    pub fn try_dispatch(&self, cmd: BusCommand) -> Result<(), mpsc::error::TrySendError<BusCommand>> {
        self.commands.try_send(cmd)
    }
}
