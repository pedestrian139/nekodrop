// SPDX-License-Identifier: GPL-2.0-only
//! Windows Named Pipe transport (`\\.\pipe\nekodrop-turbo`) bridging `EventBus`
//! to `nekotray`, `nekoui`, and `nekoshell`.

use crate::wire::{read_msg, write_msg, ClientKind, DaemonSnapshot, IpcMessage, IPC_VERSION};
use nd_bus::bus::{BusEvent, EventBus};
use std::io;
use std::sync::Arc;
use tokio::sync::{broadcast, watch};

pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\nekodrop-turbo";

#[cfg(windows)]
pub mod win {
    use super::*;
    use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions};

    pub struct PipeServer {
        name: String,
        bus: EventBus,
        snapshot: Arc<dyn Fn() -> DaemonSnapshot + Send + Sync>,
    }

    impl PipeServer {
        pub fn new(
            name: impl Into<String>,
            bus: EventBus,
            snapshot: Arc<dyn Fn() -> DaemonSnapshot + Send + Sync>,
        ) -> Self {
            PipeServer {
                name: name.into(),
                bus,
                snapshot,
            }
        }

        pub async fn run(&self, mut stop: watch::Receiver<bool>) -> io::Result<()> {
            let mut server = ServerOptions::new().first_pipe_instance(true).create(&self.name)?;
            loop {
                tokio::select! {
                    r = server.connect() => {
                        r?;
                        let connected = server;
                        server = ServerOptions::new().create(&self.name)?;
                        let bus = self.bus.clone();
                        let snap = (self.snapshot)();
                        let client_stop = stop.clone();
                        tokio::spawn(async move {
                            let _ = handle_client(connected, bus, snap, client_stop).await;
                        });
                    }
                    _ = stop.changed() => break,
                }
            }
            Ok(())
        }
    }

    async fn handle_client(
        pipe: NamedPipeServer,
        bus: EventBus,
        snapshot: DaemonSnapshot,
        mut stop: watch::Receiver<bool>,
    ) -> io::Result<()> {
        let (mut rd, mut wr) = tokio::io::split(pipe);
        write_msg(&mut wr, &IpcMessage::Snapshot(snapshot)).await?;
        let mut ev_rx = bus.subscribe();
        loop {
            tokio::select! {
                res = read_msg(&mut rd) => {
                    match res? {
                        None => break,
                        Some(IpcMessage::Command(cmd)) => {
                            let _ = bus.dispatch(cmd).await;
                        }
                        Some(IpcMessage::Ping(n)) => {
                            write_msg(&mut wr, &IpcMessage::Pong(n)).await?;
                        }
                        Some(IpcMessage::Hello { .. }) => {}
                        Some(_) => {}
                    }
                }
                ev = ev_rx.recv() => {
                    match ev {
                        Ok(e) => write_msg(&mut wr, &IpcMessage::Event(e)).await?,
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
                _ = stop.changed() => break,
            }
        }
        Ok(())
    }

    pub struct PipeClient {
        rd: tokio::io::ReadHalf<NamedPipeClient>,
        wr: tokio::io::WriteHalf<NamedPipeClient>,
    }

    impl PipeClient {
        pub async fn connect(name: &str, kind: ClientKind) -> io::Result<(Self, Option<DaemonSnapshot>)> {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
            let client = loop {
                match ClientOptions::new().open(name) {
                    Ok(c) => break c,
                    Err(e) if e.raw_os_error() == Some(231) || e.kind() == io::ErrorKind::NotFound => {
                        if tokio::time::Instant::now() >= deadline {
                            return Err(e);
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                    }
                    Err(e) => return Err(e),
                }
            };
            let (mut rd, mut wr) = tokio::io::split(client);
            write_msg(
                &mut wr,
                &IpcMessage::Hello {
                    protocol: IPC_VERSION,
                    client: kind,
                },
            )
            .await?;
            let snap = match read_msg(&mut rd).await? {
                Some(IpcMessage::Snapshot(s)) => Some(s),
                _ => None,
            };
            Ok((PipeClient { rd, wr }, snap))
        }

        pub async fn send(&mut self, msg: &IpcMessage) -> io::Result<()> {
            write_msg(&mut self.wr, msg).await
        }

        pub async fn recv(&mut self) -> io::Result<Option<IpcMessage>> {
            read_msg(&mut self.rd).await
        }

        pub async fn recv_event(&mut self) -> io::Result<Option<BusEvent>> {
            loop {
                match self.recv().await? {
                    None => return Ok(None),
                    Some(IpcMessage::Event(ev)) => return Ok(Some(ev)),
                    Some(_) => continue,
                }
            }
        }
    }
}

#[cfg(windows)]
pub use win::{PipeClient, PipeServer};
