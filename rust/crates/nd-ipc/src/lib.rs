// SPDX-License-Identifier: GPL-2.0-only
//! Binary IPC over Windows Named Pipes (`postcard`) and Shared-Memory rings.

pub mod pipe;
pub mod shm;
pub mod wire;

#[cfg(test)]
mod tests {
    use crate::shm::ShmRing;
    use crate::wire::{decode, encode, ClientKind, DaemonSnapshot, IpcMessage};
    use nd_bus::bus::{BusCommand, BusEvent, EventBus};
    use nd_bus::protocol::ProtocolId;
    use nd_bus::radio::RadioStatus;
    use std::sync::Arc;
    use tokio::sync::watch;

    #[test]
    fn postcard_wire_round_trip() {
        let msg = IpcMessage::Event(BusEvent::Link {
            protocol: ProtocolId::AirDrop,
            up: true,
        });
        let raw = encode(&msg).unwrap();
        let got = decode(&raw[4..]).unwrap();
        assert_eq!(msg, got);
    }

    #[test]
    fn shm_ring_wraparound() {
        let name = format!("Local\\nd-shm-test-{}", std::process::id());
        let writer = ShmRing::create(&name, 4096).unwrap();
        #[cfg(windows)]
        let reader = ShmRing::open(&name).unwrap();
        #[cfg(not(windows))]
        let reader = &writer;

        let payload = vec![0xABu8; 700];
        for i in 0..20 {
            let mut p = payload.clone();
            p[0] = i;
            assert!(writer.push(&p), "push {i} failed");
            let got = reader.pop().unwrap();
            assert_eq!(got, p);
        }
        assert!(reader.pop().is_none());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn named_pipe_round_trip() {
        use crate::pipe::{PipeClient, PipeServer};

        let pipe_name = format!(r"\\.\pipe\nd-ipc-test-{}", std::process::id());
        let (bus, mut cmd_rx) = EventBus::new();
        let (stop_tx, stop_rx) = watch::channel(false);
        let srv = Arc::new(PipeServer::new(
            pipe_name.clone(),
            bus.clone(),
            Arc::new(|| DaemonSnapshot {
                version: "3.0.0-turbo.1".into(),
                radio: RadioStatus::default(),
                peers: vec![],
            }),
        ));
        let srv_clone = srv.clone();
        let srv_task = tokio::spawn(async move { srv_clone.run(stop_rx).await });

        let (mut cli, snap) = PipeClient::connect(&pipe_name, ClientKind::Ui).await.unwrap();
        assert_eq!(snap.unwrap().version, "3.0.0-turbo.1");

        cli.send(&IpcMessage::Command(BusCommand::Look {
            protocol: Some(ProtocolId::AirDrop),
            on: true,
        }))
        .await
        .unwrap();

        assert!(matches!(
            cmd_rx.recv().await.unwrap(),
            BusCommand::Look { protocol: Some(ProtocolId::AirDrop), on: true }
        ));

        bus.publish(BusEvent::Ready {
            protocol: ProtocolId::AirDrop,
            name: "TurboPC".into(),
        });
        let ev = cli.recv_event().await.unwrap().unwrap();
        assert!(matches!(ev, BusEvent::Ready { protocol: ProtocolId::AirDrop, name } if name == "TurboPC"));

        let _ = stop_tx.send(true);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), srv_task).await;
    }
}
