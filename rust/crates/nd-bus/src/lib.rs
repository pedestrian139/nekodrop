// SPDX-License-Identifier: GPL-2.0-only
//! Core EventBus, Protocol/Radio HAL traits, RelayGraph, and PluginHost.

pub mod bus;
pub mod plugin;
pub mod protocol;
pub mod radio;
pub mod relay;

#[cfg(test)]
mod tests {
    use crate::bus::{BusCommand, BusEvent, EventBus};
    use crate::plugin::{forward_plugin_event, Permission, PluginManifest};
    use crate::protocol::{PeerInfo, ProtocolId, SendPayload, StoredResult, TransferRequest};
    use crate::relay::{RelayEnd, RelayGraph, RelayRule};
    use serde_json::json;
    use std::collections::HashSet;
    use std::path::PathBuf;

    #[tokio::test]
    async fn relay_forwards_stored_files_to_matching_peer() {
        let (bus, mut cmd_rx) = EventBus::new();
        let mut ev_rx = bus.subscribe();
        let relay = RelayGraph::new(bus.clone());
        relay.set_rules(vec![RelayRule {
            from: RelayEnd {
                protocol: ProtocolId::AirDrop,
                key: "iPhone".into(),
                name: "iPhone".into(),
            },
            to: RelayEnd {
                protocol: ProtocolId::LocalSend,
                key: "fp-123".into(),
                name: "Android".into(),
            },
            keep_local: false,
        }]);

        relay
            .on_event(BusEvent::Peer(PeerInfo {
                protocol: ProtocolId::LocalSend,
                id: "fp-123".into(),
                name: "Android".into(),
                model: None,
                address: Some("192.168.1.50".into()),
            }))
            .await;

        relay
            .on_event(BusEvent::Asked(TransferRequest {
                protocol: ProtocolId::AirDrop,
                id: "r1".into(),
                peer_id: Some("fe80::1".into()),
                address: Some("fe80::1".into()),
                sender: Some("iphone".into()),
                model: Some("iPhone16,1".into()),
                files: vec![],
                urls: vec![],
                total_bytes: None,
                waits: true,
                trusted: false,
                contact: false,
                pin: None,
                icon_path: None,
            }))
            .await;

        assert!(matches!(
            cmd_rx.recv().await.unwrap(),
            BusCommand::Answer { protocol: ProtocolId::AirDrop, id, accept: true } if id == "r1"
        ));
        assert!(matches!(
            cmd_rx.recv().await.unwrap(),
            BusCommand::Look { protocol: Some(ProtocolId::LocalSend), on: true }
        ));

        relay
            .on_event(BusEvent::Stored(StoredResult {
                protocol: ProtocolId::AirDrop,
                id: "r1".into(),
                peer_id: Some("fe80::1".into()),
                sender: Some("iPhone".into()),
                folder: PathBuf::from(r"C:\Downloads"),
                names: vec!["photo.jpg".into(), "link.url".into()],
                live_pairs: vec![],
                times: vec![],
            }))
            .await;

        match cmd_rx.recv().await.unwrap() {
            BusCommand::Send(req) => {
                assert_eq!(req.protocol, ProtocolId::LocalSend);
                assert_eq!(req.peer_id, "fp-123");
                assert_eq!(req.payload, SendPayload::Files(vec![PathBuf::from(r"C:\Downloads\photo.jpg")]));
            }
            other => panic!("unexpected command: {other:?}"),
        }
        assert!(matches!(ev_rx.recv().await.unwrap(), BusEvent::RelayTriggered { .. }));
    }

    #[test]
    fn plugin_permission_filter_drops_unpermitted_events() {
        let manifest = PluginManifest::parse(
            r#"{
                "api": 2,
                "id": "com.example.senderonly",
                "version": "1.0.0",
                "kind": "transport",
                "entry": {"type": "exe", "file": "plug.exe"},
                "permissions": ["send-files"]
            }"#,
        )
        .unwrap();
        let (bus, _) = EventBus::new();
        let mut rx = bus.subscribe();
        let denied = HashSet::new();

        // Receive-files event must be dropped
        forward_plugin_event(
            &manifest,
            &denied,
            &bus,
            &json!({"event": "asked", "id": "p1", "sender": "Evil"}),
        );
        assert!(rx.try_recv().is_err());

        // Send-files event must pass
        forward_plugin_event(
            &manifest,
            &denied,
            &bus,
            &json!({"event": "peer", "id": "dev1", "name": "Dev"}),
        );
        assert!(matches!(rx.try_recv().unwrap(), BusEvent::Peer(p) if p.id == "dev1"));
        assert!(!manifest.has(Permission::ReceiveFiles));
    }
}
