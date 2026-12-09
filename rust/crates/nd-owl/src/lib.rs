// SPDX-License-Identifier: GPL-2.0-only
//! Rust AWDL/OWL protocol stack.

pub mod election;
pub mod engine;
pub mod frame;
pub mod peers;
pub mod radio_link;
pub mod tlv;

#[cfg(test)]
mod tests {
    use crate::engine::{OwlConfig, OwlEngine};
    use crate::frame::{build_awdl_data_frame, decode_rx_frame, eui64_link_local, DecodedRadio};
    use crate::tlv::SUBTYPE_MIF;
    use std::net::Ipv6Addr;

    #[test]
    fn eui64_and_data_round_trip() {
        let a = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let b = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
        assert_eq!(
            eui64_link_local(a),
            "fe80::0011:22ff:fe33:4455".parse::<Ipv6Addr>().unwrap()
        );
        let mut eth = Vec::new();
        eth.extend_from_slice(&b);
        eth.extend_from_slice(&a);
        eth.extend_from_slice(&0x86DDu16.to_be_bytes());
        eth.extend_from_slice(b"ipv6-payload");
        let wire = build_awdl_data_frame(&a, &b, 1, 2, &eth).unwrap();
        match decode_rx_frame(&wire, &b) {
            DecodedRadio::Data(list) => assert_eq!(list, vec![eth]),
            other => panic!("unexpected decode: {other:?}"),
        }
    }

    #[test]
    fn election_converges_between_two_engines() {
        let mac_a = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let mac_b = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
        let a = OwlEngine::new(OwlConfig {
            mac: mac_a,
            host_name: "node-a".into(),
            enable_he: true,
            width_mhz: 80,
            ..Default::default()
        });
        let b = OwlEngine::new(OwlConfig {
            mac: mac_b,
            host_name: "node-b".into(),
            ..Default::default()
        });
        let mif_a = a.build_action(SUBTYPE_MIF);
        let mif_b = b.build_action(SUBTYPE_MIF);
        assert!(b.on_radio_rx(&mif_a).is_empty());
        assert!(a.on_radio_rx(&mif_b).is_empty());
        // Larger MAC wins tie-breaker when metrics/counters are equal.
        assert_eq!(a.master(), mac_b);
        assert_eq!(b.master(), mac_b);
        assert_eq!(a.peer_count(), 1);
        assert_eq!(b.peer_count(), 1);
    }
}
