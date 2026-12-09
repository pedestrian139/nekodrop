// SPDX-License-Identifier: GPL-2.0-only
//! User-mode IPv6/TCP/UDP stack over `smoltcp`.

pub mod device;
pub mod stack;

#[cfg(test)]
mod tests {
    use crate::stack::{NetStack, UserTcpListener, UserTcpStream, UserUdpSocket};
    use nd_owl::engine::{OwlConfig, OwlEngine};
    use nd_owl::radio_link;
    use std::net::{Ipv6Addr, SocketAddrV6};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::{mpsc, watch};

    #[tokio::test]
    async fn owl_to_smoltcp_udp_and_1mib_tcp_round_trip() {
        let mac_a = [0x02, 0xaa, 0x00, 0x00, 0x00, 0x01];
        let mac_b = [0x02, 0xbb, 0x00, 0x00, 0x00, 0x02];
        let (radio_a, radio_b) = radio_link::virtual_pair(44, 80);
        let (stop_tx, stop_rx) = watch::channel(false);

        let (eth_a_rx_tx, eth_a_rx) = mpsc::channel(512);
        let (eth_a_tx, eth_a_tx_rx) = mpsc::channel(512);
        let (eth_b_rx_tx, eth_b_rx) = mpsc::channel(512);
        let (eth_b_tx, eth_b_tx_rx) = mpsc::channel(512);

        let owl_a = Arc::new(OwlEngine::new(OwlConfig {
            mac: mac_a,
            host_name: "owl-a".into(),
            ..Default::default()
        }));
        let owl_b = Arc::new(OwlEngine::new(OwlConfig {
            mac: mac_b,
            host_name: "owl-b".into(),
            ..Default::default()
        }));

        tokio::spawn(owl_a.clone().run(radio_a.rx, radio_a.tx, eth_a_tx_rx, eth_a_rx_tx, stop_rx.clone()));
        tokio::spawn(owl_b.clone().run(radio_b.rx, radio_b.tx, eth_b_tx_rx, eth_b_rx_tx, stop_rx.clone()));

        let stack_a = NetStack::start(mac_a, 1500, eth_a_rx, eth_a_tx, stop_rx.clone());
        let stack_b = NetStack::start(mac_b, 1500, eth_b_rx, eth_b_tx, stop_rx);

        // Wait for OWL election to converge.
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while owl_a.peer_count() == 0 || owl_b.peer_count() == 0 {
                tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            }
        })
        .await
        .expect("OWL peers converge");
        assert_eq!(owl_a.master(), mac_b);
        assert_eq!(owl_b.master(), mac_b);

        // 1. UDP mDNS multicast over AWDL
        let udp_a = UserUdpSocket::bind(&stack_a, 5353).unwrap();
        let udp_b = UserUdpSocket::bind(&stack_b, 5353).unwrap();
        let mcast = SocketAddrV6::new(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb), 5353, 0, 0);
        udp_a.send_to(b"mdns-probe", mcast).unwrap();
        let mut ubuf = [0u8; 64];
        let (n, src) = tokio::time::timeout(std::time::Duration::from_secs(3), udp_b.recv_from(&mut ubuf))
            .await
            .expect("mDNS multicast timeout")
            .unwrap();
        assert_eq!(&ubuf[..n], b"mdns-probe");
        assert_eq!(*src.ip(), stack_a.local_ip);

        // 2. TCP 1 MiB stream over OWL + smoltcp
        let mut listener = UserTcpListener::bind(&stack_b, 8771).unwrap();
        let payload: Vec<u8> = (0..(1024 * 1024)).map(|i| (i * 31 % 251) as u8).collect();
        let expected = payload.clone();

        let srv = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut got = Vec::with_capacity(expected.len());
            let mut buf = [0u8; 32768];
            while got.len() < expected.len() {
                let n = conn.read(&mut buf).await.unwrap();
                assert!(n > 0, "unexpected EOF");
                got.extend_from_slice(&buf[..n]);
            }
            assert_eq!(got, expected);
        });

        let mut cli = UserTcpStream::connect(&stack_a, SocketAddrV6::new(stack_b.local_ip, 8771, 0, 0))
            .await
            .unwrap();
        cli.write_all(&payload).await.unwrap();
        cli.shutdown().await.unwrap();

        tokio::time::timeout(std::time::Duration::from_secs(10), srv)
            .await
            .expect("TCP transfer timeout")
            .unwrap();
        let _ = stop_tx.send(true);
    }
}
