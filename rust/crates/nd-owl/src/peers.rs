// SPDX-License-Identifier: GPL-2.0-only
//! Active AWDL peer table.

use crate::frame::eui64_link_local;
use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::time::{Duration, Instant};

pub const PEER_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Debug)]
pub struct Peer {
    pub addr: [u8; 6],
    pub ipv6: Ipv6Addr,
    pub name: String,
    pub rssi: i8,
    pub master_addr: [u8; 6],
    pub sync_addr: [u8; 6],
    pub height: u32,
    pub master_metric: u32,
    pub self_metric: u32,
    pub master_counter: u32,
    pub self_counter: u32,
    pub supports_v2: bool,
    pub valid: bool,
    pub last_seen: Instant,
}

impl Peer {
    pub fn new(addr: [u8; 6], rssi: i8) -> Self {
        Peer {
            addr,
            ipv6: eui64_link_local(addr),
            name: String::new(),
            rssi,
            master_addr: addr,
            sync_addr: addr,
            height: 0,
            master_metric: 60,
            self_metric: 60,
            master_counter: 0,
            self_counter: 0,
            supports_v2: false,
            valid: false,
            last_seen: Instant::now(),
        }
    }
}

pub type PeerMap = HashMap<[u8; 6], Peer>;

pub fn prune_stale(peers: &mut PeerMap) -> usize {
    let now = Instant::now();
    let before = peers.len();
    peers.retain(|_, p| now.duration_since(p.last_seen) <= PEER_TIMEOUT);
    before - peers.len()
}
