// SPDX-License-Identifier: GPL-2.0-only
//! AWDL Master Election state machine.

use crate::peers::PeerMap;
use crate::tlv::ElectionParamsV2;
use std::cmp::Ordering;

pub const MAX_TREE_HEIGHT: u32 = 10;
pub const METRIC_INIT: u32 = 60;

#[derive(Clone, Debug)]
pub struct ElectionState {
    pub self_addr: [u8; 6],
    pub master_addr: [u8; 6],
    pub sync_addr: [u8; 6],
    pub height: u32,
    pub master_metric: u32,
    pub self_metric: u32,
    pub master_counter: u32,
    pub self_counter: u32,
}

impl ElectionState {
    pub fn new(self_addr: [u8; 6]) -> Self {
        ElectionState {
            self_addr,
            master_addr: self_addr,
            sync_addr: self_addr,
            height: 0,
            master_metric: METRIC_INIT,
            self_metric: METRIC_INIT,
            master_counter: 0,
            self_counter: 0,
        }
    }

    pub fn is_master(&self) -> bool {
        self.master_addr == self.self_addr
    }

    pub fn params_v2(&self) -> ElectionParamsV2 {
        ElectionParamsV2 {
            master_addr: self.master_addr,
            sync_addr: self.sync_addr,
            master_counter: self.master_counter,
            distance_to_master: self.height,
            master_metric: self.master_metric,
            self_metric: self.self_metric,
            self_counter: self.self_counter,
        }
    }

    fn reset_self(&mut self) {
        self.height = 0;
        self.master_addr = self.self_addr;
        self.sync_addr = self.self_addr;
        self.master_metric = self.self_metric;
        self.master_counter = self.self_counter;
    }

    pub fn run(&mut self, peers: &PeerMap) {
        self.reset_self();
        for peer in peers.values() {
            if !peer.valid {
                continue;
            }
            if peer.height + 1 > MAX_TREE_HEIGHT {
                continue;
            }
            if peer.sync_addr == self.self_addr {
                continue; // prevent cycles
            }
            let cmp = peer
                .master_counter
                .cmp(&self.master_counter)
                .then_with(|| peer.master_metric.cmp(&self.master_metric));
            let better = match cmp {
                Ordering::Greater => true,
                Ordering::Less => false,
                Ordering::Equal => match peer.height.cmp(&self.height) {
                    Ordering::Less => true,
                    Ordering::Greater => false,
                    Ordering::Equal => peer.addr > self.master_addr,
                },
            };
            if better {
                self.master_addr = peer.master_addr;
                self.sync_addr = peer.addr;
                self.master_metric = peer.master_metric;
                self.master_counter = peer.master_counter;
                self.height = peer.height + 1;
            }
        }
    }
}
