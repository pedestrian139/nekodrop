// SPDX-License-Identifier: GPL-2.0-only
//! `OwlEngine`: drives AWDL discovery (PSF/MIF), Master Election, peer table,
//! and Ethernet II <-> AWDL 802.11 frame translation.

use crate::election::ElectionState;
use crate::frame::{
    build_awdl_data_frame, build_radiotap, decode_rx_frame, mac_for_ipv6_dst, random_awdl_mac,
    DecodedRadio,
};
use crate::peers::{prune_stale, Peer, PeerMap};
use crate::tlv::{
    encode_action_header, encode_arpa_tlv, encode_chanseq_tlv, encode_data_path_state_tlv,
    encode_ht_caps_tlv, encode_service_params_tlv, encode_sync_params_tlv, encode_version_tlv,
    encode_vht_caps_tlv, parse_action_frame, ElectionParamsV1, ElectionParamsV2, SUBTYPE_MIF,
    SUBTYPE_PSF, TLV_ARPA, TLV_ELECTION_PARAMS, TLV_ELECTION_PARAMS_V2,
};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};

pub const PSF_INTERVAL: Duration = Duration::from_millis(112); // ~110 TU
pub const MIF_INTERVAL: Duration = Duration::from_millis(250);
pub const PRUNE_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Clone, Debug)]
pub struct OwlConfig {
    pub mac: [u8; 6],
    pub host_name: String,
    pub channel: u8,
    pub width_mhz: u8,
    pub streams: u8,
    pub short_gi: bool,
    pub enable_he: bool,
}

impl Default for OwlConfig {
    fn default() -> Self {
        OwlConfig {
            mac: random_awdl_mac(),
            host_name: "nekodrop".into(),
            channel: 44,
            width_mhz: 80,
            streams: 2,
            short_gi: true,
            enable_he: false,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct OwlStats {
    pub rx_action: u64,
    pub rx_data: u64,
    pub tx_action: u64,
    pub tx_data: u64,
}

struct State {
    cfg: OwlConfig,
    election: ElectionState,
    peers: PeerMap,
    stats: OwlStats,
    ieee_seq: u16,
    awdl_seq: u16,
    started: Instant,
}

impl State {
    fn next_ieee_seq(&mut self) -> u16 {
        let s = self.ieee_seq;
        self.ieee_seq = (self.ieee_seq + 1) & 0x0fff;
        s
    }
    fn next_awdl_seq(&mut self) -> u16 {
        let s = self.awdl_seq;
        self.awdl_seq = self.awdl_seq.wrapping_add(1);
        s
    }
}

pub struct OwlEngine {
    state: Arc<Mutex<State>>,
}

impl OwlEngine {
    pub fn new(cfg: OwlConfig) -> Self {
        let election = ElectionState::new(cfg.mac);
        OwlEngine {
            state: Arc::new(Mutex::new(State {
                cfg,
                election,
                peers: PeerMap::new(),
                stats: OwlStats::default(),
                ieee_seq: 0,
                awdl_seq: 0,
                started: Instant::now(),
            })),
        }
    }

    pub fn mac(&self) -> [u8; 6] {
        self.state.lock().unwrap().cfg.mac
    }

    pub fn master(&self) -> [u8; 6] {
        self.state.lock().unwrap().election.master_addr
    }

    pub fn peer_count(&self) -> usize {
        self.state.lock().unwrap().peers.len()
    }

    pub fn stats(&self) -> OwlStats {
        self.state.lock().unwrap().stats.clone()
    }

    pub fn build_action(&self, subtype: u8) -> Vec<u8> {
        let mut s = self.state.lock().unwrap();
        let ieee_seq = s.next_ieee_seq();
        let now_us = s.started.elapsed().as_micros() as u32;
        let aw_seq = (now_us / 65_536) as u16;
        let down_tu = ((65_536 - (now_us % 65_536)) / 1024) as u16;
        s.stats.tx_action += 1;

        let mac = s.cfg.mac;
        let ch = s.cfg.channel;
        let width = s.cfg.width_mhz;
        let short_gi = s.cfg.short_gi;
        let two_streams = s.cfg.streams >= 2;
        let enable_he = s.cfg.enable_he;
        let master = s.election.master_addr;
        let election_v2 = s.election.params_v2();
        let election_v1 = ElectionParamsV1 {
            distance_top: s.election.height as u8,
            top_master_addr: s.election.master_addr,
            top_master_metric: s.election.master_metric,
            self_metric: s.election.self_metric,
        };
        let host_name = s.cfg.host_name.clone();

        let mut out = Vec::with_capacity(512);
        build_radiotap(&mut out);
        // 802.11 Management Action (0x00D0)
        out.extend_from_slice(&0x00D0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&[0xff; 6]);
        out.extend_from_slice(&mac);
        out.extend_from_slice(&crate::frame::AWDL_BSSID);
        out.extend_from_slice(&(ieee_seq << 4).to_le_bytes());

        encode_action_header(&mut out, subtype, now_us, now_us);
        encode_sync_params_tlv(&mut out, ch, master, aw_seq, down_tu);
        election_v1.encode(&mut out);
        encode_chanseq_tlv(&mut out, ch);
        election_v2.encode(&mut out);
        encode_service_params_tlv(&mut out);
        if subtype == SUBTYPE_MIF {
            encode_ht_caps_tlv(&mut out, width, short_gi, two_streams);
            encode_arpa_tlv(&mut out, &host_name);
        }
        encode_data_path_state_tlv(&mut out, mac, ch, enable_he, width);
        encode_version_tlv(&mut out);
        if width >= 80 && subtype == SUBTYPE_MIF {
            encode_vht_caps_tlv(&mut out, short_gi, two_streams);
        }
        out
    }

    pub fn on_radio_rx(&self, frame: &[u8]) -> Vec<Vec<u8>> {
        let self_mac = self.mac();
        match decode_rx_frame(frame, &self_mac) {
            DecodedRadio::Ignore => Vec::new(),
            DecodedRadio::Data(frames) => {
                self.state.lock().unwrap().stats.rx_data += frames.len() as u64;
                frames
            }
            DecodedRadio::Action {
                src,
                rssi,
                payload,
                ..
            } => {
                if let Some(af) = parse_action_frame(payload) {
                    let mut s = self.state.lock().unwrap();
                    s.stats.rx_action += 1;
                    let peer = s.peers.entry(src).or_insert_with(|| Peer::new(src, rssi));
                    peer.last_seen = Instant::now();
                    peer.rssi = rssi;
                    for (t, val) in af.tlvs {
                        match t {
                            TLV_ELECTION_PARAMS => {
                                if !peer.supports_v2 {
                                    if let Some(e1) = ElectionParamsV1::parse(val) {
                                        peer.height = e1.distance_top as u32;
                                        peer.master_addr = e1.top_master_addr;
                                        peer.master_metric = e1.top_master_metric;
                                        peer.self_metric = e1.self_metric;
                                        peer.valid = true;
                                    }
                                }
                            }
                            TLV_ELECTION_PARAMS_V2 => {
                                if let Some(e2) = ElectionParamsV2::parse(val) {
                                    peer.supports_v2 = true;
                                    peer.master_addr = e2.master_addr;
                                    peer.sync_addr = e2.sync_addr;
                                    peer.master_counter = e2.master_counter;
                                    peer.height = e2.distance_to_master;
                                    peer.master_metric = e2.master_metric;
                                    peer.self_metric = e2.self_metric;
                                    peer.self_counter = e2.self_counter;
                                    peer.valid = true;
                                }
                            }
                            TLV_ARPA if val.len() >= 2 => {
                                let n = (val[1] as usize).min(val.len() - 2);
                                peer.name = String::from_utf8_lossy(&val[2..2 + n]).into_owned();
                            }
                            _ => {}
                        }
                    }
                    let mut peers_snapshot = std::mem::take(&mut s.peers);
                    s.election.run(&peers_snapshot);
                    s.peers = std::mem::take(&mut peers_snapshot);
                }
                Vec::new()
            }
        }
    }

    pub fn on_host_tx(&self, eth_frame: &[u8]) -> Option<Vec<u8>> {
        if eth_frame.len() < 14 + 40 || eth_frame[12..14] != [0x86, 0xdd] {
            return None;
        }
        let dst_ip = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&eth_frame[14 + 24..14 + 40]).ok()?);
        let dst_mac = mac_for_ipv6_dst(&dst_ip)?;
        let mut s = self.state.lock().unwrap();
        let src = s.cfg.mac;
        let ieee_seq = s.next_ieee_seq();
        let awdl_seq = s.next_awdl_seq();
        s.stats.tx_data += 1;
        build_awdl_data_frame(&src, &dst_mac, ieee_seq, awdl_seq, eth_frame)
    }

    pub async fn run(
        self: Arc<Self>,
        mut radio_rx: mpsc::Receiver<Vec<u8>>,
        radio_tx: mpsc::Sender<Vec<u8>>,
        mut host_rx: mpsc::Receiver<Vec<u8>>,
        host_tx: mpsc::Sender<Vec<u8>>,
        mut stop: watch::Receiver<bool>,
    ) {
        let mut psf_tick = tokio::time::interval(PSF_INTERVAL);
        let mut mif_tick = tokio::time::interval(MIF_INTERVAL);
        let mut prune_tick = tokio::time::interval(PRUNE_INTERVAL);

        loop {
            tokio::select! {
                _ = stop.changed() => break,
                _ = psf_tick.tick() => {
                    let f = self.build_action(SUBTYPE_PSF);
                    let _ = radio_tx.send(f).await;
                }
                _ = mif_tick.tick() => {
                    let f = self.build_action(SUBTYPE_MIF);
                    let _ = radio_tx.send(f).await;
                }
                _ = prune_tick.tick() => {
                    let mut s = self.state.lock().unwrap();
                    if prune_stale(&mut s.peers) > 0 {
                        let peers_snapshot = std::mem::take(&mut s.peers);
                        s.election.run(&peers_snapshot);
                        s.peers = peers_snapshot;
                    }
                }
                Some(rframe) = radio_rx.recv() => {
                    for eth in self.on_radio_rx(&rframe) {
                        let _ = host_tx.send(eth).await;
                    }
                }
                Some(hframe) = host_rx.recv() => {
                    if let Some(out) = self.on_host_tx(&hframe) {
                        let _ = radio_tx.send(out).await;
                    }
                }
            }
        }
    }
}
