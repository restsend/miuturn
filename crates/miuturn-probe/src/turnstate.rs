//! Wire-learned TURN allocation state.
//!
//! The probe knows nothing about the TURN server implementation. The whole
//! allocation table is reconstructed from the wire:
//!   * Allocate success response -> XOR-RELAYED-ADDRESS (client<->relay binding)
//!   * Allocate/ChannelBind USERNAME -> who
//!   * ChannelBind/CreatePermission -> peer set and channel mapping
//!   * payload byte-equality correlation -> fallback for allocations whose
//!     control traffic we never saw (mid-join)
//!
//! Same-server (hairpin) relaying inside the server never touches the wire;
//! the two outer legs are still measured normally.

use crate::events::InEvent;
use crate::stun;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

#[derive(Debug)]
pub struct Alloc {
    pub id: u64,
    pub client: Option<SocketAddr>,
    pub relayed: Option<SocketAddr>,
    pub relay_port: Option<u16>,
    pub user: Option<String>,
    pub peers: HashSet<SocketAddr>,
    pub channels: HashMap<u16, SocketAddr>,
    pub last_seen: Instant,
    #[allow(dead_code)] // diagnostics/debug
    pub created_wall_ms: i64,
    /// true when created without ever seeing its Allocate exchange
    pub mid_join: bool,
}

pub struct TurnState {
    pub turn_port: u16,
    pub idle_timeout: Duration,
    next_id: u64,
    by_client: HashMap<SocketAddr, u64>,
    by_relay_port: HashMap<u16, u64>,
    pub allocs: HashMap<u64, Alloc>,
    /// payload-hash ring for mid-join correlation:
    /// (hash, client tuple that carried this payload, when)
    corr_ring: VecDeque<(u64, SocketAddr, Instant)>,
    /// txn id -> (first-seen instant, alloc id or 0 if none yet)
    rtt_pending: HashMap<[u8; 12], (Instant, u64)>,
    /// events produced while processing the current packet
    pub events: Vec<InEvent>,
    wall_now_ms: i64,
}

const CORR_RING_CAP: usize = 512;
const CORR_TTL: Duration = Duration::from_secs(3);
const RTT_TTL: Duration = Duration::from_secs(10);

impl TurnState {
    pub fn new(turn_port: u16, idle_timeout: Duration) -> Self {
        Self {
            turn_port,
            idle_timeout,
            next_id: 1,
            by_client: HashMap::new(),
            by_relay_port: HashMap::new(),
            allocs: HashMap::new(),
            corr_ring: VecDeque::new(),
            rtt_pending: HashMap::new(),
            events: Vec::new(),
            wall_now_ms: 0,
        }
    }

    pub fn take_events(&mut self) -> Vec<InEvent> {
        std::mem::take(&mut self.events)
    }

    fn alloc_by_client_mut(&mut self, client: &SocketAddr) -> Option<&mut Alloc> {
        let id = self.by_client.get(client).copied()?;
        self.allocs.get_mut(&id)
    }

    fn create_alloc(&mut self, client: Option<SocketAddr>, mid_join: bool) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        let a = Alloc {
            id,
            client,
            relayed: None,
            relay_port: None,
            user: None,
            peers: HashSet::new(),
            channels: HashMap::new(),
            last_seen: Instant::now(),
            created_wall_ms: self.wall_now_ms,
            mid_join,
        };
        if let Some(c) = client {
            self.by_client.insert(c, id);
        }
        self.allocs.insert(id, a);
        self.events.push(InEvent::AllocOpened {
            id,
            client,
            relayed: None,
            wall_ms: self.wall_now_ms,
        });
        id
    }

    /// Client-leg ingress (client -> :turn_port).
    pub fn on_client_ingress(&mut self, src: SocketAddr, payload: &[u8], wall_ms: i64) {
        self.wall_now_ms = wall_ms;
        // ChannelData: media from client with channel number
        if stun::looks_like_channel_data(payload) {
            if let Some(inner) = stun::channel_data_payload(payload) {
                let ch = stun::channel_of_channel_data(payload);
                let peer = self
                    .alloc_by_client_mut(&src)
                    .and_then(|a| a.channels.get(&ch).copied());
                let id = self.ensure_client_alloc(src);
                self.note_corr(inner, src);
                self.emit_media(id, crate::events::Leg::Client, true, peer, inner);
            }
            return;
        }
        // STUN
        let Some(msg) = stun::parse(payload) else {
            return; // random UDP on the TURN port — ignore
        };
        match (msg.class, msg.method) {
            (stun::StunClass::Request, _) => {
                self.rtt_pending.insert(msg.txn, (Instant::now(), 0));
                // USERNAME present on Allocate/ChannelBind/Refresh (long-term)
                if let Some(user) = &msg.username {
                    let display = stun::display_username(user);
                    let changed = self
                        .alloc_by_client_mut(&src)
                        .is_some_and(|a| a.user.as_deref() != Some(display.as_str()));
                    if changed {
                        if let Some(a) = self.alloc_by_client_mut(&src) {
                            a.user = Some(display.clone());
                        }
                        if let Some(id) = self.by_client.get(&src).copied() {
                            self.events.push(InEvent::User { id, user: display });
                        }
                    }
                }
                match msg.method {
                    stun::METHOD_ALLOCATE => {
                        // create the allocation now; relay port arrives with
                        // the success response
                        if self.by_client.get(&src).is_none() {
                            let _ = self.create_alloc(Some(src), false);
                        }
                    }
                    stun::METHOD_CHANNEL_BIND => {
                        let id = self.ensure_client_alloc(src);
                        if let (Some(ch), Some(peer)) = (msg.channel, msg.xor_peers.first()) {
                            if let Some(a) = self.allocs.get_mut(&id) {
                                a.channels.insert(ch, *peer);
                                a.peers.insert(*peer);
                            }
                            self.events.push(InEvent::Bind {
                                id,
                                peer: *peer,
                                channel: Some(ch),
                                wall_ms: self.wall_now_ms,
                            });
                        }
                    }
                    stun::METHOD_CREATE_PERMISSION => {
                        let id = self.ensure_client_alloc(src);
                        for peer in &msg.xor_peers {
                            if let Some(a) = self.allocs.get_mut(&id) {
                                a.peers.insert(*peer);
                            }
                            self.events.push(InEvent::Bind {
                                id,
                                peer: *peer,
                                channel: None,
                                wall_ms: self.wall_now_ms,
                            });
                        }
                    }
                    _ => {}
                }
                if let Some(id) = self.by_client.get(&src) {
                    if let Some(a) = self.allocs.get_mut(id) {
                        a.last_seen = Instant::now();
                    }
                }
            }
            (stun::StunClass::Indication, m) => {
                // Send indication: client -> peer media without a channel
                if m == stun::METHOD_SEND {
                    if let Some(data) = msg.data {
                        let id = self.ensure_client_alloc(src);
                        let peer = msg.xor_peers.first().copied();
                        if let (Some(pid), Some(peer)) = (self.by_client.get(&src), peer) {
                            if let Some(a) = self.allocs.get_mut(pid) {
                                a.peers.insert(peer);
                                a.last_seen = Instant::now();
                            }
                        }
                        self.note_corr(data, src);
                        self.emit_media(id, crate::events::Leg::Client, true, peer, data);
                    }
                }
            }
            _ => {}
        }
    }

    /// Client-leg egress (:turn_port -> client).
    pub fn on_client_egress(&mut self, dst: SocketAddr, payload: &[u8], wall_ms: i64) {
        self.wall_now_ms = wall_ms;
        if stun::looks_like_channel_data(payload) {
            if let Some(inner) = stun::channel_data_payload(payload) {
                let ch = stun::channel_of_channel_data(payload);
                let peer = self
                    .alloc_by_client_mut(&dst)
                    .and_then(|a| a.channels.get(&ch).copied());
                if let Some(id) = self.by_client.get(&dst).copied() {
                    self.note_corr(inner, dst);
                    self.emit_media(id, crate::events::Leg::Client, false, peer, inner);
                    if let Some(a) = self.allocs.get_mut(&id) {
                        a.last_seen = Instant::now();
                    }
                }
            }
            return;
        }
        let Some(msg) = stun::parse(payload) else { return };
        match (msg.class, msg.method) {
            (stun::StunClass::Success, m) => {
                // RTT completion for any response
                if let Some((t0, _)) = self.rtt_pending.remove(&msg.txn) {
                    let rtt = t0.elapsed().as_secs_f64() * 1000.0;
                    if let Some(id) = self.by_client.get(&dst).copied() {
                        self.events.push(InEvent::Rtt { id, rtt_ms: rtt });
                    }
                }
                if m == stun::METHOD_ALLOCATE {
                    if let Some(relayed) = msg.xor_relayed {
                        self.bind_relayed(dst, relayed);
                    }
                }
            }
            (stun::StunClass::Indication, m) => {
                // Data indication: media peer -> client (server -> client dir)
                if m == stun::METHOD_DATA {
                    if let Some(data) = msg.data {
                        if let Some(id) = self.by_client.get(&dst).copied() {
                            let peer = msg.xor_peers.first().copied();
                            self.note_corr(data, dst);
                            self.emit_media(id, crate::events::Leg::Client, false, peer, data);
                            if let Some(a) = self.allocs.get_mut(&id) {
                                a.last_seen = Instant::now();
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// Relay-leg ingress (peer -> relayed port).
    pub fn on_relay_ingress(
        &mut self,
        src: SocketAddr,
        relay_port: u16,
        payload: &[u8],
        wall_ms: i64,
    ) {
        self.wall_now_ms = wall_ms;
        let id = self.ensure_relay_alloc(relay_port, payload);
        if let Some(id) = id {
            if let Some(a) = self.allocs.get_mut(&id) {
                a.peers.insert(src);
                a.last_seen = Instant::now();
            }
            self.emit_media(id, crate::events::Leg::Peer, true, Some(src), payload);
        }
    }

    /// Relay-leg egress (relayed port -> peer).
    pub fn on_relay_egress(
        &mut self,
        dst: SocketAddr,
        relay_port: u16,
        payload: &[u8],
        wall_ms: i64,
    ) {
        self.wall_now_ms = wall_ms;
        let id = self.ensure_relay_alloc(relay_port, payload);
        if let Some(id) = id {
            if let Some(a) = self.allocs.get_mut(&id) {
                a.peers.insert(dst);
                a.last_seen = Instant::now();
            }
            self.emit_media(id, crate::events::Leg::Peer, false, Some(dst), payload);
        }
    }

    /// Ensure an allocation exists for traffic on relay port `port`; for
    /// unknown ports try payload correlation against recent client-leg media,
    /// else create a mid-join allocation.
    fn ensure_relay_alloc(&mut self, port: u16, payload: &[u8]) -> Option<u64> {
        if let Some(id) = self.by_relay_port.get(&port).copied() {
            return Some(id);
        }
        // correlation fallback: does this exact payload appear in recent
        // client-leg traffic?
        let h = hash64(payload);
        let client = self
            .corr_ring
            .iter()
            .find(|(ph, _, t)| *ph == h && t.elapsed() < CORR_TTL)
            .map(|(_, c, _)| *c);
        let id = match client {
            Some(c) => {
                // reuse the client's allocation if it exists, else create
                if let Some(id) = self.by_client.get(&c).copied() {
                    id
                } else {
                    self.create_alloc(Some(c), true)
                }
            }
            None => self.create_alloc(None, true),
        };
        if let Some(a) = self.allocs.get_mut(&id) {
            a.relay_port = Some(port);
            // relayed IP is unknown for mid-join allocs (it is the server's
            // own address, not the peer's) — leave None, port is what matters.
        }
        self.by_relay_port.insert(port, id);
        Some(id)
    }

    fn bind_relayed(&mut self, client: SocketAddr, relayed: SocketAddr) {
        let id = match self.by_client.get(&client).copied() {
            Some(id) => id,
            None => self.create_alloc(Some(client), false),
        };
        let port = relayed.port();
        // A relay port uniquely identifies one allocation; if a stale entry
        // points elsewhere, the old allocation is gone.
        if let Some(prev) = self.by_relay_port.get(&port).copied() {
            if prev != id {
                self.retire(prev);
                // notify the aggregator so its AggAlloc is closed instead of
                // leaking (punch-before-response reordering makes this the
                // COMMON path for mid-join allocations)
                self.events.push(InEvent::AllocIdle { id: prev });
            }
        }
        self.by_relay_port.insert(port, id);
        if let Some(a) = self.allocs.get_mut(&id) {
            a.relayed = Some(relayed);
            a.relay_port = Some(port);
            a.mid_join = false;
            a.last_seen = Instant::now();
        }
        self.events.push(InEvent::RelayBound { id, relayed });
    }

    fn ensure_client_alloc(&mut self, client: SocketAddr) -> u64 {
        if let Some(id) = self.by_client.get(&client).copied() {
            return id;
        }
        self.create_alloc(Some(client), false)
    }

    fn note_corr(&mut self, payload: &[u8], client: SocketAddr) {
        let h = hash64(payload);
        self.corr_ring.push_back((h, client, Instant::now()));
        while self.corr_ring.len() > CORR_RING_CAP {
            self.corr_ring.pop_front();
        }
    }

    fn emit_media(
        &mut self,
        id: u64,
        leg: crate::events::Leg,
        ingress: bool,
        peer: Option<SocketAddr>,
        payload: &[u8],
    ) {
        self.events.push(InEvent::Media {
            id,
            leg,
            ingress,
            peer,
            wall_ms: self.wall_now_ms,
            payload_len: payload.len(),
            media: crate::rtp::classify_media(payload),
        });
    }

    /// Remove allocations idle beyond the timeout. Returns retired ids.
    pub fn reap_idle(&mut self) -> Vec<u64> {
        let now = Instant::now();
        let timeout = self.idle_timeout;
        let mut retired = Vec::new();
        let ids: Vec<u64> = self
            .allocs
            .values()
            .filter(|a| now.duration_since(a.last_seen) > timeout)
            .map(|a| a.id)
            .collect();
        for id in ids {
            self.retire(id);
            retired.push(id);
            self.events.push(InEvent::AllocIdle { id });
        }
        // rtt hygiene
        self.rtt_pending.retain(|_, (t, _)| t.elapsed() < RTT_TTL);
        retired
    }

    fn retire(&mut self, id: u64) {
        if let Some(a) = self.allocs.remove(&id) {
            if let Some(c) = a.client {
                if self.by_client.get(&c) == Some(&id) {
                    self.by_client.remove(&c);
                }
            }
            if let Some(p) = a.relay_port {
                if self.by_relay_port.get(&p) == Some(&id) {
                    self.by_relay_port.remove(&p);
                }
            }
        }
    }

    #[allow(dead_code)] // diagnostics/debug
    pub fn alloc_count(&self) -> usize {
        self.allocs.len()
    }

    /// True when `port` belongs to a known relayed address.
    pub fn is_relay_port(&self, port: u16) -> bool {
        self.by_relay_port.contains_key(&port)
    }
}

fn hash64(b: &[u8]) -> u64 {
    // FNV-1a: media payloads differ in seq/bytes, collisions astronomically
    // unlikely for correlation purposes.
    let mut h: u64 = 0xcbf29ce484222325;
    for &x in b {
        h ^= x as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}
