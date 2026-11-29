//! libpcap capture thread: opens the interface, applies the BPF filter and
//! feeds decoded events to the aggregator. This is the only component
//! requiring CAP_NET_RAW / root.

use crate::aggregator::{mono_ms, wall_ms};
use crate::config::ProbeConfig;
use crate::decode::{self, DLT_EN10MB, DLT_LINUX_SLL, DLT_LINUX_SLL2, DLT_LOOP, DLT_NULL, DLT_RAW};
use crate::events::InEvent;
use crate::turnstate::TurnState;
use pcap::{Capture, Device};
use std::net::SocketAddr;
use std::sync::mpsc::Sender;
use std::time::Duration;

/// A capture decode/dispatch panic on one weird packet must not kill the
/// probe (and drop the whole learned flow table). One malformed frame is
/// logged and skipped; the process only dies for systemic failures.
const MAX_CONSECUTIVE_READ_ERRORS: u32 = 100;

pub fn find_device(name: &str) -> Result<Device, String> {
    if name == "auto" {
        return Device::lookup()
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "no default device found".to_string());
    }
    let devices = Device::list().map_err(|e| e.to_string())?;
    devices
        .into_iter()
        .find(|d| d.name == name)
        .ok_or_else(|| format!("interface {name:?} not found"))
}

pub fn run_capture(cfg: ProbeConfig, tx: Sender<InEvent>) -> Result<(), String> {
    let dev = find_device(&cfg.interface)?;
    let filter = cfg.bpf_filter();
    tracing::info!(
        device = %dev.name,
        filter = %filter,
        snaplen = cfg.snaplen,
        "opening capture"
    );

    let mut cap = Capture::from_device(dev)
        .map_err(|e| e.to_string())?
        .promisc(cfg.promisc)
        .snaplen(cfg.snaplen as i32)
        .buffer_size((cfg.buffer_mb as i32) * 1024 * 1024)
        .timeout(1000) // ms — lets us emit stats + reap periodically
        .immediate_mode(true) // deliver per-packet; macOS BPF buffers otherwise
        .open()
        .map_err(|e| e.to_string())?;

    cap.filter(&filter, true).map_err(|e| e.to_string())?;
    let link = cap.get_datalink().0 as u32;
    if !matches!(
        link,
        DLT_EN10MB | DLT_LINUX_SLL | DLT_LINUX_SLL2 | DLT_NULL | DLT_LOOP | DLT_RAW
    ) {
        return Err(format!("unsupported datalink type {link} on this interface"));
    }
    tracing::info!(link, "capture active");

    let idle = Duration::from_millis(cfg.idle_timeout_secs.max(1) * 1000);
    let mut state = TurnState::new(cfg.turn_port, idle);
    let mut last_stats = mono_ms();
    let mut last_reap = mono_ms();
    let mut consecutive_errors: u32 = 0;

    loop {
        let packet = match cap.next_packet() {
            Ok(p) => {
                consecutive_errors = 0;
                p
            }
            Err(pcap::Error::TimeoutExpired) => {
                // idle interface: the timeout is our tick
                periodic(&mut cap, &tx, &mut state, &mut last_stats, &mut last_reap);
                continue;
            }
            Err(e) => {
                consecutive_errors += 1;
                tracing::warn!(error = %e, consecutive = consecutive_errors, "capture read error");
                if consecutive_errors >= MAX_CONSECUTIVE_READ_ERRORS {
                    // persistent failure (device gone etc.) — fail fast instead
                    // of busy-looping; systemd restarts with a fresh capture.
                    return Err(format!("capture failing continuously: {e}"));
                }
                continue;
            }
        };

        let wall = wall_ms();
        // isolate per-packet decode/dispatch: a pathological frame must not
        // take down the probe's learned state
        let processed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Some(udp) = decode::decode_frame(link, &packet.data) {
                dispatch(&mut state, &udp.src, &udp.dst, udp.payload, wall);
            }
        }));
        if processed.is_err() {
            tracing::error!(frame_len = packet.data.len(), "panic while processing a frame — skipped");
            continue;
        }
        for ev in state.take_events() {
            if tx.send(ev).is_err() {
                return Ok(()); // aggregator gone
            }
        }
        // Busy interface: packets arrive continuously and next_packet never
        // times out — drive stats/reap by wall clock instead.
        periodic(&mut cap, &tx, &mut state, &mut last_stats, &mut last_reap);
    }
}

fn periodic(
    cap: &mut Capture<pcap::Active>,
    tx: &Sender<InEvent>,
    state: &mut TurnState,
    last_stats: &mut u64,
    last_reap: &mut u64,
) {
    let now = mono_ms();
    if now.saturating_sub(*last_stats) >= 1_000 {
        *last_stats = now;
        if let Ok(s) = cap.stats() {
            let dropped = s.dropped as u64;
            if dropped > 0 {
                tracing::warn!(dropped, "capture kernel buffer drops — data degraded");
            }
            let _ = tx.send(InEvent::CapStats {
                received: s.received as u64,
                dropped,
            });
        }
    }
    if now.saturating_sub(*last_reap) >= 5_000 {
        *last_reap = now;
        for id in state.reap_idle() {
            tracing::debug!(id, "allocation idle-expired");
        }
        for ev in state.take_events() {
            let _ = tx.send(ev);
        }
    }
}

/// Route one decoded UDP packet through the TURN state machine.
pub fn dispatch(
    state: &mut TurnState,
    src: &SocketAddr,
    dst: &SocketAddr,
    payload: &[u8],
    wall: i64,
) {
    // relay ports are learned dynamically; consult them first
    let src_is_relay = state.is_relay_port(src.port());
    let dst_is_relay = state.is_relay_port(dst.port());
    let src_is_turn = src.port() == state.turn_port;
    let dst_is_turn = dst.port() == state.turn_port;

    if dst_is_turn && !src_is_turn {
        state.on_client_ingress(*src, payload, wall);
    } else if src_is_turn && !dst_is_turn {
        state.on_client_egress(*dst, payload, wall);
    } else if dst_is_relay {
        state.on_relay_ingress(*src, dst.port(), payload, wall);
    } else if src_is_relay {
        state.on_relay_egress(*dst, src.port(), payload, wall);
    }
    // anything else: not TURN traffic on any known leg — ignored
}
