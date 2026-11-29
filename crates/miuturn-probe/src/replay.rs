//! Offline pcap replay: runs the exact capture decode + TURN state machine
//! against a pcap file, printing per-packet decisions. Diagnostics tool —
//! `miuturn-probe --replay-pcap file.pcap --config probe.toml`

use crate::capture::dispatch;
use crate::config::ProbeConfig;
use crate::decode;
use crate::events::InEvent;
use crate::turnstate::TurnState;
use pcap::Capture;
use std::time::Duration;

fn ev_name(ev: &InEvent) -> String {
    match ev {
        InEvent::CapStats { .. } => "CapStats".into(),
        InEvent::AllocOpened { id, client, .. } => format!("AllocOpened(id={id}, client={client:?})"),
        InEvent::User { id, user } => format!("User(id={id}, user={user})"),
        InEvent::RelayBound { id, relayed } => format!("RelayBound(id={id}, relayed={relayed})"),
        InEvent::Bind { id, peer, channel, .. } => {
            format!("Bind(id={id}, peer={peer}, ch={channel:?})")
        }
        InEvent::Media { id, leg, ingress, payload_len, media, .. } => {
            let media_s = match media {
                crate::rtp::Media::Rtp(h) => format!("Rtp(seq={}, ssrc={:08x})", h.seq, h.ssrc),
                crate::rtp::Media::Rtcp(h) => format!("Rtcp(pt={}, fmt={})", h.pt, h.fmt),
                crate::rtp::Media::Dtls => "Dtls".into(),
                crate::rtp::Media::Other => "Other".into(),
                crate::rtp::Media::TooShort => "TooShort".into(),
            };
            format!(
                "Media(id={id}, leg={}, ingress={ingress}, len={payload_len}, {media_s})",
                leg.as_str()
            )
        }
        InEvent::Rtt { id, rtt_ms } => format!("Rtt(id={id}, rtt={rtt_ms:.1}ms)"),
        InEvent::AllocIdle { id } => format!("AllocIdle(id={id})"),
    }
}

pub fn replay_pcap(path: &std::path::Path, cfg: &ProbeConfig) -> i32 {
    let mut cap = match Capture::from_file(path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("cannot open {path:?}: {e}");
            return 1;
        }
    };
    let link = cap.get_datalink().0 as u32;
    println!("link={link}");
    let mut state = TurnState::new(cfg.turn_port, Duration::from_secs(cfg.idle_timeout_secs));
    let mut n = 0usize;
    let wall = crate::aggregator::wall_ms();
    while let Ok(packet) = cap.next_packet() {
        n += 1;
        let Some(udp) = decode::decode_frame(link, &packet.data) else {
            println!("[{n}] (not decodable as UDP)");
            continue;
        };
        println!(
            "[{n}] {} -> {} len={}",
            udp.src,
            udp.dst,
            udp.payload.len()
        );
        dispatch(&mut state, &udp.src, &udp.dst, udp.payload, wall);
        for ev in state.take_events() {
            println!("      => {}", ev_name(&ev));
        }
    }
    println!("\ntotal packets: {n}, allocations in state: {}", state.alloc_count());
    0
}
