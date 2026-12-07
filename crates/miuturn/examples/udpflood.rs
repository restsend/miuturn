//! Single-source UDP STUN flood: measures the per-worker drain rate of a
//! TURN server. All packets come from one source address, so the server's
//! `hash(peer) % workers` dispatch pins every packet to ONE worker —
//! the receive-vs-respond rate bounds that worker's throughput.
//!
//! Usage: udpflood [server_addr] [seconds]
//! Prints sent/received pps. A gap between them = queue-full drops server-side.

use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

fn binding_request() -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[0..2].copy_from_slice(&0x0001u16.to_be_bytes()); // Binding Request
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes()); // msg length
    pkt[4..8].copy_from_slice(&0x2112A442u32.to_be_bytes()); // magic cookie
    pkt[8..20].copy_from_slice(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c]);
    pkt
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    let addr = std::env::args().nth(1).unwrap_or_else(|| "127.0.0.1:3478".into());
    let secs: u64 = std::env::args().nth(2).and_then(|s| s.parse().ok()).unwrap_or(10);

    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind"));
    let pkt = binding_request();

    let sent = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let recv = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let deadline = Instant::now() + Duration::from_secs(secs);

    let send_task = {
        let sent = sent.clone();
        let sock = sock.clone();
        tokio::spawn(async move {
            while Instant::now() < deadline {
                for _ in 0..64 {
                    if sock.send_to(&pkt, &addr).await.is_ok() {
                        sent.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                }
                tokio::task::yield_now().await;
            }
        })
    };

    let recv_task = {
        let recv = recv.clone();
        let sock = sock.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 1024];
            while Instant::now() < deadline {
                if sock.try_recv(&mut buf).is_ok() {
                    recv.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                } else {
                    tokio::task::yield_now().await;
                }
            }
        })
    };

    let _ = tokio::join!(send_task, recv_task);

    let s = sent.load(std::sync::atomic::Ordering::Relaxed);
    let r = recv.load(std::sync::atomic::Ordering::Relaxed);
    println!(
        "sent={} ({:.0} pps) recv={} ({:.0} pps) drop_or_pending={}",
        s,
        s as f64 / secs as f64,
        r,
        r as f64 / secs as f64,
        s.saturating_sub(r)
    );
}
