//! Two-client relay benchmark through an in-process miuturn server (real wire
//! protocol, auth disabled to keep the bench focused on the relay path).
//!
//! Production same-server call shape: both clients Allocate, CreatePermission
//! + ChannelBind toward each other, then A streams ChannelData to B — every
//! packet funnels through B's allocation pump (internal delivery), the queue
//! full casualty in the field. Escalate `pps` until the server logs
//! "Worker N queue full" and B reports loss.
//!
//! Usage: relaybench [seconds] [pps]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

const MAGIC: u32 = 0x2112_A442;

// ---- wire helpers ----------------------------------------------------------

fn attr(t: u16, body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(4 + body.len() + 3);
    v.extend_from_slice(&t.to_be_bytes());
    v.extend_from_slice(&(body.len() as u16).to_be_bytes());
    v.extend_from_slice(body);
    while v.len() % 4 != 0 {
        v.push(0);
    }
    v
}

fn rand_bytes(n: usize) -> Vec<u8> {
    static COUNTER: AtomicU64 = AtomicU64::new(0x5eed_0000);
    (0..n)
        .map(|i| {
            let c = COUNTER.fetch_add(1, Ordering::Relaxed);
            (c ^ (c >> 8) ^ i as u64) as u8
        })
        .collect()
}

fn xor_addr(addr: SocketAddr, txn: &[u8; 12]) -> Vec<u8> {
    let xport = addr.port() ^ (MAGIC >> 16) as u16;
    let mut body = vec![0, 0x01];
    body.extend_from_slice(&xport.to_be_bytes());
    let octets = match addr.ip() {
        std::net::IpAddr::V4(v4) => v4.octets(),
        std::net::IpAddr::V6(_) => panic!("v4 only bench"),
    };
    let mut cookie_txn = Vec::new();
    cookie_txn.extend_from_slice(&MAGIC.to_be_bytes());
    cookie_txn.extend_from_slice(txn);
    for (i, b) in octets.iter().enumerate() {
        body.push(b ^ cookie_txn[i]);
    }
    body
}

fn decode_xor_addr(body: &[u8], txn: &[u8; 12]) -> Option<SocketAddr> {
    if body.len() < 8 {
        return None;
    }
    let xport = u16::from_be_bytes([body[2], body[3]]) ^ (MAGIC >> 16) as u16;
    let mut cookie_txn = Vec::new();
    cookie_txn.extend_from_slice(&MAGIC.to_be_bytes());
    cookie_txn.extend_from_slice(txn);
    let o: Vec<u8> = body[4..8].iter().zip(cookie_txn.iter()).map(|(b, c)| b ^ c).collect();
    Some(SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(o[0], o[1], o[2], o[3])),
        xport,
    ))
}

fn plain_request(msg_type: u16, txn: &[u8; 12], attrs: &[Vec<u8>]) -> Vec<u8> {
    let mut attrs_flat = Vec::new();
    for a in attrs {
        attrs_flat.extend_from_slice(a);
    }
    let mut v = Vec::with_capacity(20 + attrs_flat.len());
    v.extend_from_slice(&msg_type.to_be_bytes());
    v.extend_from_slice(&(attrs_flat.len() as u16).to_be_bytes());
    v.extend_from_slice(&MAGIC.to_be_bytes());
    v.extend_from_slice(txn);
    v.extend_from_slice(&attrs_flat);
    v
}

fn channel_data(channel: u16, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(4 + payload.len());
    v.extend_from_slice(&channel.to_be_bytes());
    v.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    v.extend_from_slice(payload);
    v
}

fn find_attr<'a>(buf: &'a [u8], want: u16) -> Option<&'a [u8]> {
    let mut off = 20;
    while off + 4 <= buf.len() {
        let t = u16::from_be_bytes([buf[off], buf[off + 1]]);
        let l = u16::from_be_bytes([buf[off + 2], buf[off + 3]]) as usize;
        if off + 4 + l > buf.len() {
            return None;
        }
        if t == want {
            return Some(&buf[off + 4..off + 4 + l]);
        }
        off += 4 + l + ((4 - (l % 4)) % 4);
    }
    None
}

async fn allocate(sock: &UdpSocket, server: &SocketAddr) -> SocketAddr {
    let mut txn = [0u8; 12];
    txn.copy_from_slice(&rand_bytes(12));
    let lifetime = attr(0x000D, &600u32.to_be_bytes());
    let req = plain_request(0x0003, &txn, &[lifetime]);
    sock.send_to(&req, server).await.expect("send allocate");
    let mut buf = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
        .await
        .expect("allocate timeout")
        .expect("allocate recv");
    let cls = buf[0] & 0x11; // error bit check rough: 0x0113 error responses carry ERROR-CODE
    let _ = cls;
    decode_xor_addr(find_attr(&buf[..n], 0x0016).expect("no XOR-RELAYED-ADDRESS"), &txn)
        .expect("bad relayed addr")
}

async fn permission_and_bind(
    sock: &UdpSocket,
    server: &SocketAddr,
    peer_relayed: SocketAddr,
    channel: u16,
) {
    let mut buf = vec![0u8; 2048];
    let mut txn = [0u8; 12];
    txn.copy_from_slice(&rand_bytes(12));
    let perm = plain_request(0x0008, &txn, &[attr(0x0012, &xor_addr(peer_relayed, &txn))]);
    sock.send_to(&perm, server).await.expect("send perm");
    let _ = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf)).await;

    let mut txn = [0u8; 12];
    txn.copy_from_slice(&rand_bytes(12));
    let mut ch_attr = Vec::with_capacity(4);
    ch_attr.extend_from_slice(&channel.to_be_bytes());
    ch_attr.extend_from_slice(&[0, 0]);
    let bind = plain_request(
        0x0009,
        &txn,
        &[attr(0x000C, &ch_attr), attr(0x0012, &xor_addr(peer_relayed, &txn))],
    );
    sock.send_to(&bind, server).await.expect("send bind");
    let _ = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf)).await;
}

fn main() {
    // surface server-side logs (queue full etc.) from the in-process server
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .try_init();

    let secs: u64 = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(10);
    let pps: u64 = std::env::args().nth(2).and_then(|s| s.parse().ok()).unwrap_or(50);
    let batch: usize = std::env::args().nth(3).and_then(|s| s.parse().ok()).unwrap_or(1);

    // production shape: 2-core box → 2 tokio threads (run under `taskset -c 0,1`)
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(run(secs, pps, batch));
}

async fn run(secs: u64, pps: u64, batch: usize) {
    let addr: SocketAddr = "127.0.0.1:34780".parse().unwrap();

    // in-process server, auth disabled, production-shaped worker pool
    let server = Arc::new(miuturn::TurnServer::with_auth_disabled(
        Ipv4Addr::LOCALHOST,
        "repro".into(),
    ));
    {
        let s = server.clone();
        tokio::spawn(async move {
            if let Err(e) = s.run_udp(addr).await {
                eprintln!("server error: {e}");
            }
        });
    }
    tokio::time::sleep(Duration::from_millis(300)).await;

    let a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind a"));
    let b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind b"));

    let relayed_a = allocate(&a, &addr).await;
    let relayed_b = allocate(&b, &addr).await;
    println!("A relayed={relayed_a}  B relayed={relayed_b}");

    permission_and_bind(&a, &addr, relayed_b, 0x4000).await;
    permission_and_bind(&b, &addr, relayed_a, 0x4000).await;
    println!("permissions + channel bindings established");

    let sent = Arc::new(AtomicU64::new(0));
    let recvd = Arc::new(AtomicU64::new(0));

    // A: sender at `pps` in `batch`-packet ticks (audio jitter-buffer batching)
    let send_task = {
        let a = a.clone();
        let sent = sent.clone();
        tokio::spawn(async move {
            let payload = vec![0xA5u8; 160];
            let pkt = channel_data(0x4000, &payload);
            let ticks_per_sec = (pps as f64 / batch as f64).max(1.0);
            let interval = Duration::from_secs_f64(1.0 / ticks_per_sec);
            let mut next = Instant::now();
            let deadline = Instant::now() + Duration::from_secs(secs);
            while Instant::now() < deadline {
                for _ in 0..batch {
                    if a.send_to(&pkt, &addr).await.is_ok() {
                        sent.fetch_add(1, Ordering::Relaxed);
                    }
                }
                next += interval;
                let now = Instant::now();
                if next > now {
                    tokio::time::sleep_until(next.into()).await;
                } else {
                    next = now;
                }
            }
        })
    };

    // B: receiver counting ChannelData frames
    let recv_task = {
        let b = b.clone();
        let recvd = recvd.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            let deadline = Instant::now() + Duration::from_secs(secs + 2);
            while Instant::now() < deadline {
                if let Ok(Ok((n, _))) =
                    tokio::time::timeout(Duration::from_secs(2), b.recv_from(&mut buf)).await
                {
                    if n >= 4 && u16::from_be_bytes([buf[0], buf[1]]) == 0x4000 {
                        recvd.fetch_add(1, Ordering::Relaxed);
                    }
                } else {
                    break;
                }
            }
        })
    };

    let _ = tokio::join!(send_task, recv_task);

    let s = sent.load(Ordering::Relaxed);
    let r = recvd.load(Ordering::Relaxed);
    println!(
        "sent={s} recv={r} loss={} ({:.2}%)",
        s.saturating_sub(r),
        if s == 0 { 0.0 } else { (s - r) as f64 / s as f64 * 100.0 }
    );
    println!("=== now checking server log for queue full ===");
    let snap = server.stats();
    println!(
        "server stats: total_queue_drops={} total_messages={}",
        snap.total_queue_drops, snap.total_messages
    );
}
