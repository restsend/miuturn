//! Regression (field 2026-12-08, ruzhila prod): a single 242-byte forged
//! UDP ChannelData frame (declared_len=17999) panicked the UDP worker task
//! (`range end out of bounds: 18003 <= 242`) and took the whole listener
//! down for every client. After the checked-arithmetic fix
//! (udp_channeldata_payload) the frame must be silently rejected and the
//! server must keep serving subsequent clients.

use std::net::SocketAddr;

fn init_test_logging() {
    let _ = tracing_subscriber::fmt()
        .with_test_writer()
        .with_max_level(tracing::Level::DEBUG)
        .try_init();
}
use std::time::Duration;
use tokio::net::UdpSocket;

const SERVER_ADDR: &str = "127.0.0.1:3490";

fn stun_binding(tid: [u8; 12]) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&0x0001u16.to_be_bytes());
    m.extend_from_slice(&0u16.to_be_bytes());
    m.extend_from_slice(&0x2112A442u32.to_be_bytes());
    m.extend_from_slice(&tid);
    m
}

async fn binding_roundtrip(sock: &UdpSocket) -> bool {
    let _ = sock.send_to(&stun_binding(rand_bytes12()), SERVER_ADDR).await;
    let mut buf = vec![0u8; 512];
    match tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut buf)).await {
        Ok(Ok(n)) => n >= 20 && buf[0] == 0x01 && buf[1] == 0x01,
        _ => false,
    }
}

fn rand_bytes12() -> [u8; 12] {
    let mut t = [0u8; 12];
    for (i, b) in t.iter_mut().enumerate() {
        *b = (i as u8).wrapping_add(0x5A);
    }
    t
}

#[tokio::test]
async fn forged_channeldata_frames_do_not_kill_the_listener() {
    let relay_addr: std::net::Ipv4Addr = "0.0.0.0".parse().unwrap();
    init_test_logging();
    let server = miuturn::server::TurnServer::new(relay_addr, "fuzz".to_string());
    let server_addr: SocketAddr = SERVER_ADDR.parse().unwrap();
    let srv = server.clone();
    tokio::spawn(async move {
        if let Err(e) = srv.run_udp(server_addr).await {
            eprintln!("[test] UDP server exited: {e}");
        }
    });
    tokio::time::sleep(Duration::from_millis(150)).await;

    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // Baseline: server answers STUN binding.
    assert!(
        binding_roundtrip(&sock).await,
        "baseline binding must succeed before the forged frames"
    );

    // The exact field vector: declared_len=17999, frame 242 B — this used to
    // panic the worker (Bytes::slice(4..18003) on a 242-byte buffer).
    let forged = {
        let mut v = Vec::with_capacity(242);
        v.extend_from_slice(&0x4000u16.to_be_bytes());
        v.extend_from_slice(&17999u16.to_be_bytes());
        v.extend((0..238u32).map(|i| (i * 7) as u8));
        v
    };
    for _ in 0..5 {
        sock.send_to(&forged, SERVER_ADDR).await.unwrap();
    }
    // Saturation burst.
    for _ in 0..50 {
        sock.send_to(&forged, SERVER_ADDR).await.unwrap();
    }

    tokio::time::sleep(Duration::from_millis(500)).await;

    // Invariant: the listener survived and still serves new clients.
    let fresh = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    assert!(
        binding_roundtrip(&fresh).await,
        "listener must survive forged ChannelData frames and keep serving"
    );
}
