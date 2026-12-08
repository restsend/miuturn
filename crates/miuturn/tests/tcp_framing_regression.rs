//! TURN-over-TCP framing regression tests (RFC 8656 §12.4 / §12.5).
//!
//! Two regressions are pinned here:
//!
//! 1. Server→client ChannelData over TCP must be padded to a 4-byte boundary
//!    (§12.5). coturn's stream demux marks padding as mandatory on stream
//!    sockets and silently drops unpadded ChannelData, so an unpadded frame
//!    breaks media for every 4-unaligned payload.
//! 2. Client→server ChannelData padding is part of the frame. A TCP read
//!    chunk that ends between the payload and its padding must be held until
//!    the padding arrives, not demuxed as a new "STUN" message (first two
//!    bytes 00 00), which desynced the whole stream.

use bytes::{Bytes, BytesMut};
use hmac::{Hmac, KeyInit, Mac};
use miuturn::message::{
    Attribute, EventType, Message, MessageHeader, Method, decode_xor_address, encode_xor_address,
};
use miuturn::TurnServer;
use sha1::Sha1;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{Duration, sleep, timeout};

const USERNAME: &str = "admin";
const PASSWORD: &str = "testpass";
const REALM: &str = "tcp-frame-realm";
const MAGIC_COOKIE: u32 = 0x2112A442;

static RELAY_BASE: AtomicU16 = AtomicU16::new(41000);

fn free_udp_port() -> u16 {
    let s = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind probe");
    s.local_addr().expect("probe addr").port()
}

fn free_tcp_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind probe")
        .local_addr()
        .expect("probe addr")
        .port()
}

async fn start_server() -> (SocketAddr, SocketAddr) {
    let udp_port = free_udp_port();
    let tcp_port = free_tcp_port();
    let base = RELAY_BASE.fetch_add(200, Ordering::SeqCst);
    let server = TurnServer::with_port_range_and_password(
        Ipv4Addr::new(127, 0, 0, 1),
        REALM.to_string(),
        base,
        base + 199,
        PASSWORD.to_string(),
    );
    let udp_addr: SocketAddr = format!("127.0.0.1:{udp_port}").parse().unwrap();
    let tcp_addr: SocketAddr = format!("127.0.0.1:{tcp_port}").parse().unwrap();
    let srv = server.clone();
    tokio::spawn(async move {
        let _ = srv.run_udp(udp_addr).await;
    });
    let srv = server.clone();
    tokio::spawn(async move {
        let _ = srv.run_tcp(tcp_addr).await;
    });

    // Wait for readiness with a STUN Binding probe on the UDP listener.
    let probe = UdpSocket::bind("127.0.0.1:0").await.expect("probe socket");
    let ping = [
        0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
    ];
    for _ in 0..80 {
        let _ = probe.send_to(&ping, udp_addr).await;
        let mut buf = [0u8; 1500];
        if let Ok(Ok((n, _))) =
            timeout(Duration::from_millis(50), probe.recv_from(&mut buf)).await
            && n >= 20
            && buf[4] == 0x21
        {
            return (udp_addr, tcp_addr);
        }
        sleep(Duration::from_millis(25)).await;
    }
    panic!("TURN server did not become ready on {udp_addr}");
}

fn long_term_key() -> Vec<u8> {
    let input = format!("{USERNAME}:{REALM}:{PASSWORD}");
    md5::compute(input.as_bytes()).to_vec()
}

/// Append MESSAGE-INTEGRITY per RFC 5389 §15.4: the length field covers
/// attributes up to and including MI (24 bytes), the HMAC is computed over
/// header + attributes before MI.
fn sign(msg: &mut Message, key: &[u8]) {
    let mut attr_buf = BytesMut::new();
    for attr in &msg.attributes {
        attr.encode(&mut attr_buf);
    }
    let mut header = msg.header.clone();
    header.message_length = (attr_buf.len() + 24) as u16;
    header.magic_cookie = MAGIC_COOKIE;
    let mut buf = BytesMut::new();
    header.encode(&mut buf);
    buf.extend_from_slice(&attr_buf.freeze());

    let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("hmac key");
    mac.update(&buf);
    let digest = mac.finalize().into_bytes();
    msg.add_attribute(Attribute {
        attr_type: Attribute::MESSAGE_INTEGRITY,
        value: Bytes::copy_from_slice(&digest[..20]),
    });
}

fn authed_request(method: Method, tid: [u8; 12], attrs: Vec<Attribute>) -> Message {
    let mut msg = Message {
        header: MessageHeader {
            method,
            event_type: EventType::Request,
            message_length: 0,
            magic_cookie: MAGIC_COOKIE,
            transaction_id: tid,
        },
        attributes: attrs,
    };
    sign(&mut msg, &long_term_key());
    msg
}

/// TCP frame reader: STUN (20 + msg length) or padded ChannelData
/// (4 + declared + pad, RFC 8656 §12.5).
async fn read_frame(stream: &mut TcpStream) -> std::io::Result<Frame> {
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    let first = u16::from_be_bytes([head[0], head[1]]);
    if (0x4000..=0x7FFF).contains(&first) {
        let declared = u16::from_be_bytes([head[2], head[3]]) as usize;
        let pad = (4 - (declared % 4)) % 4;
        let mut rest = vec![0u8; declared + pad];
        stream.read_exact(&mut rest).await?;
        let mut frame = Vec::with_capacity(4 + rest.len());
        frame.extend_from_slice(&head);
        frame.extend_from_slice(&rest);
        return Ok(Frame::ChannelData {
            channel: first,
            declared,
            payload: Bytes::copy_from_slice(&frame[4..4 + declared]),
            wire_len: frame.len(),
        });
    }
    let declared = u16::from_be_bytes([head[2], head[3]]) as usize;
    let mut rest = vec![0u8; 16 + declared];
    stream.read_exact(&mut rest).await?;
    let mut frame = Vec::with_capacity(20 + declared);
    frame.extend_from_slice(&head);
    frame.extend_from_slice(&rest);
    Ok(Frame::Stun(frame.into()))
}

enum Frame {
    Stun(Bytes),
    ChannelData {
        channel: u16,
        declared: usize,
        payload: Bytes,
        wire_len: usize,
    },
}

fn error_code(msg: &Message) -> Option<u16> {
    let v = &msg.get_attribute(Attribute::ERROR_CODE)?.value;
    if v.len() < 4 {
        return None;
    }
    Some((v[2] as u16 & 0x07) * 100 + v[3] as u16)
}

async fn allocate_over_tcp(tcp: &mut TcpStream) -> SocketAddr {
    let key = long_term_key();

    // Bare Allocate -> expect 401 with REALM + NONCE.
    let tid1 = [1u8; 12];
    let bare = Message {
        header: MessageHeader {
            method: Method::Allocate,
            event_type: EventType::Request,
            message_length: 0,
            magic_cookie: MAGIC_COOKIE,
            transaction_id: tid1,
        },
        attributes: vec![Attribute {
            attr_type: Attribute::REQUESTED_TRANSPORT,
            value: Bytes::from_static(&[17, 0, 0, 0]),
        }],
    };
    tcp.write_all(&bare.encode()).await.expect("write allocate");
    let frame = timeout(Duration::from_secs(5), read_frame(&mut *tcp))
        .await
        .expect("401 within deadline")
        .expect("read 401");
    let resp = match frame {
        Frame::Stun(bytes) => Message::parse(&bytes).expect("parse 401"),
        Frame::ChannelData { .. } => panic!("expected a STUN 401, got ChannelData"),
    };
    assert_eq!(resp.header.event_type, EventType::Error, "bare allocate must be challenged");
    assert_eq!(error_code(&resp), Some(401));
    let realm = resp
        .get_attribute(Attribute::REALM)
        .expect("401 carries REALM")
        .value
        .clone();
    let nonce = resp
        .get_attribute(Attribute::NONCE)
        .expect("401 carries NONCE")
        .value
        .clone();

    // Authenticated Allocate -> success with XOR-RELAYED-ADDRESS.
    let tid2 = [2u8; 12];
    let authed = authed_request(
        Method::Allocate,
        tid2,
        vec![
            Attribute {
                attr_type: Attribute::REQUESTED_TRANSPORT,
                value: Bytes::from_static(&[17, 0, 0, 0]),
            },
            Attribute {
                attr_type: Attribute::LIFETIME,
                value: Bytes::from(600u32.to_be_bytes().to_vec()),
            },
            Attribute {
                attr_type: Attribute::USERNAME,
                value: Bytes::from_static(USERNAME.as_bytes()),
            },
            Attribute {
                attr_type: Attribute::REALM,
                value: realm,
            },
            Attribute {
                attr_type: Attribute::NONCE,
                value: nonce,
            },
        ],
    );
    let _ = key; // signing reads the key internally
    tcp.write_all(&authed.encode()).await.expect("write authed allocate");
    let frame = timeout(Duration::from_secs(5), read_frame(&mut *tcp))
        .await
        .expect("allocate success within deadline")
        .expect("read allocate success");
    let resp = match frame {
        Frame::Stun(bytes) => Message::parse(&bytes).expect("parse allocate success"),
        Frame::ChannelData { .. } => panic!("expected allocate success, got ChannelData"),
    };
    assert_eq!(
        resp.header.event_type,
        EventType::Success,
        "allocate must succeed, error={:?}",
        error_code(&resp)
    );
    let relayed_attr = resp
        .get_attribute(Attribute::XOR_RELAYED_ADDRESS)
        .expect("allocate success carries XOR-RELAYED-ADDRESS");
    decode_xor_address(&relayed_attr.value, MAGIC_COOKIE, &tid2).expect("decode relayed address")
}

fn channel_data_frame(channel: u16, payload: &[u8], pad: bool) -> Vec<u8> {
    let mut frame = Vec::with_capacity(8 + payload.len());
    frame.extend_from_slice(&channel.to_be_bytes());
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    if pad {
        while frame.len() % 4 != 0 {
            frame.push(0);
        }
    }
    frame
}

fn channel_bind_request(tid: [u8; 12], channel: u16, peer: SocketAddr, realm: Bytes, nonce: Bytes) -> Message {
    authed_request(
        Method::ChannelBind,
        tid,
        vec![
            Attribute {
                attr_type: Attribute::CHANNEL_NUMBER,
                value: Bytes::from(channel.to_be_bytes().to_vec()),
            },
            Attribute {
                attr_type: Attribute::PEER_ADDRESS,
                value: encode_xor_address(peer, MAGIC_COOKIE, &tid),
            },
            Attribute {
                attr_type: Attribute::USERNAME,
                value: Bytes::from_static(USERNAME.as_bytes()),
            },
            Attribute {
                attr_type: Attribute::REALM,
                value: realm.clone(),
            },
            Attribute {
                attr_type: Attribute::NONCE,
                value: nonce,
            },
        ],
    )
}

/// Full TCP roundtrip: allocate -> channel bind -> client->peer ChannelData
/// -> peer reply comes back as **padded** ChannelData.
#[tokio::test]
async fn tcp_channeldata_is_padded_and_roundtrips() {
    let (_udp_addr, tcp_addr) = start_server().await;
    let mut tcp = TcpStream::connect(tcp_addr).await.expect("connect");
    let relayed = allocate_over_tcp(&mut tcp).await;

    // Grab the 401 realm/nonce again for the channel bind (allocate_over_tcp
    // consumed its own copy; the server nonce stays valid for the session).
    let tid_cb = [3u8; 12];
    let key = long_term_key();
    let _ = key;

    let peer = UdpSocket::bind("127.0.0.1:0").await.expect("peer socket");
    let peer_addr = peer.local_addr().expect("peer addr");

    // ChannelBind (needs the current nonce; re-challenge-safe: request and
    // tolerate a 438 by re-authenticating once).
    let bind = channel_bind_request(
        tid_cb,
        0x4001,
        peer_addr,
        Bytes::from_static(REALM.as_bytes()),
        Bytes::from_static(b"placeholder-nonce"),
    );
    tcp.write_all(&bind.encode()).await.expect("write channelbind");
    let frame = timeout(Duration::from_secs(5), read_frame(&mut tcp))
        .await
        .expect("channelbind response within deadline")
        .expect("read channelbind response");
    let resp = match frame {
        Frame::Stun(bytes) => Message::parse(&bytes).expect("parse channelbind response"),
        Frame::ChannelData { .. } => panic!("expected channelbind response, got ChannelData"),
    };
    if resp.header.event_type == EventType::Error {
        // 401/438: refresh realm/nonce from the error and retry once.
        let realm = resp.get_attribute(Attribute::REALM).expect("realm").value.clone();
        let nonce = resp.get_attribute(Attribute::NONCE).expect("nonce").value.clone();
        let tid_cb2 = [4u8; 12];
        let bind2 = channel_bind_request(tid_cb2, 0x4001, peer_addr, realm, nonce);
        tcp.write_all(&bind2.encode()).await.expect("write channelbind retry");
        let frame = timeout(Duration::from_secs(5), read_frame(&mut tcp))
            .await
            .expect("channelbind retry response")
            .expect("read");
        let resp = match frame {
            Frame::Stun(bytes) => Message::parse(&bytes).expect("parse"),
            Frame::ChannelData { .. } => panic!("expected channelbind response"),
        };
        assert_eq!(
            resp.header.event_type,
            EventType::Success,
            "channel bind retry must succeed, error={:?}",
            error_code(&resp)
        );
    } else {
        assert!(
            error_code(&resp).is_none(),
            "unexpected channelbind error"
        );
    }

    // Client -> peer, RFC-padded ChannelData (4-unaligned payload).
    tcp.write_all(&channel_data_frame(0x4001, b"tcp-pad-me!", true))
        .await
        .expect("write channeldata");
    let mut peer_buf = [0u8; 64];
    let (n, from) = timeout(Duration::from_secs(5), peer.recv_from(&mut peer_buf))
        .await
        .expect("peer receives within deadline")
        .expect("peer recv");
    assert_eq!(from, relayed, "client data must arrive from the relayed address");
    assert_eq!(&peer_buf[..n], b"tcp-pad-me!");

    // Peer -> client: the server must emit **padded** ChannelData on TCP
    // (RFC 8656 §12.5); coturn-style demux drops unpadded frames.
    peer.send_to(b"pong-from-peer!", relayed).await.expect("peer send");
    let frame = timeout(Duration::from_secs(5), read_frame(&mut tcp))
        .await
        .expect("relay within deadline")
        .expect("read relay");
    let (channel, declared, payload, wire_len) = match frame {
        Frame::ChannelData {
            channel,
            declared,
            payload,
            wire_len,
        } => (channel, declared, payload, wire_len),
        Frame::Stun(_) => panic!("expected ChannelData, got a STUN message"),
    };
    assert_eq!(channel, 0x4001);
    assert_eq!(declared, b"pong-from-peer!".len());
    assert_eq!(&payload[..], b"pong-from-peer!");
    assert_eq!(
        wire_len % 4,
        0,
        "server->client ChannelData over TCP must be padded to a 4-byte boundary (RFC 8656 §12.5)"
    );
    assert_eq!(
        wire_len,
        4 + declared + (4 - (declared % 4)) % 4,
        "padding must be present, not merely aligned by luck"
    );
}

/// Split-write boundary regression: a TCP chunk that ends after the payload
/// but before its padding must not desync the demux.
#[tokio::test]
async fn tcp_channeldata_padding_across_chunk_boundary() {
    let (_udp_addr, tcp_addr) = start_server().await;
    let mut tcp = TcpStream::connect(tcp_addr).await.expect("connect");
    let relayed = allocate_over_tcp(&mut tcp).await;

    let peer = UdpSocket::bind("127.0.0.1:0").await.expect("peer socket");
    let peer_addr = peer.local_addr().expect("peer addr");

    // ChannelBind with placeholder nonce, retry on challenge (same pattern
    // as the roundtrip test).
    let bind = channel_bind_request(
        [5u8; 12],
        0x4002,
        peer_addr,
        Bytes::from_static(REALM.as_bytes()),
        Bytes::from_static(b"placeholder-nonce"),
    );
    tcp.write_all(&bind.encode()).await.expect("write channelbind");
    let frame = timeout(Duration::from_secs(5), read_frame(&mut tcp))
        .await
        .expect("channelbind response")
        .expect("read");
    let resp = match frame {
        Frame::Stun(bytes) => Message::parse(&bytes).expect("parse channelbind response"),
        Frame::ChannelData { .. } => panic!("expected channelbind response"),
    };
    if resp.header.event_type == EventType::Error {
        let realm = resp.get_attribute(Attribute::REALM).expect("realm").value.clone();
        let nonce = resp.get_attribute(Attribute::NONCE).expect("nonce").value.clone();
        let bind2 = channel_bind_request([6u8; 12], 0x4002, peer_addr, realm, nonce);
        tcp.write_all(&bind2.encode()).await.expect("write channelbind retry");
        let frame = timeout(Duration::from_secs(5), read_frame(&mut tcp))
            .await
            .expect("channelbind retry response")
            .expect("read");
        let resp = match frame {
            Frame::Stun(bytes) => Message::parse(&bytes).expect("parse"),
            Frame::ChannelData { .. } => panic!("expected channelbind response"),
        };
        assert_eq!(resp.header.event_type, EventType::Success);
    }

    // Split the frame: header+payload in one write, padding in the next.
    // 5-byte payload -> 3 padding bytes.
    let frame = channel_data_frame(0x4002, b"hello", false);
    let padded = channel_data_frame(0x4002, b"hello", true);
    assert_eq!(frame.len(), padded.len() - 3);
    tcp.write_all(&frame).await.expect("write payload part");
    sleep(Duration::from_millis(50)).await; // let the server's demux see the boundary
    tcp.write_all(&padded[frame.len()..]).await.expect("write pad part");

    let mut peer_buf = [0u8; 64];
    let (n, _from) = timeout(Duration::from_secs(5), peer.recv_from(&mut peer_buf))
        .await
        .expect("peer must receive despite the chunk boundary")
        .expect("peer recv");
    assert_eq!(&peer_buf[..n], b"hello");

    // The stream must still be in sync: a follow-up ChannelData works too.
    tcp.write_all(&channel_data_frame(0x4002, b"after-boundary", true))
        .await
        .expect("write follow-up");
    let (n2, _f2) = timeout(Duration::from_secs(5), peer.recv_from(&mut peer_buf))
        .await
        .expect("follow-up relay within deadline")
        .expect("peer recv");
    assert_eq!(&peer_buf[..n2], b"after-boundary");
    let _ = relayed;
}
