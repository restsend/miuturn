//! Minimal STUN/TURN wire parsing (RFC 5389/5766).
//!
//! Authentication uses HMAC — messages are *signed*, not encrypted, so all
//! attributes are readable on the wire. XOR-obfuscated addresses only use the
//! magic cookie + transaction id, both plaintext: no password required.
//! This module never needs anything from the TURN server implementation.

use std::net::{IpAddr, SocketAddr};

pub const MAGIC_COOKIE: u32 = 0x2112_A442;

// STUN methods (12-bit) we care about.
pub const METHOD_ALLOCATE: u16 = 3;
#[allow(dead_code)] // protocol completeness; Refresh refreshes last_seen via the USERNAME path
pub const METHOD_REFRESH: u16 = 4;
pub const METHOD_SEND: u16 = 6;
pub const METHOD_DATA: u16 = 7;
pub const METHOD_CREATE_PERMISSION: u16 = 8;
pub const METHOD_CHANNEL_BIND: u16 = 9;

// Attribute types.
const ATTR_USERNAME: u16 = 0x0006;
const ATTR_CHANNEL_NUMBER: u16 = 0x000C;
const ATTR_LIFETIME: u16 = 0x000D;
const ATTR_XOR_PEER_ADDRESS: u16 = 0x0012;
const ATTR_DATA: u16 = 0x0013;
const ATTR_XOR_RELAYED_ADDRESS: u16 = 0x0016;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StunClass {
    Request,
    Indication,
    Success,
    Error,
}

#[derive(Debug)]
pub struct StunMsg<'a> {
    pub class: StunClass,
    pub method: u16,
    pub txn: [u8; 12],
    /// USERNAME attribute (both short-term and coturn-style "expiry:user").
    pub username: Option<String>,
    /// XOR-RELAYED-ADDRESS (present in Allocate success responses).
    pub xor_relayed: Option<SocketAddr>,
    /// XOR-PEER-ADDRESS (may repeat: CreatePermission, Send/Data indications).
    pub xor_peers: Vec<SocketAddr>,
    /// CHANNEL-NUMBER (ChannelBind).
    pub channel: Option<u16>,
    /// DATA attribute payload (Send/Data indications carrying media).
    pub data: Option<&'a [u8]>,
    /// LIFETIME (Refresh/Allocate).
    pub lifetime: Option<u32>,
}

/// True when the buffer plausibly starts with a STUN message (RFC 5389):
/// version bits 00 + magic cookie at offset 4.
pub fn looks_like_stun(b: &[u8]) -> bool {
    b.len() >= 20
        && (b[0] & 0xC0) == 0
        && u32::from_be_bytes([b[4], b[5], b[6], b[7]]) == MAGIC_COOKIE
}

/// True when the buffer is a TURN ChannelData wrapper (channel in
/// 0x4000..=0x7FFF). The declared length may exceed the captured bytes when
/// snaplen truncates large media — still valid; the payload is clamped.
pub fn looks_like_channel_data(b: &[u8]) -> bool {
    if b.len() < 4 {
        return false;
    }
    let ch = u16::from_be_bytes([b[0], b[1]]);
    (0x4000..=0x7FFF).contains(&ch)
}

pub fn channel_of_channel_data(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

/// Payload inside a ChannelData wrapper. When snaplen truncated the datagram,
/// returns the available prefix (enough for RTP header classification).
pub fn channel_data_payload(b: &[u8]) -> Option<&[u8]> {
    if b.len() < 4 {
        return None;
    }
    let declared = u16::from_be_bytes([b[2], b[3]]) as usize;
    let end = (4 + declared).min(b.len());
    Some(&b[4..end])
}

/// Parse a STUN message. Returns None for malformed frames.
pub fn parse(b: &[u8]) -> Option<StunMsg<'_>> {
    if !looks_like_stun(b) {
        return None;
    }
    let t = u16::from_be_bytes([b[0], b[1]]);
    let len = u16::from_be_bytes([b[2], b[3]]) as usize;
    // Tolerate snaplen truncation: parse whatever attributes fit in the
    // captured bytes; the declared message length only drives the walk.
    let end = (20 + len).min(b.len());
    let mut txn = [0u8; 12];
    txn.copy_from_slice(&b[8..20]);

    // Bit layout of the 16-bit type field (bit0 = LSB), derived from the
    // RFC-assigned values (Allocate=0x0003, SendInd=0x0016, ChannelBind=0x0009,
    // Binding=0x0001, BindingSucc=0x0101):
    //   M0@0 M1@1 M2@2 M3@3 C2@4 M4@5 M5@6 M6@7 C1@8 M7@9 M8@10 M9@11
    //   M10@12 M11@13
    let class = match ((t >> 8) & 0x1, (t >> 4) & 0x1) {
        (0, 0) => StunClass::Request,
        (0, 1) => StunClass::Indication,
        (1, 0) => StunClass::Success,
        _ => StunClass::Error,
    };
    let method = ((t >> 0) & 0x1) << 0
        | ((t >> 1) & 0x1) << 1
        | ((t >> 2) & 0x1) << 2
        | ((t >> 3) & 0x1) << 3
        | ((t >> 5) & 0x1) << 4
        | ((t >> 6) & 0x1) << 5
        | ((t >> 7) & 0x1) << 6
        | ((t >> 9) & 0x1) << 7
        | ((t >> 10) & 0x1) << 8
        | ((t >> 11) & 0x1) << 9
        | ((t >> 12) & 0x1) << 10
        | ((t >> 13) & 0x1) << 11;

    let mut msg = StunMsg {
        class,
        method,
        txn,
        username: None,
        xor_relayed: None,
        xor_peers: Vec::new(),
        channel: None,
        data: None,
        lifetime: None,
    };

    let mut off = 20usize;
    let end = end; // captured end (may be < declared end under truncation)
    while off + 4 <= end {
        let at = u16::from_be_bytes([b[off], b[off + 1]]);
        let alen = u16::from_be_bytes([b[off + 2], b[off + 3]]) as usize;
        let astart = off + 4;
        if astart > end {
            break;
        }
        // value clamped to captured bytes (truncated DATA etc.)
        let aend = (astart + alen).min(end);
        let v = &b[astart..aend];
        match at {
            ATTR_USERNAME => {
                msg.username = Some(String::from_utf8_lossy(v).into_owned());
            }
            ATTR_CHANNEL_NUMBER => {
                if v.len() >= 2 {
                    msg.channel = Some(u16::from_be_bytes([v[0], v[1]]));
                }
            }
            ATTR_LIFETIME => {
                if v.len() >= 4 {
                    msg.lifetime = Some(u32::from_be_bytes([v[0], v[1], v[2], v[3]]));
                }
            }
            ATTR_XOR_RELAYED_ADDRESS => {
                if let Some(a) = decode_xor_address(v, &txn) {
                    msg.xor_relayed = Some(a);
                }
            }
            ATTR_XOR_PEER_ADDRESS => {
                if let Some(a) = decode_xor_address(v, &txn) {
                    msg.xor_peers.push(a);
                }
            }
            ATTR_DATA => msg.data = Some(v),
            _ => {}
        }
        // attributes are 4-byte aligned
        off = astart + alen.div_ceil(4) * 4;
    }
    Some(msg)
}

/// Decode XOR-MAPPED style address attribute value (family/addr inside).
/// Layout: [0][family(1)][xport(2)][xaddr(4|16)].
fn decode_xor_address(v: &[u8], txn: &[u8; 12]) -> Option<SocketAddr> {
    if v.len() < 8 {
        return None;
    }
    let family = v[1];
    let cookie_b = MAGIC_COOKIE.to_be_bytes();
    let mut port_b = [v[2], v[3]];
    port_b[0] ^= cookie_b[0];
    port_b[1] ^= cookie_b[1];
    let port = u16::from_be_bytes(port_b);
    match family {
        0x01 => {
            let xored = u32::from_be_bytes([v[4], v[5], v[6], v[7]]);
            let ip = IpAddr::V4(std::net::Ipv4Addr::from(xored ^ MAGIC_COOKIE));
            Some(SocketAddr::new(ip, port))
        }
        0x02 => {
            if v.len() < 20 {
                return None;
            }
            let mut ip_b = [0u8; 16];
            for i in 0..16 {
                let mask = if i < 4 { cookie_b[i] } else { txn[i - 4] };
                ip_b[i] = v[4 + i] ^ mask;
            }
            let ip = IpAddr::V6(std::net::Ipv6Addr::from(ip_b));
            Some(SocketAddr::new(ip, port))
        }
        _ => None,
    }
}

/// Human display name from a coturn REST-style credential ("1700000000:alice"
/// -> "alice"); passes plain usernames through untouched.
pub fn display_username(raw: &str) -> String {
    match raw.rsplit_once(':') {
        Some((prefix, user)) if prefix.chars().all(|c| c.is_ascii_digit()) && !prefix.is_empty() => {
            user.to_string()
        }
        _ => raw.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a STUN message for tests.
    fn build(t: u16, txn: [u8; 12], attrs: &[(&u16, Vec<u8>)]) -> Vec<u8> {
        let mut body = Vec::new();
        for (at, v) in attrs {
            body.extend_from_slice(&at.to_be_bytes());
            body.extend_from_slice(&(v.len() as u16).to_be_bytes());
            body.extend_from_slice(v);
            while body.len() % 4 != 0 {
                body.push(0);
            }
        }
        let mut out = Vec::new();
        out.extend_from_slice(&t.to_be_bytes());
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        out.extend_from_slice(&txn);
        out.extend_from_slice(&body);
        out
    }

    fn xor_v4(ip: [u8; 4], port: u16, txn: &[u8; 12]) -> Vec<u8> {
        let _ = txn;
        let xored = u32::from_be_bytes(ip) ^ MAGIC_COOKIE;
        let pb = port.to_be_bytes();
        let cb = MAGIC_COOKIE.to_be_bytes();
        let mut v = vec![0u8, 1, pb[0] ^ cb[0], pb[1] ^ cb[1]];
        v.extend_from_slice(&xored.to_be_bytes());
        v
    }

    #[test]
    fn allocate_response_decode() {
        let txn = [0xAB; 12];
        let relay = xor_v4([203, 0, 113, 7], 50123, &txn);
        let t: u16 = 0x0103; // Allocate success
        let msg = build(
            t,
            txn,
            &[
                (&ATTR_XOR_RELAYED_ADDRESS, relay),
                (&ATTR_USERNAME, b"1700000000:alice".to_vec()),
            ],
        );
        let m = parse(&msg).expect("parse");
        assert_eq!(m.class, StunClass::Success);
        assert_eq!(m.method, METHOD_ALLOCATE);
        assert_eq!(
            m.xor_relayed,
            Some("203.0.113.7:50123".parse::<SocketAddr>().unwrap())
        );
        assert_eq!(m.username.as_deref(), Some("1700000000:alice"));
        assert_eq!(display_username(m.username.as_deref().unwrap()), "alice");
    }

    #[test]
    fn channel_bind_request_decode() {
        // ChannelBind request = 0x0009
        let txn = [1u8; 12];
        let peer = xor_v4([9, 9, 9, 9], 34567, &txn);
        let mut ch = vec![0x40, 0x01]; // 0x4001
        ch.extend_from_slice(&[0, 0]); // RFFU
        let msg = build(
            0x0009,
            txn,
            &[(&ATTR_CHANNEL_NUMBER, ch), (&ATTR_XOR_PEER_ADDRESS, peer)],
        );
        let m = parse(&msg).expect("parse");
        assert_eq!(m.class, StunClass::Request);
        assert_eq!(m.method, METHOD_CHANNEL_BIND);
        assert_eq!(m.channel, Some(0x4001));
        assert_eq!(
            m.xor_peers,
            vec!["9.9.9.9:34567".parse::<SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn send_indication_decode() {
        // Send indication = 0x0016
        let txn = [7u8; 12];
        let peer = xor_v4([1, 2, 3, 4], 5000, &txn);
        let payload = vec![0x80u8, 0, 0, 1, 0, 0, 0, 0, 1, 2, 3, 4, 0xAA, 0xBB];
        let msg = build(
            0x0016,
            txn,
            &[(&ATTR_XOR_PEER_ADDRESS, peer), (&ATTR_DATA, payload.clone())],
        );
        let m = parse(&msg).expect("parse");
        assert_eq!(m.class, StunClass::Indication);
        assert_eq!(m.method, METHOD_SEND);
        assert_eq!(m.data, Some(payload.as_slice()));
        assert_eq!(
            m.xor_peers,
            vec!["1.2.3.4:5000".parse::<SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn method_decode_binding_and_data_indication() {
        let txn = [9u8; 12];
        // Binding request 0x0001: method bits M0 -> method = 1
        let b_req = build(0x0001, txn, &[]);
        let m = parse(&b_req).unwrap();
        assert_eq!(m.method, 1);
        assert_eq!(m.class, StunClass::Request);

        // Data indication 0x0017
        let msg = build(0x0017, txn, &[(&ATTR_DATA, vec![1, 2, 3])]);
        let m = parse(&msg).unwrap();
        assert_eq!(m.method, METHOD_DATA);
        assert_eq!(m.class, StunClass::Indication);
    }

    #[test]
    fn channel_data_detection() {
        let cd = [0x40u8, 0x01, 0x00, 0x04, 1, 2, 3, 4];
        assert!(looks_like_channel_data(&cd));
        assert_eq!(channel_of_channel_data(&cd), 0x4001);
        assert_eq!(channel_data_payload(&cd), Some(&[1u8, 2, 3, 4][..]));
        // not channel data: STUN request
        assert!(!looks_like_channel_data(&build(0x0003, [0u8; 12], &[])));
    }

    #[test]
    fn snaplen_truncated_stun_still_parses() {
        // Allocate success (0x0103) whose XOR-RELAYED-ADDRESS is early enough
        // to survive a 96-byte capture cut
        let txn = [0xCD; 12];
        let relay = xor_v4([203, 0, 113, 7], 50123, &txn);
        let full = build(
            0x0103,
            txn,
            &[
                (&ATTR_XOR_RELAYED_ADDRESS, relay),
                (&ATTR_USERNAME, b"1700000000:alice_with_a_long_name".to_vec()),
            ],
        );
        assert!(parse(&full).unwrap().xor_relayed.is_some());
        // truncate to 64 bytes: header intact, relay attr intact, username cut
        let cut = &full[..64];
        let m = parse(cut).expect("truncated STUN must still parse");
        assert_eq!(
            m.xor_relayed,
            Some("203.0.113.7:50123".parse::<SocketAddr>().unwrap())
        );
        // DATA attribute clamped to captured bytes
        let txn2 = [7u8; 12];
        let peer = xor_v4([1, 2, 3, 4], 5000, &txn2);
        let payload = vec![0x80u8, 96, 0, 9, 0, 0, 0, 0, 1, 2, 3, 4];
        let mut big_payload = payload.clone();
        big_payload.extend(std::iter::repeat(0xEE).take(400)); // media past snaplen
        let msg = build(
            0x0016,
            txn2,
            &[(&ATTR_XOR_PEER_ADDRESS, peer), (&ATTR_DATA, big_payload)],
        );
        let cut2 = &msg[..120.min(msg.len())];
        let m2 = parse(cut2).expect("truncated send indication must parse");
        let data = m2.data.expect("DATA attr present (clamped)");
        assert_eq!(&data[..12], &payload[..12]);
    }

    #[test]
    fn truncated_channel_data_payload_clamps() {
        // declared 212-byte payload but only 16 bytes captured
        let cd = [0x40u8, 0x02, 0x00, 212]
            .into_iter()
            .chain(0x80u8..0x90)
            .collect::<Vec<u8>>();
        assert_eq!(cd.len(), 20);
        let p = channel_data_payload(&cd).expect("clamped payload");
        assert_eq!(p.len(), 16); // 20 captured - 4 header
    }
}
