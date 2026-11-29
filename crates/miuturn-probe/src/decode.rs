//! Link-layer → UDP payload decoding for the supported libpcap datalink types.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Datalink types we know how to decode (libpcap LINKTYPE_* values).
pub const DLT_NULL: u32 = 0;
pub const DLT_EN10MB: u32 = 1;
pub const DLT_RAW: u32 = 101; // raw IP
pub const DLT_LOOP: u32 = 108;
pub const DLT_LINUX_SLL: u32 = 113;
pub const DLT_LINUX_SLL2: u32 = 276;

#[derive(Debug, Clone, Copy)]
pub struct UdpPacket<'a> {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    /// UDP payload
    pub payload: &'a [u8],
}

/// Decode one capture frame into a UDP packet (or None for non-UDP /
/// unsupported framing / non-first fragments).
pub fn decode_frame(link: u32, data: &[u8]) -> Option<UdpPacket<'_>> {
    let (src_ip, dst_ip, rest) = match link {
        DLT_EN10MB => strip_eth(data)?,
        DLT_LINUX_SLL => strip_sll(data)?,
        DLT_LINUX_SLL2 => strip_sll2(data)?,
        DLT_NULL | DLT_LOOP => {
            let after = data.get(4..)?;
            let family = u32::from_ne_bytes([data[0], data[1], data[2], data[3]]);
            strip_ip(after, family == 2)?
        }
        DLT_RAW => strip_ip(data, guess_v4(data))?,
        other => {
            tracing::debug!(link = other, "unsupported datalink");
            return None;
        }
    };
    strip_udp(src_ip, dst_ip, rest)
}

fn guess_v4(data: &[u8]) -> bool {
    matches!(data.first().map(|b| b >> 4), Some(4))
}

/// Returns (src_ip, dst_ip, remainder-after-ip-header).
fn strip_ip(data: &[u8], v4: bool) -> Option<(IpAddr, IpAddr, &[u8])> {
    if v4 {
        if data.len() < 20 || data[0] >> 4 != 4 {
            return None;
        }
        let ihl = (data[0] & 0x0F) as usize * 4;
        if ihl < 20 || data.len() < ihl {
            return None;
        }
        let frag = u16::from_be_bytes([data[6], data[7]]) & 0x1FFF;
        if frag != 0 {
            return None; // non-first fragment: no UDP header here
        }
        if data[9] != 17 {
            return None; // not UDP
        }
        let src = IpAddr::V4(Ipv4Addr::new(data[12], data[13], data[14], data[15]));
        let dst = IpAddr::V4(Ipv4Addr::new(data[16], data[17], data[18], data[19]));
        Some((src, dst, &data[ihl..]))
    } else {
        if data.len() < 40 || data[0] >> 4 != 6 {
            return None;
        }
        if data[6] != 17 {
            return None; // next-header not UDP (extension headers unsupported)
        }
        let src = IpAddr::V6(Ipv6Addr::new(
            u16::from_be_bytes([data[8], data[9]]),
            u16::from_be_bytes([data[10], data[11]]),
            u16::from_be_bytes([data[12], data[13]]),
            u16::from_be_bytes([data[14], data[15]]),
            u16::from_be_bytes([data[16], data[17]]),
            u16::from_be_bytes([data[18], data[19]]),
            u16::from_be_bytes([data[20], data[21]]),
            u16::from_be_bytes([data[22], data[23]]),
        ));
        let dst = IpAddr::V6(Ipv6Addr::new(
            u16::from_be_bytes([data[24], data[25]]),
            u16::from_be_bytes([data[26], data[27]]),
            u16::from_be_bytes([data[28], data[29]]),
            u16::from_be_bytes([data[30], data[31]]),
            u16::from_be_bytes([data[32], data[33]]),
            u16::from_be_bytes([data[34], data[35]]),
            u16::from_be_bytes([data[36], data[37]]),
            u16::from_be_bytes([data[38], data[39]]),
        ));
        Some((src, dst, &data[40..]))
    }
}

/// Returns (src_ip, dst_ip, rest-after-ethertype) handling VLAN tags.
fn strip_eth(data: &[u8]) -> Option<(IpAddr, IpAddr, &[u8])> {
    let mut rest = data.get(14..)?;
    let mut ethertype = u16::from_be_bytes([data[12], data[13]]);
    // one or more 802.1Q / QinQ tags: [8100][TCI 2][ethertype 2]
    let mut tags = 0;
    while matches!(ethertype, 0x8100 | 0x88A8 | 0x9100) {
        if rest.len() < 4 {
            return None;
        }
        let next = u16::from_be_bytes([rest[2], rest[3]]);
        rest = rest.get(4..)?;
        ethertype = next;
        tags += 1;
        if tags > 2 {
            return None;
        }
    }
    match ethertype {
        0x0800 => strip_ip(rest, true),
        0x86DD => strip_ip(rest, false),
        _ => None,
    }
}

/// Linux cooked capture v1: 16-byte pseudo header, protocol at bytes 14..16.
fn strip_sll(data: &[u8]) -> Option<(IpAddr, IpAddr, &[u8])> {
    let rest = data.get(16..)?;
    let protocol = u16::from_be_bytes([data[14], data[15]]);
    match protocol {
        0x0800 => strip_ip(rest, true),
        0x86DD => strip_ip(rest, false),
        _ => None,
    }
}

/// Linux cooked capture v2: 20-byte pseudo header, protocol first.
fn strip_sll2(data: &[u8]) -> Option<(IpAddr, IpAddr, &[u8])> {
    let rest = data.get(20..)?;
    let protocol = u16::from_be_bytes([data[0], data[1]]);
    match protocol {
        0x0800 => strip_ip(rest, true),
        0x86DD => strip_ip(rest, false),
        _ => None,
    }
}

fn strip_udp<'a>(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    data: &'a [u8],
) -> Option<UdpPacket<'a>> {
    if data.len() < 8 {
        return None;
    }
    let sport = u16::from_be_bytes([data[0], data[1]]);
    let dport = u16::from_be_bytes([data[2], data[3]]);
    let ulen = u16::from_be_bytes([data[4], data[5]]) as usize;
    // payload bounded by the UDP length field when consistent, else by frame
    let payload_end = if ulen >= 8 && ulen <= data.len() {
        ulen
    } else {
        data.len()
    };
    Some(UdpPacket {
        src: SocketAddr::new(src_ip, sport),
        dst: SocketAddr::new(dst_ip, dport),
        payload: &data[8..payload_end],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn udp_frame(
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        payload: &[u8],
    ) -> (Vec<u8>, Vec<u8>) {
        let total = (20 + 8 + payload.len()) as u16;
        let mut ip = vec![0x45u8, 0x00];
        ip.extend_from_slice(&total.to_be_bytes());
        ip.extend_from_slice(&[0, 0, 0, 0]); // id, flags/frag
        ip.push(64); // ttl
        ip.push(17); // udp
        ip.extend_from_slice(&[0, 0]); // checksum
        ip.extend_from_slice(&src);
        ip.extend_from_slice(&dst);
        let mut udp = Vec::new();
        udp.extend_from_slice(&sport.to_be_bytes());
        udp.extend_from_slice(&dport.to_be_bytes());
        udp.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&[0, 0]);
        udp.extend_from_slice(payload);

        let mut eth = vec![
            0x11, 0x11, 0x11, 0x11, 0x11, 0x11, // dst mac
            0x22, 0x22, 0x22, 0x22, 0x22, 0x22, // src mac
            0x08, 0x00, // IPv4
        ];
        eth.extend_from_slice(&ip);
        eth.extend_from_slice(&udp);

        let mut raw = ip.clone();
        raw.extend_from_slice(&udp);
        (eth, raw)
    }

    #[test]
    fn decode_ethernet_and_vlan() {
        let (eth, _raw) = udp_frame(
            [1, 2, 3, 4],
            [5, 6, 7, 8],
            50000,
            3478,
            &[0x80, 0, 0, 1, 0, 0, 0, 0, 9, 9, 9, 9, 0xEE],
        );
        let p = decode_frame(DLT_EN10MB, &eth).expect("decode eth");
        assert_eq!(p.src.to_string(), "1.2.3.4:50000");
        assert_eq!(p.dst.to_string(), "5.6.7.8:3478");
        assert_eq!(p.payload.len(), 13);

        // insert one VLAN tag after the addresses
        let mut vlan = eth[..12].to_vec();
        vlan.extend_from_slice(&[0x81, 0x00, 0, 100]);
        vlan.extend_from_slice(&eth[12..]);
        let p = decode_frame(DLT_EN10MB, &vlan).expect("decode vlan");
        assert_eq!(p.dst.to_string(), "5.6.7.8:3478");
    }

    #[test]
    fn decode_sll2() {
        let (_eth, raw) = udp_frame([10, 0, 0, 1], [10, 0, 0, 2], 40000, 50000, b"hello");
        let mut sll2 = vec![0x08, 0x00]; // protocol IPv4
        sll2.extend_from_slice(&[0, 0]); // reserved
        sll2.extend_from_slice(&[0, 0, 0, 2]); // ifindex
        sll2.extend_from_slice(&[0x01, 0x00]); // ARPHRD
        sll2.push(0); // packet type
        sll2.push(6); // addr len
        sll2.extend_from_slice(&[0u8; 8]); // address
        sll2.extend_from_slice(&raw);
        let p = decode_frame(DLT_LINUX_SLL2, &sll2).expect("decode sll2");
        assert_eq!(p.src.to_string(), "10.0.0.1:40000");
        assert_eq!(p.dst.to_string(), "10.0.0.2:50000");
        assert_eq!(p.payload, b"hello");
    }

    #[test]
    fn non_first_fragment_skipped() {
        let (_eth, mut raw) = udp_frame([1, 1, 1, 1], [2, 2, 2, 2], 1, 2, &[0u8; 8]);
        raw[6..8].copy_from_slice(&[0x20, 0x01]); // frag offset 1, MF set
        let mut frame = vec![0x08, 0x00];
        frame.extend_from_slice(&raw);
        assert!(decode_frame(DLT_LINUX_SLL2, &frame).is_none());
    }
}
