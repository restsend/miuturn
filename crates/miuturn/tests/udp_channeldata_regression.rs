//! Regression tests for forged/truncated UDP ChannelData frames.
//!
//! Field incident (2026-12-08, miuturn 0.5.3): a 242-byte datagram with
//! `declared_len = 17999` saturated the padding arithmetic to 0, passed the
//! `padding > 3` gate, and `Bytes::slice(4..18003)` panicked inside the UDP
//! worker task — killing the listener for every client
//! (`range end out of bounds: 18003 <= 242`).
//!
//! `udp_channeldata_payload` must reject every forged/truncated frame in
//! *checked* arithmetic and never panic.

use bytes::Bytes;
use miuturn::server::udp_channeldata_payload;
use std::net::SocketAddr;

fn peer() -> SocketAddr {
    "10.0.0.1:50000".parse().unwrap()
}

fn frame(declared: u16, payload_len: usize) -> Bytes {
    let mut buf = Vec::with_capacity(4 + payload_len);
    buf.extend_from_slice(&0x4000u16.to_be_bytes());
    buf.extend_from_slice(&declared.to_be_bytes());
    buf.extend(std::iter::repeat(0xABu8).take(payload_len));
    Bytes::from(buf)
}

#[test]
fn forged_declared_len_exceeding_datagram_is_rejected_not_panic() {
    // The exact field vector: declared=17999 → slice end 18003, datagram 242 B.
    let data = frame(17999, 238);
    assert_eq!(data.len(), 242);
    assert!(udp_channeldata_payload(&data, 17999, peer()).is_none());
}

#[test]
fn slightly_truncated_frame_is_rejected() {
    // declared needs 4+240, datagram only carries 238 payload bytes.
    let data = frame(240, 230);
    assert!(udp_channeldata_payload(&data, 240, peer()).is_none());
}

#[test]
fn declared_len_u16_max_is_rejected() {
    let data = frame(u16::MAX, 40);
    assert!(udp_channeldata_payload(&data, u16::MAX as usize, peer()).is_none());
}

#[test]
fn unpadded_exact_frame_is_accepted() {
    // declared=238, datagram 4+238: payload fills the datagram exactly.
    let data = frame(238, 238);
    let payload = udp_channeldata_payload(&data, 238, peer()).expect("exact frame must pass");
    assert_eq!(payload.len(), 238);
}

#[test]
fn padded_frames_up_to_three_padding_bytes_are_accepted() {
    // RFC 5766 §11.4: 1-3 trailing padding bytes are allowed.
    for payload_len in [236usize, 237, 238] {
        let declared = payload_len as u16;
        let data = frame(declared, payload_len);
        let payload =
            udp_channeldata_payload(&data, declared as usize, peer()).expect("padding ≤ 3 passes");
        assert_eq!(payload.len(), payload_len);
    }
}

#[test]
fn padding_beyond_three_bytes_is_rejected() {
    // declared=234 with 238 payload bytes → 242-(4+234) = 4 padding bytes (> 3) → reject.
    let data = frame(234, 238);
    assert!(udp_channeldata_payload(&data, 234, peer()).is_none());
}

#[test]
fn empty_datagram_rejected() {
    let data = Bytes::from_static(&[]);
    assert!(udp_channeldata_payload(&data, 0, peer()).is_none());
}
