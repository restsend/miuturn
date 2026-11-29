//! Event types flowing capture → aggregator → audit.
//!
//! Ordering contract: all events travel through the aggregator single-thread,
//! so audit records appear in a globally consistent order.

use crate::rtp::{Media, RtcpHead};
use serde::Serialize;
use std::net::SocketAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Leg {
    /// client <-> TURN listening port
    Client,
    /// peer <-> relayed address
    Peer,
}

impl Leg {
    pub fn as_str(&self) -> &'static str {
        match self {
            Leg::Client => "client",
            Leg::Peer => "peer",
        }
    }
}

/// Events produced by the capture thread.
pub enum InEvent {
    CapStats {
        received: u64,
        dropped: u64,
    },
    AllocOpened {
        id: u64,
        client: Option<SocketAddr>,
        relayed: Option<SocketAddr>,
        wall_ms: i64,
    },
    User {
        id: u64,
        user: String,
    },
    /// Allocate success bound a relayed address to this allocation.
    RelayBound {
        id: u64,
        relayed: SocketAddr,
    },
    Bind {
        id: u64,
        peer: SocketAddr,
        channel: Option<u16>,
        wall_ms: i64,
    },
    /// A relayed media (or other) datagram on one leg.
    Media {
        id: u64,
        leg: Leg,
        /// true = packet entering the server (upstream of this observation)
        ingress: bool,
        peer: Option<SocketAddr>,
        wall_ms: i64,
        payload_len: usize,
        media: Media,
    },
    /// Passive STUN request/response RTT on the client leg.
    Rtt {
        id: u64,
        rtt_ms: f64,
    },
    /// Allocation idle-expired; aggregator closes it out.
    AllocIdle {
        id: u64,
    },
}

// ---------------------------------------------------------------------------
// Audit records (internally tagged by "ev")
// ---------------------------------------------------------------------------

/// One minute of one (allocation, leg, SSRC) stream — the atomic analysis unit.
#[derive(Debug, Serialize)]
pub struct MinuteRec {
    pub v: u8,
    #[serde(rename = "ev")]
    pub ev: &'static str, // "minute"
    /// RFC3339 wall time of the record (minute bucket start)
    pub ts: String,
    /// minute bucket "YYYY-MM-DDTHH:MM"
    pub min: String,
    /// minute bucket start, epoch ms (used by the writer to route hours)
    pub wall_ms: i64,
    pub user: String,
    pub client: Option<SocketAddr>,
    pub relay: u16,
    pub peer: Option<SocketAddr>,
    pub leg: Leg,
    /// SSRC, hex
    pub ssrc: String,
    pub pkts: u64,
    pub expected: u64,
    pub lost: u64,
    pub ratio: f64,
    pub late: u64,
    pub dup: u64,
    pub burst: crate::rtp::BurstHist,
    pub max_run: u64,
    pub p95_pkts_10ms: u64,
    pub max_pkts_10ms: u64,
    pub jitter_ms: f64,
    pub avg_rtt_ms: Option<f64>,
    pub nacks: u64,
    pub plis: u64,
    pub kbps: f64,
    /// ingress seqs observed but never seen leaving the server (server-side
    /// drop or same-server internal delivery)
    pub unrelayed: u64,
    pub low_conf: bool,
}

#[derive(Debug, Serialize)]
pub struct OpenRec {
    pub v: u8,
    #[serde(rename = "ev")]
    pub ev: &'static str, // "open"
    pub ts: String,
    pub wall_ms: i64,
    pub id: u64,
    pub user: String,
    pub client: Option<SocketAddr>,
    pub relayed: Option<SocketAddr>,
}

#[derive(Debug, Serialize)]
pub struct UserRec {
    pub v: u8,
    #[serde(rename = "ev")]
    pub ev: &'static str, // "user"
    pub ts: String,
    pub wall_ms: i64,
    pub id: u64,
    pub user: String,
}

#[derive(Debug, Serialize)]
pub struct BindRec {
    pub v: u8,
    #[serde(rename = "ev")]
    pub ev: &'static str, // "bind"
    pub ts: String,
    pub wall_ms: i64,
    pub id: u64,
    pub peer: SocketAddr,
    pub channel: Option<u16>,
}

#[derive(Debug, Serialize)]
pub struct CloseRec {
    pub v: u8,
    #[serde(rename = "ev")]
    pub ev: &'static str, // "close"
    pub ts: String,
    pub wall_ms: i64,
    pub id: u64,
    pub user: String,
    pub client: Option<SocketAddr>,
    pub relay: u16,
    pub duration_s: f64,
    /// bytes relayed client→server→peer
    pub c2s_bytes: u64,
    /// bytes relayed peer→server→client
    pub s2c_bytes: u64,
    pub loss: LossSummary,
    pub burst_total: crate::rtp::BurstHist,
    pub max_run: u64,
    pub unrelayed: u64,
    /// media datagrams not tracked because the per-allocation stream cap was hit
    pub streams_overflow: u64,
    pub avg_rtt_ms: Option<f64>,
    pub nacks: u64,
    pub plis: u64,
    pub ssrcs: Vec<String>,
    pub grade: &'static str,
    pub verdict: &'static str,
}

#[derive(Debug, Serialize)]
pub struct LossSummary {
    pub client_leg_ratio: f64,
    pub client_leg_expected: u64,
    pub client_leg_lost: u64,
    pub peer_leg_ratio: f64,
    pub peer_leg_expected: u64,
    pub peer_leg_lost: u64,
    pub server_side_ratio: f64,
}

#[derive(Debug, Serialize)]
pub struct TopBadRec {
    pub user: String,
    pub relay: u16,
    pub leg: Leg,
    pub min: String,
    pub ratio: f64,
    pub max_run: u64,
    pub expected: u64,
}

#[derive(Debug, Serialize)]
pub struct HourRec {
    pub v: u8,
    #[serde(rename = "ev")]
    pub ev: &'static str, // "hour_summary"
    pub ts: String,
    pub wall_ms: i64,
    /// hour bucket "YYYY-MM-DDTHH" the summary belongs to
    pub hour: String,
    pub minutes: u64,
    pub minute_records: u64,
    pub allocations_seen: u64,
    pub by_grade: GradeCounts,
    pub top_bad: Vec<TopBadRec>,
    pub server_side_ratio: f64,
    pub capture_dropped: u64,
    pub capture_received: u64,
}

#[derive(Debug, Serialize, Default)]
pub struct GradeCounts {
    pub good: u64,
    pub degraded: u64,
    pub bad: u64,
}

/// Events consumed by the audit writer.
pub enum OutEvent {
    Minute(MinuteRec),
    Open(OpenRec),
    User(UserRec),
    Bind(BindRec),
    Close(CloseRec),
    HourSummary(HourRec),
}

impl OutEvent {
    /// Wall-clock ms used to route the record into its hourly file.
    pub fn wall_ms(&self) -> i64 {
        match self {
            OutEvent::Minute(r) => r.wall_ms,
            OutEvent::Open(r) => r.wall_ms,
            OutEvent::User(r) => r.wall_ms,
            OutEvent::Bind(r) => r.wall_ms,
            OutEvent::Close(r) => r.wall_ms,
            OutEvent::HourSummary(r) => r.wall_ms,
        }
    }

    pub fn to_json(&self) -> String {
        match self {
            OutEvent::Minute(r) => serde_json::to_string(r),
            OutEvent::Open(r) => serde_json::to_string(r),
            OutEvent::User(r) => serde_json::to_string(r),
            OutEvent::Bind(r) => serde_json::to_string(r),
            OutEvent::Close(r) => serde_json::to_string(r),
            OutEvent::HourSummary(r) => serde_json::to_string(r),
        }
        .unwrap_or_else(|e| {
            tracing::error!("audit serialize failed: {e}");
            String::new()
        })
    }
}

/// Hex-format an SSRC (8 hex chars, no 0x).
pub fn ssrc_hex(ssrc: u32) -> String {
    format!("{ssrc:08x}")
}

/// Extract NACK/PLI counts from an RTCP head if it is transport/payload FB.
pub fn rtcp_fb_counts(h: &RtcpHead) -> (u64, u64) {
    match (h.pt, h.fmt) {
        (205, 1) => (1, 0), // NACK
        (206, 1) => (0, 1), // PLI
        _ => (0, 0),
    }
}
