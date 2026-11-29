//! Aggregator: consumes capture events, maintains per-stream RFC 3550
//! trackers, emits minute audit records, hour summaries and allocation
//! close reports with attribution verdicts.
//!
//! Attribution model (passive, honest):
//!   * seq gaps observed at an ingress leg  -> that leg's upstream (access
//!     network) loss  — this is the "两侧丢包率"
//!   * ingress seq seen but never leaving   -> server-side drop or same-server
//!     internal delivery (cannot be distinguished passively; labeled so)
//!   * losses beyond the server's egress NIC are invisible by design

use crate::config::ProbeConfig;
use crate::events::{
    rtcp_fb_counts, ssrc_hex, BindRec, CloseRec, GradeCounts, HourRec, InEvent, Leg,
    LossSummary, MinuteRec, OpenRec, OutEvent, TopBadRec, UserRec,
};
use crate::metrics::MetricsCore;
use crate::rtp::{ArrivalHist, BurstHist, LossTracker, ShadowTracker};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Monotonic epoch shared with the capture thread (set once at start).
pub static MONO_EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

pub fn mono_ms() -> u64 {
    MONO_EPOCH
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64
}

pub fn wall_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Snapshot for minute deltas
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone)]
struct Snap {
    expected: u64,
    lost: u64,
    received: u64,
    late: u64,
    dup: u64,
    max_run: u64,
    unrelayed: u64,
    burst: BurstHist,
}

#[derive(Debug)]
struct Stream {
    pub leg: Leg,
    peer: Option<SocketAddr>,
    tracker: LossTracker,
    /// egress shadow on the opposite leg (server-side attribution)
    out_shadow: ShadowTracker,
    arrival: ArrivalHist,
    // minute accumulators
    min_nacks: u64,
    min_plis: u64,
    min_bytes: u64,
    snap: Snap,
    last_seen_wall: i64,
}

impl Stream {
    fn new(leg: Leg, peer: Option<SocketAddr>, wall_ms: i64) -> Self {
        Self {
            leg,
            peer,
            tracker: LossTracker::new(),
            out_shadow: ShadowTracker::default(),
            arrival: ArrivalHist::default(),
            min_nacks: 0,
            min_plis: 0,
            min_bytes: 0,
            snap: Snap::default(),
            last_seen_wall: wall_ms,
        }
    }

    fn snapshot_now(&self) -> Snap {
        let t = &self.tracker;
        let unique_in = t.expected_total.saturating_sub(t.lost_total);
        Snap {
            expected: t.expected_total,
            lost: t.lost_total,
            received: t.received_total,
            late: t.late_total,
            dup: t.dup_total,
            max_run: t.max_run_total,
            unrelayed: unique_in.saturating_sub(self.out_shadow.unique_total),
            burst: t.burst_total.clone(),
        }
    }

    fn delta(&self, base: &Snap) -> Snap {
        let now = self.snapshot_now();
        let mut b = self.tracker.burst_total.clone();
        b.b1 = b.b1.saturating_sub(base.burst.b1);
        b.b2 = b.b2.saturating_sub(base.burst.b2);
        b.b3_5 = b.b3_5.saturating_sub(base.burst.b3_5);
        b.b6_10 = b.b6_10.saturating_sub(base.burst.b6_10);
        b.b11_20 = b.b11_20.saturating_sub(base.burst.b11_20);
        b.b20p = b.b20p.saturating_sub(base.burst.b20p);
        Snap {
            expected: now.expected.saturating_sub(base.expected),
            lost: now.lost.saturating_sub(base.lost),
            received: now.received.saturating_sub(base.received),
            late: now.late.saturating_sub(base.late),
            dup: now.dup.saturating_sub(base.dup),
            max_run: now.max_run.saturating_sub(base.max_run),
            unrelayed: now.unrelayed.saturating_sub(base.unrelayed),
            burst: b,
        }
    }
}

#[derive(Debug)]
struct AggAlloc {
    user: String,
    client: Option<SocketAddr>,
    relay_port: u16,
    created_wall: i64,
    last_seen_wall: i64,
    streams: HashMap<(Leg, u32), Stream>,
    /// media datagrams dropped from tracking because the stream cap was hit
    streams_overflow: u64,
    // per-direction byte totals (lifetime)
    bytes_client_in: u64,
    bytes_client_out: u64,
    bytes_peer_in: u64,
    bytes_peer_out: u64,
    // rtt
    rtt_minute_sum: f64,
    rtt_minute_n: u64,
    rtt_total_sum: f64,
    rtt_total_n: u64,
    // lifetime nacks/plis
    nacks_total: u64,
    plis_total: u64,
}

pub struct Aggregator {
    cfg: ProbeConfig,
    out: Sender<OutEvent>,
    metrics: Arc<Mutex<MetricsCore>>,
    allocs: HashMap<u64, AggAlloc>,
    /// allocations seen this hour
    hour_allocs_seen: u64,
    hour_minutes: u64,
    hour_minute_records: u64,
    hour_grades: GradeCounts,
    hour_top: Vec<TopBadRec>,
    hour_expected: u64,
    hour_lost: u64,
    hour_unrelayed: u64,
    cur_minute: u64,
    cur_hour: u64,
    capture_received: u64,
    capture_dropped: u64,
}

fn rfc3339(wall_ms: i64) -> String {
    let secs = wall_ms.div_euclid(1000);
    let nanos = (wall_ms.rem_euclid(1000)) as u32 * 1_000_000;
    match time::OffsetDateTime::from_unix_timestamp(secs) {
        Ok(dt) => dt
            .replace_nanosecond(nanos)
            .unwrap_or(dt)
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default(),
        Err(_) => String::new(),
    }
}

fn minute_str(min_bucket: u64) -> String {
    let secs = (min_bucket * 60) as i64;
    let fmt = time::macros::format_description!("[year]-[month]-[day]T[hour]:[minute]");
    match time::OffsetDateTime::from_unix_timestamp(secs) {
        Ok(dt) => dt.format(fmt).unwrap_or_default(),
        Err(_) => String::new(),
    }
}

fn hour_str(hour_bucket: u64) -> String {
    let secs = (hour_bucket * 3600) as i64;
    let fmt = time::macros::format_description!("[year]-[month]-[day]T[hour]");
    match time::OffsetDateTime::from_unix_timestamp(secs) {
        Ok(dt) => dt.format(fmt).unwrap_or_default(),
        Err(_) => String::new(),
    }
}

fn grade_of(ratio: f64, expected: u64) -> &'static str {
    if expected < 50 {
        return "low_conf";
    }
    if ratio > 0.05 {
        "bad"
    } else if ratio > 0.01 {
        "degraded"
    } else {
        "good"
    }
}

impl Aggregator {
    pub fn new(cfg: ProbeConfig, out: Sender<OutEvent>, metrics: Arc<Mutex<MetricsCore>>) -> Self {
        Self {
            cfg,
            out,
            metrics,
            allocs: HashMap::new(),
            hour_allocs_seen: 0,
            hour_minutes: 0,
            hour_minute_records: 0,
            hour_grades: GradeCounts::default(),
            hour_top: Vec::new(),
            hour_expected: 0,
            hour_lost: 0,
            hour_unrelayed: 0,
            cur_minute: (wall_ms().div_euclid(60_000)) as u64,
            cur_hour: (wall_ms().div_euclid(3_600_000)) as u64,
            capture_received: 0,
            capture_dropped: 0,
        }
    }

    pub fn run(mut self, rx: Receiver<InEvent>) {
        loop {
            match rx.recv_timeout(Duration::from_millis(250)) {
                Ok(ev) => self.on_event(ev),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    tracing::info!("capture channel closed; aggregator exiting");
                    return;
                }
            }
            self.maybe_rollup();
        }
    }

    fn on_event(&mut self, ev: InEvent) {
        match ev {
            InEvent::CapStats { received, dropped } => {
                self.capture_received = received;
                self.capture_dropped = dropped;
            }
            InEvent::AllocOpened { id, client, relayed, wall_ms } => {
                // relay port arrives with the success response; opened first
                self.allocs.entry(id).or_insert_with(|| {
                    self.hour_allocs_seen += 1;
                    AggAlloc {
                        user: "unknown".into(),
                        client,
                        relay_port: relayed.map(|a| a.port()).unwrap_or(0),
                        created_wall: wall_ms,
                        last_seen_wall: wall_ms,
                        streams: HashMap::new(),
                        streams_overflow: 0,
                        bytes_client_in: 0,
                        bytes_client_out: 0,
                        bytes_peer_in: 0,
                        bytes_peer_out: 0,
                        rtt_minute_sum: 0.0,
                        rtt_minute_n: 0,
                        rtt_total_sum: 0.0,
                        rtt_total_n: 0,
                        nacks_total: 0,
                        plis_total: 0,
                    }
                });
                let _ = self.out.send(OutEvent::Open(OpenRec {
                    v: 1,
                    ev: "open",
                    ts: rfc3339(wall_ms),
                    wall_ms,
                    id,
                    user: self
                        .allocs
                        .get(&id)
                        .map(|a| a.user.clone())
                        .unwrap_or_default(),
                    client,
                    relayed,
                }));
                self.update_metrics();
            }
            InEvent::User { id, user } => {
                if let Some(a) = self.allocs.get_mut(&id) {
                    a.user = user.clone();
                }
                let now = wall_ms();
                let _ = self.out.send(OutEvent::User(UserRec {
                    v: 1,
                    ev: "user",
                    ts: rfc3339(now),
                    wall_ms: now,
                    id,
                    user,
                }));
            }
            InEvent::RelayBound { id, relayed } => {
                if let Some(a) = self.allocs.get_mut(&id) {
                    a.relay_port = relayed.port();
                }
                self.update_metrics();
            }
            InEvent::Bind { id, peer, channel, wall_ms } => {
                let _ = self.out.send(OutEvent::Bind(BindRec {
                    v: 1,
                    ev: "bind",
                    ts: rfc3339(wall_ms),
                    wall_ms,
                    id,
                    peer,
                    channel,
                }));
            }
            InEvent::Rtt { id, rtt_ms } => {
                if let Some(a) = self.allocs.get_mut(&id) {
                    a.rtt_minute_sum += rtt_ms;
                    a.rtt_minute_n += 1;
                    a.rtt_total_sum += rtt_ms;
                    a.rtt_total_n += 1;
                }
            }
            InEvent::AllocIdle { id } => {
                self.close_alloc(id);
            }
            InEvent::Media { id, leg, ingress, peer, wall_ms, payload_len, media } => {
                let Some(a) = self.allocs.get_mut(&id) else { return };
                a.last_seen_wall = wall_ms;
                // direction byte accounting
                match (leg, ingress) {
                    (Leg::Client, true) => a.bytes_client_in += payload_len as u64,
                    (Leg::Client, false) => a.bytes_client_out += payload_len as u64,
                    (Leg::Peer, true) => a.bytes_peer_in += payload_len as u64,
                    (Leg::Peer, false) => a.bytes_peer_out += payload_len as u64,
                }
                let mut nacks = 0;
                let mut plis = 0;
                let mut key = None;
                match media {
                    crate::rtp::Media::Rtp(h) => {
                        key = Some((leg, h.ssrc));
                    }
                    crate::rtp::Media::Rtcp(h) => {
                        let (n, p) = rtcp_fb_counts(&h);
                        nacks = n;
                        plis = p;
                        // feedback attributed to the *sender's* stream
                        key = Some((leg, h.ssrc));
                    }
                    crate::rtp::Media::Dtls
                    | crate::rtp::Media::Other
                    | crate::rtp::Media::TooShort => {
                        // non-measurable: byte accounting only
                    }
                }
                a.nacks_total += nacks;
                a.plis_total += plis;

                let Some((sleg, ssrc)) = key else { return };
                // Stream-cap guard: random-headered noise must not grow the
                // tracker table without bound. Overflow counted per alloc.
                if !a.streams.contains_key(&(sleg, ssrc))
                    && a.streams.len() >= crate::rtp::MAX_STREAMS_PER_ALLOC
                {
                    a.streams_overflow += 1;
                    return;
                }
                // Only ingress packets are loss-measured (they observe upstream
                // loss). Egress packets feed the opposite stream's shadow.
                let stream = a
                    .streams
                    .entry((sleg, ssrc))
                    .or_insert_with(|| Stream::new(sleg, peer, wall_ms));
                stream.last_seen_wall = wall_ms;

                if ingress {
                    let mnow = mono_ms();
                    stream.arrival.observe(mnow);
                    stream.min_bytes += payload_len as u64;
                    stream.min_nacks += nacks;
                    stream.min_plis += plis;
                    if let crate::rtp::Media::Rtp(h) = media {
                        let _ = stream.tracker.observe(&h, mnow, self.cfg.loss_finalize_ms);
                    }
                } else {
                    // Egress: media leaving the server. Its source stream
                    // ENTERED on the opposite leg with the same SSRC
                    // (client->peer media egresses on the relay leg; peer->client
                    // media egresses on the client leg).
                    if let crate::rtp::Media::Rtp(h) = media {
                        let ingress_leg = match leg {
                            Leg::Client => Leg::Peer,
                            Leg::Peer => Leg::Client,
                        };
                        if let Some(s) = a.streams.get_mut(&(ingress_leg, h.ssrc)) {
                            s.out_shadow.observe(h.seq);
                        }
                    }
                }
            }
        }
    }

    fn maybe_rollup(&mut self) {
        let now = wall_ms();
        let minute = (now.div_euclid(60_000)) as u64;
        let hour = (now.div_euclid(3_600_000)) as u64;

        if hour != self.cur_hour {
            // hour summary for the completed hour FIRST (routes into that
            // hour's file as its last line)
            self.emit_hour_summary(self.cur_hour);
            self.cur_hour = hour;
            self.reset_hour();
        }
        if minute != self.cur_minute {
            self.emit_minute_records(self.cur_minute);
            self.cur_minute = minute;
            self.hour_minutes += 1;
        }
    }

    fn emit_minute_records(&mut self, finished_minute: u64) {
        let min_str = minute_str(finished_minute);
        let wall = (finished_minute * 60_000) as i64; // bucket start: routes to right hour file
        let ts = rfc3339(wall);
        for (_id, a) in self.allocs.iter_mut() {
            let avg_rtt = if a.rtt_minute_n > 0 {
                Some(a.rtt_minute_sum / a.rtt_minute_n as f64)
            } else {
                None
            };
            let keys: Vec<(Leg, u32)> = a.streams.keys().copied().collect();
            for key in keys {
                let Some(s) = a.streams.get_mut(&key) else { continue };
                let delta = s.delta(&s.snap);
                s.snap = s.snapshot_now();
                s.arrival.finalize();
                let p95 = s.arrival.p95();
                let maxc = s.arrival.max_bin_count;
                s.arrival.reset_minute();

                if delta.received == 0 && delta.expected == 0 && s.min_bytes == 0 {
                    continue;
                }
                let ratio = if delta.expected > 0 {
                    delta.lost as f64 / delta.expected as f64
                } else {
                    0.0
                };
                let rec = MinuteRec {
                    v: 1,
                    ev: "minute",
                    ts: ts.clone(),
                    min: min_str.clone(),
                    wall_ms: wall,
                    user: a.user.clone(),
                    client: a.client,
                    relay: a.relay_port,
                    peer: s.peer,
                    leg: s.leg,
                    ssrc: ssrc_hex(key.1),
                    pkts: delta.received,
                    expected: delta.expected,
                    lost: delta.lost,
                    ratio: (ratio * 10000.0).round() / 10000.0,
                    late: delta.late,
                    dup: delta.dup,
                    burst: delta.burst.clone(),
                    max_run: delta.max_run,
                    p95_pkts_10ms: p95,
                    max_pkts_10ms: maxc,
                    jitter_ms: (s.tracker.jitter_ms * 100.0).round() / 100.0,
                    avg_rtt_ms: avg_rtt.map(|r| (r * 10.0).round() / 10.0),
                    nacks: s.min_nacks,
                    plis: s.min_plis,
                    kbps: (s.min_bytes as f64 * 8.0 / 60_000.0 * 10.0).round() / 10.0,
                    unrelayed: delta.unrelayed,
                    low_conf: delta.expected < 50,
                };
                let _ = self.out.send(OutEvent::Minute(rec));

                // per-stream minute accumulators reset here (they back the
                // skip guard above — forgetting this emits zero-traffic rows)
                s.min_nacks = 0;
                s.min_plis = 0;
                s.min_bytes = 0;

                // hour aggregates
                self.hour_minute_records += 1;
                match grade_of(ratio, delta.expected) {
                    "bad" => self.hour_grades.bad += 1,
                    "degraded" => self.hour_grades.degraded += 1,
                    "good" => self.hour_grades.good += 1,
                    _ => {}
                }
                self.hour_expected += delta.expected;
                self.hour_lost += delta.lost;
                self.hour_unrelayed += delta.unrelayed;
                if ratio > 0.01 && delta.expected >= 50 && self.hour_top.len() < 200 {
                    self.hour_top.push(TopBadRec {
                        user: a.user.clone(),
                        relay: a.relay_port,
                        leg: key.0,
                        min: min_str.clone(),
                        ratio: (ratio * 10000.0).round() / 10000.0,
                        max_run: delta.max_run,
                        expected: delta.expected,
                    });
                }
            }
            // per-alloc minute rtt accumulators reset once per minute
            a.rtt_minute_sum = 0.0;
            a.rtt_minute_n = 0;
        }
        self.update_metrics();
    }

    fn emit_hour_summary(&mut self, finished_hour: u64) {
        self.hour_top
            .sort_by(|x, y| y.ratio.partial_cmp(&x.ratio).unwrap_or(std::cmp::Ordering::Equal));
        self.hour_top.truncate(20);
        let wall = (finished_hour * 3_600_000 + 3_599_000) as i64;
        let rec = HourRec {
            v: 1,
            ev: "hour_summary",
            ts: rfc3339(wall),
            wall_ms: wall,
            hour: hour_str(finished_hour),
            minutes: self.hour_minutes,
            minute_records: self.hour_minute_records,
            allocations_seen: self.hour_allocs_seen,
            by_grade: GradeCounts {
                good: self.hour_grades.good,
                degraded: self.hour_grades.degraded,
                bad: self.hour_grades.bad,
            },
            top_bad: std::mem::take(&mut self.hour_top),
            server_side_ratio: if self.hour_expected > 0 {
                (self.hour_unrelayed as f64 / self.hour_expected as f64 * 10000.0).round() / 10000.0
            } else {
                0.0
            },
            capture_dropped: self.capture_dropped,
            capture_received: self.capture_received,
        };
        let _ = self.out.send(OutEvent::HourSummary(rec));
    }

    fn reset_hour(&mut self) {
        self.hour_minutes = 0;
        self.hour_minute_records = 0;
        self.hour_allocs_seen = 0;
        self.hour_grades = GradeCounts::default();
        self.hour_expected = 0;
        self.hour_lost = 0;
        self.hour_unrelayed = 0;
    }

    fn close_alloc(&mut self, id: u64) {
        let Some(mut a) = self.allocs.remove(&id) else { return };
        // finalize trackers
        for s in a.streams.values_mut() {
            s.tracker.finalize_all();
        }
        let duration = (a.last_seen_wall - a.created_wall) as f64 / 1000.0;

        let mut ec = 0u64;
        let mut lc = 0u64;
        let mut ep = 0u64;
        let mut lp = 0u64;
        let mut unrelayed = 0u64;
        let mut burst = BurstHist::default();
        let mut max_run = 0u64;
        let mut ssrcs = Vec::new();
        for ((leg, ssrc), s) in &a.streams {
            let t = &s.tracker;
            match leg {
                Leg::Client => {
                    ec += t.expected_total;
                    lc += t.lost_total;
                }
                Leg::Peer => {
                    ep += t.expected_total;
                    lp += t.lost_total;
                }
            }
            unrelayed += s.snapshot_now().unrelayed;
            burst.merge(&t.burst_total);
            max_run = max_run.max(t.max_run_total);
            ssrcs.push(ssrc_hex(*ssrc));
        }
        let nacks = a.nacks_total;
        let plis = a.plis_total;
        ssrcs.sort();
        ssrcs.dedup();

        let cr = if ec > 0 { lc as f64 / ec as f64 } else { 0.0 };
        let pr = if ep > 0 { lp as f64 / ep as f64 } else { 0.0 };
        let server_ratio = unrelayed as f64 / (ec + ep).max(1) as f64;

        let worst = cr.max(pr);
        let grade = if server_ratio > 0.05 || worst > 0.05 {
            "bad"
        } else if worst > 0.01 {
            "degraded"
        } else {
            "good"
        };
        let verdict = if server_ratio > 0.05 {
            "server_side_or_internal"
        } else if cr > 0.05 && pr > 0.05 {
            "both_uplink_loss"
        } else if cr > 0.05 {
            "client_uplink_loss"
        } else if pr > 0.05 {
            "peer_uplink_loss"
        } else if worst > 0.01 {
            if cr > pr { "client_uplink_minor" } else { "peer_uplink_minor" }
        } else {
            "healthy"
        };

        let c2s = a.bytes_client_in + a.bytes_peer_out;
        let s2c = a.bytes_peer_in + a.bytes_client_out;

        let rec = CloseRec {
            v: 1,
            ev: "close",
            ts: rfc3339(wall_ms()),
            wall_ms: wall_ms(),
            id,
            user: a.user.clone(),
            client: a.client,
            relay: a.relay_port,
            duration_s: (duration * 10.0).round() / 10.0,
            c2s_bytes: c2s,
            s2c_bytes: s2c,
            loss: LossSummary {
                client_leg_ratio: (cr * 10000.0).round() / 10000.0,
                client_leg_expected: ec,
                client_leg_lost: lc,
                peer_leg_ratio: (pr * 10000.0).round() / 10000.0,
                peer_leg_expected: ep,
                peer_leg_lost: lp,
                server_side_ratio: (server_ratio * 10000.0).round() / 10000.0,
            },
            burst_total: burst,
            max_run,
            unrelayed,
            streams_overflow: a.streams_overflow,
            avg_rtt_ms: if a.rtt_total_n > 0 {
                Some((a.rtt_total_sum / a.rtt_total_n as f64 * 10.0).round() / 10.0)
            } else {
                None
            },
            nacks,
            plis,
            ssrcs,
            grade,
            verdict,
        };
        let _ = self.out.send(OutEvent::Close(rec));
        self.update_metrics();
    }

    fn update_metrics(&mut self) {
        // poison-tolerant: a panic while holding this lock must not cascade
        // into killing the aggregator thread on the next acquisition
        let mut core = match self.metrics.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        core.capture_received = self.capture_received;
        core.capture_dropped = self.capture_dropped;
        core.allocs_active = self.allocs.len();
        core.streams_active = self.allocs.values().map(|a| a.streams.len()).sum();
        core.minutes_emitted = self.hour_minute_records;
        core.per_alloc.clear();
        for (id, a) in &self.allocs {
            let am = core.per_alloc.entry(*id).or_default();
            am.user = a.user.clone();
            am.relay = a.relay_port;
            if a.rtt_minute_n > 0 {
                am.rtt_ms = Some(a.rtt_minute_sum / a.rtt_minute_n as f64);
            }
            for ((leg, _ssrc), s) in &a.streams {
                let d = s.delta(&s.snap);
                let ratio = if d.expected > 0 {
                    d.lost as f64 / d.expected as f64
                } else {
                    0.0
                };
                am.per_leg.insert(
                    *leg,
                    crate::metrics::LegGauges {
                        ratio,
                        lost: d.lost,
                        jitter_ms: s.tracker.jitter_ms,
                        p95_burst: s.arrival.p95(),
                    },
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minute_str_format() {
        // just ensure it formats without panic and has right shape
        let s = minute_str(0);
        assert!(s.starts_with("1970-01-01T00:"));
    }

    #[test]
    fn rfc3339_format() {
        let s = rfc3339(0);
        assert!(s.starts_with("1970-01-01T00:00:00Z"));
    }

    #[test]
    fn stream_cap_limits_memory() {
        use crate::aggregator::Aggregator;
        use crate::events::InEvent;
        use crate::metrics::MetricsCore;
        use std::net::SocketAddr;
        use std::sync::mpsc::channel;
        use std::sync::{Arc, Mutex};

        let cfg = crate::config::ProbeConfig::default();
        let (out_tx, _out_rx) = channel();
        let metrics = Arc::new(Mutex::new(MetricsCore::default()));
        let mut agg = Aggregator::new(cfg, out_tx, metrics);

        let client: SocketAddr = "10.0.0.1:5000".parse().unwrap();
        let wall = wall_ms();
        agg.on_event(InEvent::AllocOpened {
            id: 1,
            client: Some(client),
            relayed: None,
            wall_ms: wall,
        });
        // feed far more distinct SSRCs than the cap
        let media = crate::rtp::classify_media(&[
            0x80, 96, 0, 1, 0, 0, 0, 0, 0xDE, 0xAD, 0xBE, 0xEF,
        ]);
        for i in 0..(crate::rtp::MAX_STREAMS_PER_ALLOC as u32 * 4) {
            let mut payload = vec![0x80u8, 96, 0, 1, 0, 0, 0, 0];
            payload.extend_from_slice(&(1000 + i).to_be_bytes());
            agg.on_event(InEvent::Media {
                id: 1,
                leg: Leg::Client,
                ingress: true,
                peer: None,
                wall_ms: wall,
                payload_len: 12,
                media: crate::rtp::classify_media(&payload),
            });
        }
        let alloc = agg.allocs.get(&1).unwrap();
        assert_eq!(
            alloc.streams.len(),
            crate::rtp::MAX_STREAMS_PER_ALLOC,
            "stream table must be capped"
        );
        assert!(
            alloc.streams_overflow > 0,
            "overflow must be counted, not silent"
        );
        assert_eq!(alloc.bytes_client_in, (crate::rtp::MAX_STREAMS_PER_ALLOC as u64 + alloc.streams_overflow) * 12, "byte accounting must continue past the cap");
        let _ = media;
    }
}
