//! RTP header classification and RFC 3550-style loss measurement.
//!
//! SRTP encrypts only the payload — the RTP header (V/PT/seq/timestamp/SSRC)
//! is plaintext on the wire, so a passive observer can measure loss without
//! any key. SRTCP leaves the first 8 bytes (V/PT/len + SSRC) in the clear,
//! which is enough to count transport-feedback packets (NACK/PLI) even though
//! the report bodies themselves are encrypted.

/// Parsed RTP fixed header fields we need.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RtpHead {
    pub seq: u16,
    pub ssrc: u32,
    /// RTP timestamp (typically 90 kHz; jitter is relative anyway).
    pub ts: u32,
    pub payload_len: usize,
}

/// SRTCP transport-feedback info readable from the first 8 plaintext bytes.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RtcpHead {
    /// packet type: 200 SR, 201 RR, 205 RTPFB (NACK when FMT=1), 206 PSFB
    /// (PLI when FMT=1, FIR when FMT=4).
    pub pt: u8,
    pub fmt: u8,
    /// sender SSRC
    pub ssrc: u32,
}

/// Classify a (media) payload. Payload boundaries depend on the caller:
/// ChannelData/Send-indication media for the client leg, raw datagrams for the
/// relay leg.
pub enum Media {
    Rtp(RtpHead),
    Rtcp(RtcpHead),
    Dtls,  // DTLS handshake/data — flow counted, loss unmeasurable
    Other, // unknown binary — counted only
    TooShort,
}

pub fn classify_media(b: &[u8]) -> Media {
    if b.len() < 2 {
        return Media::TooShort;
    }
    // DTLS content types 20..=26 (handshake, change_cipher_spec, app_data)
    if (0x14..=0x19).contains(&b[0]) {
        return Media::Dtls;
    }
    if (b[0] & 0xC0) != 0x80 {
        return Media::Other;
    }
    let pt = b[1];
    if (192..=223).contains(&pt) {
        if b.len() < 8 {
            return Media::TooShort;
        }
        let fmt = b[0] & 0x1F;
        let ssrc = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
        return Media::Rtcp(RtcpHead { pt, fmt, ssrc });
    }
    if b.len() < 12 {
        return Media::TooShort;
    }
    Media::Rtp(RtpHead {
        seq: u16::from_be_bytes([b[2], b[3]]),
        ts: u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
        ssrc: u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
        payload_len: b.len(),
    })
}

// ---------------------------------------------------------------------------
// Loss burst histogram buckets
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, serde::Serialize)]
pub struct BurstHist {
    #[serde(rename = "1")]
    pub b1: u64,
    #[serde(rename = "2")]
    pub b2: u64,
    #[serde(rename = "3-5")]
    pub b3_5: u64,
    #[serde(rename = "6-10")]
    pub b6_10: u64,
    #[serde(rename = "11-20")]
    pub b11_20: u64,
    #[serde(rename = ">20")]
    pub b20p: u64,
}

impl BurstHist {
    pub fn add_run(&mut self, run: u64) {
        match run {
            1 => self.b1 += 1,
            2 => self.b2 += 1,
            3..=5 => self.b3_5 += 1,
            6..=10 => self.b6_10 += 1,
            11..=20 => self.b11_20 += 1,
            _ => self.b20p += 1,
        }
    }
    #[allow(dead_code)] // used in tests and useful for consumers
    pub fn total(&self) -> u64 {
        self.b1 + self.b2 + self.b3_5 + self.b6_10 + self.b11_20 + self.b20p
    }
    pub fn merge(&mut self, o: &BurstHist) {
        self.b1 += o.b1;
        self.b2 += o.b2;
        self.b3_5 += o.b3_5;
        self.b6_10 += o.b6_10;
        self.b11_20 += o.b11_20;
        self.b20p += o.b20p;
    }
}

// ---------------------------------------------------------------------------
// Arrival-burst histogram: packets observed per 10 ms bin.
// ---------------------------------------------------------------------------

pub const ARRIVAL_EDGES: [u64; 11] = [1, 2, 4, 6, 8, 10, 15, 20, 30, 40, 60];

#[derive(Debug, Clone, Default)]
pub struct ArrivalHist {
    /// counts[i] = number of 10ms bins whose packet count fell in bucket i;
    /// counts[11] = overflow (>= 61 packets per 10 ms).
    pub counts: [u64; 12],
    bins_seen: u64,
    current_bin: Option<u64>,
    current_count: u64,
    pub max_bin_count: u64,
}

impl ArrivalHist {
    pub fn observe(&mut self, mono_ms: u64) {
        let bin = mono_ms / 10;
        match self.current_bin {
            None => {
                self.current_bin = Some(bin);
                self.current_count = 1;
            }
            Some(b) if b == bin => self.current_count += 1,
            Some(_) => {
                self.bins_seen += 1;
                let c = self.current_count;
                let bucket = ARRIVAL_EDGES.iter().filter(|&&e| c >= e).count();
                self.counts[bucket.min(11)] += 1;
                if c > self.max_bin_count {
                    self.max_bin_count = c;
                }
                self.current_bin = Some(bin);
                self.current_count = 1;
            }
        }
    }

    /// Close the open bin (call at minute rollup).
    pub fn finalize(&mut self) {
        if self.current_bin.take().is_some() {
            self.bins_seen += 1;
            let c = self.current_count;
            let bucket = ARRIVAL_EDGES.iter().filter(|&&e| c >= e).count();
            self.counts[bucket.min(11)] += 1;
            if c > self.max_bin_count {
                self.max_bin_count = c;
            }
            self.current_count = 0;
        }
    }

    /// Approximate quantile (packets per 10 ms bin) from the bucket histogram.
    pub fn quantile(&self, q: f64) -> u64 {
        let n = self.bins_seen;
        if n == 0 {
            return 0;
        }
        let target = (q * n as f64).ceil() as u64;
        let mut acc = 0u64;
        for (i, &c) in self.counts.iter().enumerate() {
            acc += c;
            if acc >= target {
                return if i == 0 {
                    1
                } else if i == 11 {
                    61
                } else {
                    ARRIVAL_EDGES[i - 1]
                };
            }
        }
        0
    }

    pub fn p95(&self) -> u64 {
        self.quantile(0.95)
    }

    pub fn reset_minute(&mut self) {
        *self = ArrivalHist::default();
    }
}

// ---------------------------------------------------------------------------
// Per-stream (alloc, leg, ssrc) loss tracker.
// ---------------------------------------------------------------------------

const WINDOW: u64 = 128; // reorder tolerance
const MAX_PENDING: usize = 256;
/// Sequence jumps further than this (non-wrap) are treated as a sender reset,
/// not as a loss burst (libwebrtc-style threshold).
const RESET_GAP: u64 = 300;
/// Maximum tracked streams per allocation. Random-headered UDP (25% of noise
/// starts with 0x80) must not turn into thousands of tracker instances.
pub const MAX_STREAMS_PER_ALLOC: usize = 64;

#[derive(Debug)]
struct PendingLoss {
    /// highest absolute sequence (with wrap cycles) of the missing run
    seq_abs: u64,
    /// number of consecutive missing sequences in the run
    run: u64,
    first_mono_ms: u64,
}

/// Tracks one direction (ingress) of one SSRC stream.
#[derive(Debug, Default)]
pub struct LossTracker {
    started: bool,
    cycles: u64,
    base_abs: u64,
    highest: u16,
    highest_abs: u64,

    // cumulative counters
    pub expected_total: u64,
    pub received_total: u64,
    pub dup_total: u64,
    pub late_total: u64,
    pub lost_total: u64, // finalized only — never counts reorder as loss
    pub max_run_total: u64,
    pub burst_total: BurstHist,

    // RFC 3550 interarrival jitter, milliseconds
    pub jitter_ms: f64,
    jitter_n: u64,
    last_arrival_ms: Option<u64>,
    last_rtp_ts: Option<u32>,

    pending: Vec<PendingLoss>,
}

impl LossTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed an observed packet. Returns loss runs finalized during this call
    /// (reorder-safe: only after `delay_ms`) and whether this packet was a
    /// late (reordered) arrival.
    pub fn observe(
        &mut self,
        head: &RtpHead,
        mono_ms: u64,
        delay_ms: u64,
    ) -> (Vec<u64>, bool) {
        let mut finalized: Vec<u64> = Vec::new();
        let mut late = false;

        if !self.started {
            self.started = true;
            self.cycles = 0;
            self.highest = head.seq;
            self.highest_abs = head.seq as u64;
            self.base_abs = head.seq as u64;
            self.expected_total = 1;
            self.received_total = 1;
            self.update_jitter(head, mono_ms);
            return (finalized, false);
        }

        let raw = head.seq.wrapping_sub(self.highest) as i16;

        if raw == 0 {
            self.dup_total += 1;
        } else if raw > 0 {
            // moving forward
            let wrapped = head.seq < self.highest;
            let gap = raw as u64 - 1;
            if gap > RESET_GAP {
                // forward jump beyond the reset threshold — sender reset,
                // whether it crosses the wrap boundary or not (a legit wrap
                // moves a few seqs; thousands means a new sequence space).
                // Conservative: no phantom loss bursts.
                self.restart(head);
                self.received_total += 1;
                self.update_jitter(head, mono_ms);
                self.drain_pending(mono_ms, delay_ms, &mut finalized);
                return (finalized, false);
            }
            if wrapped {
                self.cycles += 1;
            }
            let prev = self.highest_abs;
            for i in 1..=gap {
                let missing = prev + i;
                match self.pending.last_mut() {
                    Some(p) if p.seq_abs + 1 == missing => {
                        p.run += 1;
                        p.seq_abs = missing; // seq_abs is the run's highest seq
                    }
                    _ => self.pending.push(PendingLoss {
                        seq_abs: missing,
                        run: 1,
                        first_mono_ms: mono_ms,
                    }),
                }
                if self.pending.len() > MAX_PENDING {
                    // pathological growth: finalize oldest conservatively
                    let p = self.pending.remove(0);
                    self.count_finalized(&p);
                    finalized.push(p.run);
                }
            }
            self.highest = head.seq;
            self.highest_abs = self.cycles * 65536 + head.seq as u64;
        } else {
            // backwards: in-window reorder candidate
            let abs = self.cycles * 65536 + head.seq as u64;
            if self.highest_abs >= WINDOW && abs < self.highest_abs - (WINDOW - 1) {
                // below the reorder window: previously finalized as loss
                self.dup_total += 1;
            } else if let Some(pos) = self
                .pending
                .iter()
                .position(|p| abs + p.run > p.seq_abs && abs <= p.seq_abs)
            {
                let p = &mut self.pending[pos];
                p.run -= 1;
                if p.run == 0 {
                    self.pending.remove(pos);
                }
                late = true;
                self.late_total += 1;
            } else {
                self.dup_total += 1;
            }
        }

        self.expected_total = self.highest_abs - self.base_abs + 1;
        self.received_total += 1;
        self.update_jitter(head, mono_ms);
        self.drain_pending(mono_ms, delay_ms, &mut finalized);
        (finalized, late)
    }

    fn restart(&mut self, head: &RtpHead) {
        self.cycles = 0;
        self.base_abs = head.seq as u64;
        self.highest = head.seq;
        self.highest_abs = head.seq as u64;
        // drop old-stream pending losses (conservative: no phantom bursts)
        self.pending.clear();
    }

    fn count_finalized(&mut self, p: &PendingLoss) {
        self.lost_total += p.run;
        self.burst_total.add_run(p.run);
        if p.run > self.max_run_total {
            self.max_run_total = p.run;
        }
    }

    fn drain_pending(&mut self, mono_ms: u64, delay_ms: u64, out: &mut Vec<u64>) {
        let mut i = 0;
        while i < self.pending.len() {
            if mono_ms.saturating_sub(self.pending[i].first_mono_ms) >= delay_ms {
                let p = self.pending.remove(i);
                self.count_finalized(&p);
                out.push(p.run);
            } else {
                i += 1;
            }
        }
    }

    /// Finalize whatever is still pending (stream closed). Nothing is invented.
    pub fn finalize_all(&mut self) -> u64 {
        let drained: Vec<PendingLoss> = self.pending.drain(..).collect();
        let mut runs = 0u64;
        for p in drained {
            self.count_finalized(&p);
            runs += p.run;
        }
        runs
    }

    /// Lifetime loss ratio (finalized losses only).
    #[allow(dead_code)] // used in tests
    pub fn loss_ratio(&self) -> f64 {
        if self.expected_total == 0 {
            0.0
        } else {
            self.lost_total as f64 / self.expected_total as f64
        }
    }

    /// RFC 3550 §6.4.1 interarrival jitter in milliseconds (90 kHz assumed).
    fn update_jitter(&mut self, head: &RtpHead, mono_ms: u64) {
        if let (Some(la), Some(lts)) = (self.last_arrival_ms, self.last_rtp_ts) {
            let dr = mono_ms as f64 - la as f64;
            let ds = head.ts.wrapping_sub(lts) as i32 as f64 / 90.0;
            let d = (dr - ds).abs();
            if self.jitter_n == 0 {
                self.jitter_ms = d;
            } else {
                self.jitter_ms += (d - self.jitter_ms) / 16.0;
            }
            self.jitter_n += 1;
        }
        self.last_arrival_ms = Some(mono_ms);
        self.last_rtp_ts = Some(head.ts);
    }
}

/// Egress shadow tracker: only needs "how many unique seqs did we see leave",
/// for server-side (unrelayed / internal-delivery) attribution.
#[derive(Debug, Default)]
pub struct ShadowTracker {
    started: bool,
    cycles: u64,
    highest: u16,
    highest_abs: u64,
    pub unique_total: u64,
}

impl ShadowTracker {
    pub fn observe(&mut self, seq: u16) {
        if !self.started {
            self.started = true;
            self.highest = seq;
            self.highest_abs = seq as u64;
            self.unique_total = 1;
            return;
        }
        let raw = seq.wrapping_sub(self.highest) as i16;
        if raw > 0 {
            if seq < self.highest {
                self.cycles += 1;
            }
            if raw as u64 > RESET_GAP {
                // sender reset
                self.cycles = 0;
                self.highest = seq;
                self.highest_abs = seq as u64;
                self.unique_total += 1;
                return;
            }
            let abs = self.cycles * 65536 + seq as u64;
            if abs > self.highest_abs {
                self.unique_total += abs - self.highest_abs;
                self.highest = seq;
                self.highest_abs = abs;
            }
        } else if raw == 0 {
            // duplicate egress — ignore
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(seq: u16, ssrc: u32) -> RtpHead {
        RtpHead { seq, ssrc, ts: seq as u32 * 3000, payload_len: 1200 }
    }

    fn mono(t: u64) -> u64 {
        t * 20 // 20 ms pacing
    }

    #[test]
    fn in_order_no_loss() {
        let mut t = LossTracker::new();
        for s in 0u16..100 {
            let (fin, late) = t.observe(&head(s, 1), mono(s as u64), 2000);
            assert!(fin.is_empty() && !late);
        }
        assert_eq!(t.expected_total, 100);
        assert_eq!(t.lost_total, 0);
        assert_eq!(t.loss_ratio(), 0.0);
    }

    #[test]
    fn simple_gap_finalizes_after_delay() {
        let mut t = LossTracker::new();
        // 0,1,2 then skip 3,4 -> 5,6
        for s in [0u16, 1, 2, 5, 6] {
            t.observe(&head(s, 1), mono(s as u64), 2000);
        }
        assert_eq!(t.lost_total, 0, "not yet finalized");
        // advance clock past finalize delay (pending created at mono=100)
        let (fin, _) = t.observe(&head(7, 1), mono(110), 2000);
        assert_eq!(t.lost_total, 2);
        assert_eq!(fin, vec![2], "run of 2 finalized once");
        assert_eq!(t.burst_total.b2, 1);
        assert_eq!(t.max_run_total, 2);
        assert_eq!(t.expected_total, 8);
    }

    #[test]
    fn reorder_not_loss() {
        let mut t = LossTracker::new();
        for s in [0u16, 1, 2] {
            t.observe(&head(s, 1), mono(s as u64), 2000);
        }
        // 4 arrives, 3 still pending
        t.observe(&head(4, 1), mono(4), 2000);
        // 3 arrives late, inside finalize window
        let (fin, late) = t.observe(&head(3, 1), mono(5), 2000);
        assert!(late);
        assert_eq!(t.lost_total, 0);
        assert_eq!(t.late_total, 1);
        assert_eq!(t.burst_total.total(), 0);
        assert!(fin.is_empty());
    }

    #[test]
    fn wrap_around() {
        let mut t = LossTracker::new();
        for s in [65534u16, 65535] {
            t.observe(&head(s, 1), mono(1), 0);
        }
        for s in [0u16, 1] {
            t.observe(&head(s, 1), mono(2), 0);
        }
        assert_eq!(t.expected_total, 4);
        assert_eq!(t.lost_total, 0);
    }

    #[test]
    fn sender_seq_reset() {
        let mut t = LossTracker::new();
        for s in 0u16..50 {
            t.observe(&head(s, 1), mono(1), 0);
        }
        // new stream from same SSRC restarts far ahead (> RESET_GAP);
        // cumulative expected restarts with the new segment
        t.observe(&head(1000, 1), mono(1), 0);
        t.observe(&head(1001, 1), mono(1), 0);
        assert_eq!(t.lost_total, 0);
        assert_eq!(t.expected_total, 2);
    }

    #[test]
    fn dup_counted() {
        let mut t = LossTracker::new();
        t.observe(&head(0, 1), mono(0), 0);
        t.observe(&head(1, 1), mono(1), 0);
        t.observe(&head(1, 1), mono(1), 0); // duplicate
        assert_eq!(t.dup_total, 1);
        assert_eq!(t.expected_total, 2);
    }

    #[test]
    fn wrapped_far_jump_is_reset_not_loss_burst() {
        let mut t = LossTracker::new();
        // climb to a high seq, no gaps
        for s in [65000u16, 65001] {
            t.observe(&head(s, 1), mono(1), 0);
        }
        // wrap with a far-ahead jump (e.g. sender reset right after wrap):
        // highest=65001, seq=10 -> raw ~ +545 across the wrap
        t.observe(&head(10, 1), mono(1), 0);
        t.observe(&head(11, 1), mono(1), 0);
        // must NOT count ~544 missing packets as loss
        assert_eq!(t.lost_total, 0);
        assert_eq!(t.pending.len(), 0);
    }

    #[test]
    fn long_run_split_by_late_arrival() {
        let mut t = LossTracker::new();
        // 0, then 3 (1,2 missing), then 2 arrives late, then finalize
        t.observe(&head(0, 1), mono(0), 50);
        t.observe(&head(3, 1), mono(3), 50);
        let (_fin, late) = t.observe(&head(2, 1), mono(4), 50);
        assert!(late);
        // remaining seq 1 finalizes
        t.observe(&head(4, 1), mono(40), 50);
        assert_eq!(t.lost_total, 1);
        assert_eq!(t.burst_total.b1, 1);
        assert_eq!(t.late_total, 1);
    }

    #[test]
    fn burst_hist_buckets() {
        let mut h = BurstHist::default();
        for run in [1u64, 1, 2, 3, 4, 5, 7, 12, 30] {
            h.add_run(run);
        }
        assert_eq!(h.b1, 2);
        assert_eq!(h.b2, 1);
        assert_eq!(h.b3_5, 3);
        assert_eq!(h.b6_10, 1);
        assert_eq!(h.b11_20, 1);
        assert_eq!(h.b20p, 1);
        assert_eq!(h.total(), 9);
    }

    #[test]
    fn arrival_hist_quantiles() {
        let mut h = ArrivalHist::default();
        // 100 bins with 10 packets each -> p95 = 10
        for i in 0..100u64 {
            for _ in 0..10 {
                h.observe(i * 10);
            }
        }
        h.finalize();
        assert_eq!(h.p95(), 10);
        assert_eq!(h.max_bin_count, 10);
    }

    #[test]
    fn classify_rtp_rtcp_dtls() {
        let rtp = [0x80u8, 96, 0, 7, 0, 0, 0, 0, 1, 2, 3, 4, 0xFF];
        match classify_media(&rtp) {
            Media::Rtp(h) => assert_eq!(h.seq, 7),
            _ => panic!("expected rtp"),
        }
        let nack = [0x81u8, 205, 0, 2, 1, 2, 3, 4];
        match classify_media(&nack) {
            Media::Rtcp(h) => {
                assert_eq!(h.pt, 205);
                assert_eq!(h.fmt, 1);
            }
            _ => panic!("expected rtcp"),
        }
        let dtls = [0x17u8, 1, 2, 3];
        assert!(matches!(classify_media(&dtls), Media::Dtls));
    }

    #[test]
    fn shadow_tracks_unique() {
        let mut s = ShadowTracker::default();
        for seq in [0u16, 1, 2, 3] {
            s.observe(seq);
        }
        s.observe(2); // dup ignored
        assert_eq!(s.unique_total, 4);
    }
}
