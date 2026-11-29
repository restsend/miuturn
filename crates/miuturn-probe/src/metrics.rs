//! Prometheus exposition (hand-rolled to keep the dependency set tiny).

use crate::events::Leg;
use std::collections::HashMap;
use std::sync::Mutex;

#[derive(Debug, Clone, Default)]
pub struct LegGauges {
    pub ratio: f64,
    pub lost: u64,
    pub jitter_ms: f64,
    pub p95_burst: u64,
}

#[derive(Debug, Clone, Default)]
pub struct AllocMetrics {
    pub user: String,
    pub relay: u16,
    pub rtt_ms: Option<f64>,
    pub per_leg: HashMap<Leg, LegGauges>,
}

#[derive(Debug, Default)]
pub struct MetricsCore {
    pub capture_received: u64,
    pub capture_dropped: u64,
    pub allocs_active: usize,
    pub streams_active: usize,
    pub minutes_emitted: u64,
    pub per_alloc: HashMap<u64, AllocMetrics>,
}

fn escape_label(v: &str) -> String {
    v.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

pub fn dump(core: &Mutex<MetricsCore>) -> String {
    // poison-tolerant: exposition must survive a panicked holder
    let c = match core.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    let mut out = String::with_capacity(8192);

    let mut push = |name: &str, help: &str, typ: &str, val: String| {
        out.push_str(&format!(
            "# HELP {name} {help}\n# TYPE {name} {typ}\n{name}{val}\n"
        ));
    };

    push(
        "miuprobe_capture_received_total",
        "Frames delivered to the probe by libpcap",
        "counter",
        format!(" {}", c.capture_received),
    );
    push(
        "miuprobe_capture_dropped_total",
        "Frames dropped by the capture kernel buffer (must stay ~0 for data to be trusted)",
        "counter",
        format!(" {}", c.capture_dropped),
    );
    push(
        "miuprobe_allocations_active",
        "Allocations currently observed",
        "gauge",
        format!(" {}", c.allocs_active),
    );
    push(
        "miuprobe_streams_active",
        "RTP streams currently tracked",
        "gauge",
        format!(" {}", c.streams_active),
    );
    push(
        "miuprobe_minute_records_total",
        "Minute quality records emitted (current hour)",
        "counter",
        format!(" {}", c.minutes_emitted),
    );

    out.push_str("# HELP miuprobe_loss_ratio Minute loss ratio per allocation leg\n# TYPE miuprobe_loss_ratio gauge\n");
    out.push_str("# HELP miuprobe_lost_packets Minute finalized lost packets per allocation leg\n# TYPE miuprobe_lost_packets gauge\n");
    out.push_str("# HELP miuprobe_jitter_ms RFC3550 interarrival jitter in ms\n# TYPE miuprobe_jitter_ms gauge\n");
    out.push_str("# HELP miuprobe_arrival_burst_p95 p95 packets per 10ms bin\n# TYPE miuprobe_arrival_burst_p95 gauge\n");
    out.push_str("# HELP miuprobe_stun_rtt_ms Passive STUN RTT on the client leg\n# TYPE miuprobe_stun_rtt_ms gauge\n");

    for a in c.per_alloc.values() {
        let relay = a.relay.to_string();
        for (leg, g) in &a.per_leg {
            let leg_s = leg.as_str();
            out.push_str(&format!(
                "miuprobe_loss_ratio{{user=\"{}\",relay=\"{}\",leg=\"{}\"}} {:.4}\n",
                escape_label(&a.user),
                relay,
                leg_s,
                g.ratio
            ));
            out.push_str(&format!(
                "miuprobe_lost_packets{{user=\"{}\",relay=\"{}\",leg=\"{}\"}} {}\n",
                escape_label(&a.user),
                relay,
                leg_s,
                g.lost
            ));
            out.push_str(&format!(
                "miuprobe_jitter_ms{{user=\"{}\",relay=\"{}\",leg=\"{}\"}} {:.2}\n",
                escape_label(&a.user),
                relay,
                leg_s,
                g.jitter_ms
            ));
            out.push_str(&format!(
                "miuprobe_arrival_burst_p95{{user=\"{}\",relay=\"{}\",leg=\"{}\"}} {}\n",
                escape_label(&a.user),
                relay,
                leg_s,
                g.p95_burst
            ));
        }
        if let Some(rtt) = a.rtt_ms {
            out.push_str(&format!(
                "miuprobe_stun_rtt_ms{{user=\"{}\",relay=\"{}\"}} {:.1}\n",
                escape_label(&a.user),
                relay,
                rtt
            ));
        }
    }
    out
}
