//! Configuration for miuturn-probe.
//!
//! Everything here is *advisory* for the capture filter — correctness never
//! depends on it. Allocation/relay-port knowledge is learned from the wire
//! (STUN XOR-RELAYED-ADDRESS), so the probe works against any TURN server
//! without reading its config.

use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ProbeConfig {
    /// Capture interface: "any" (Linux), an interface name, or "auto" to pick
    /// the first non-loopback device reported by libpcap.
    pub interface: String,
    /// TURN listening port (client leg). Default: RFC 5766 conventional 3478.
    pub turn_port: u16,
    /// Optional capture-filter hint, e.g. "49152-65535". Pure optimization:
    /// the relay port set is learned from the wire regardless. Leave empty for
    /// the safest (broadest) filter.
    pub relay_portrange_hint: Option<String>,
    /// Extra raw BPF appended to the base udp filter (optional).
    pub bpf_extra: Option<String>,
    /// Capture snaplen. Full STUN control messages (~120-300B) must fit;
    /// large media datagrams are truncated after their RTP header, which is
    /// all measurement needs. Payloads are never persisted.
    pub snaplen: u32,
    /// Kernel ring buffer for libpcap, MB.
    pub buffer_mb: u32,
    /// Promiscuous mode.
    pub promisc: bool,
    /// Audit directory (hourly rotated .jsonl.gz streams).
    pub audit_dir: PathBuf,
    /// Delete audit directories older than this many days. 0 disables.
    pub retention_days: u32,
    /// Prometheus exposition endpoint.
    pub metrics_addr: String,
    /// An allocation is closed (audited) after this many seconds without any
    /// observed packet on any of its legs.
    pub idle_timeout_secs: u64,
    /// Losses are finalized this many ms after the seq gap is observed, to let
    /// reordered packets arrive (RFC 3550-style judgement delay).
    pub loss_finalize_ms: u64,
    /// Log filter, e.g. "info".
    pub log_level: String,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            interface: "any".into(),
            turn_port: 3478,
            relay_portrange_hint: None,
            bpf_extra: None,
            snaplen: 320,
            buffer_mb: 32,
            promisc: true,
            audit_dir: PathBuf::from("/var/lib/miuprobe/audit"),
            retention_days: 30,
            metrics_addr: "0.0.0.0:9710".into(),
            idle_timeout_secs: 300,
            loss_finalize_ms: 2000,
            log_level: "info".into(),
        }
    }
}

/// Tiny error type so the crate needs no `anyhow` dependency.
#[derive(Debug)]
pub struct ConfigError(pub String);
impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for ConfigError {}

impl ProbeConfig {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| ConfigError(format!("read {}: {e}", path.display())))?;
        let cfg = toml::from_str(&raw)
            .map_err(|e| ConfigError(format!("parse {}: {e}", path.display())))?;
        Ok(cfg)
    }

    /// Base BPF filter. Broad by design; `relay_portrange_hint` only tightens
    /// it when the operator guarantees the relay range.
    pub fn bpf_filter(&self) -> String {
        let mut parts: Vec<String> = vec![format!("port {}", self.turn_port)];
        if let Some(range) = &self.relay_portrange_hint {
            parts.push(format!("portrange {}", range));
        }
        let mut f = format!("udp and ({})", parts.join(" or "));
        // hygiene: drop common noise that would otherwise be decoded in
        // userspace (correctness does not depend on these either).
        f.push_str(" and not port 53 and not port 123 and not port 5353");
        if let Some(extra) = &self.bpf_extra {
            f.push_str(&format!(" and ({extra})"));
        }
        f
    }
}
