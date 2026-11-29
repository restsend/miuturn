//! miuturn-probe — zero-dependency bypass network-quality probe for TURN
//! relays.
//!
//! Watches the wire next to any TURN server (miuturn, coturn, ...), learns
//! allocations from STUN signaling, measures per-leg loss / burst / jitter
//! from plaintext RTP headers and writes an hourly .jsonl.gz audit stream.

mod aggregator;
mod audit;
mod capture;
mod config;
mod decode;
mod events;
mod metrics;
mod replay;
mod rtp;
mod stun;
mod turnstate;

use aggregator::{mono_ms, Aggregator};
use audit::AuditWriter;
use events::{InEvent, OutEvent};
use metrics::{dump, MetricsCore};
use std::path::PathBuf;
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::thread;

fn main() {
    let mut args = std::env::args().skip(1);
    let mut config_path = PathBuf::from("probe.toml");
    let mut replay_pcap: Option<PathBuf> = None;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--config" | "-c" => {
                if let Some(p) = args.next() {
                    config_path = PathBuf::from(p);
                }
            }
            "--replay-pcap" => {
                if let Some(p) = args.next() {
                    replay_pcap = Some(PathBuf::from(p));
                }
            }
            "--help" | "-h" => {
                print_usage();
                return;
            }
            other => {
                eprintln!("unknown argument: {other}");
                print_usage();
                std::process::exit(2);
            }
        }
    }

    let cfg = if config_path.exists() {
        match config::ProbeConfig::load(&config_path) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("config error: {e}");
                std::process::exit(2);
            }
        }
    } else {
        eprintln!(
            "config {} not found — using defaults (use --config to point at probe.toml)",
            config_path.display()
        );
        config::ProbeConfig::default()
    };

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(&cfg.log_level)),
        )
        .init();

    // align monotonic clock with the epoch once, before any thread starts
    let _ = aggregator::MONO_EPOCH.get_or_init(std::time::Instant::now);
    tracing::info!(
        turn_port = cfg.turn_port,
        audit_dir = %cfg.audit_dir.display(),
        metrics = %cfg.metrics_addr,
        mono_base_ms = mono_ms(),
        "miuturn-probe starting"
    );

    // offline replay: run the pipeline against a pcap file and print the
    // per-packet decisions (diagnostics / CI).
    if let Some(path) = replay_pcap {
        let code = replay::replay_pcap(&path, &cfg);
        std::process::exit(code);
    }

    let (in_tx, in_rx) = channel::<InEvent>();
    let (out_tx, out_rx) = channel::<OutEvent>();
    let metrics = Arc::new(Mutex::new(MetricsCore::default()));

    // audit writer — fail-fast: a panicked audit thread must not leave the
    // process half-alive; exit so systemd restarts everything cleanly.
    let audit_thread = thread::Builder::new()
        .name("audit".into())
        .spawn({
            let dir = cfg.audit_dir.clone();
            let retention = cfg.retention_days;
            move || {
                let r = std::panic::catch_unwind(move || {
                    AuditWriter::new(dir, retention, out_rx).run()
                });
                if r.is_err() {
                    tracing::error!("audit thread panicked — exiting for clean restart");
                    std::process::exit(1);
                }
            }
        })
        .expect("spawn audit thread");

    // aggregator
    let agg_thread = thread::Builder::new()
        .name("aggregator".into())
        .spawn({
            let cfg = cfg.clone();
            let metrics = metrics.clone();
            move || {
                let r = std::panic::catch_unwind(move || {
                    Aggregator::new(cfg, out_tx, metrics).run(in_rx)
                });
                if r.is_err() {
                    tracing::error!("aggregator thread panicked — exiting for clean restart");
                    std::process::exit(1);
                }
            }
        })
        .expect("spawn aggregator thread");

    // metrics HTTP
    let http_thread = thread::Builder::new()
        .name("metrics".into())
        .spawn({
            let addr = cfg.metrics_addr.clone();
            let metrics = metrics.clone();
            move || metrics_http(&addr, metrics)
        })
        .expect("spawn metrics thread");

    // capture runs on the main thread: any fatal error exits the process
    if let Err(e) = capture::run_capture(cfg, in_tx) {
        tracing::error!(error = %e, "capture terminated");
        eprintln!("capture error: {e}");
        std::process::exit(1);
    }

    let _ = (audit_thread, agg_thread, http_thread);
}

fn metrics_http(addr: &str, core: Arc<Mutex<MetricsCore>>) {
    let listener = match std::net::TcpListener::bind(addr) {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(addr, error = %e, "cannot bind metrics endpoint");
            return;
        }
    };
    tracing::info!(addr, "metrics endpoint listening");
    for stream in listener.incoming() {
        let Ok(mut s) = stream else { continue };
        use std::io::Write;
        let mut buf = [0u8; 1024];
        let _ = std::io::Read::read(&mut s, &mut buf);
        let is_metrics = buf.starts_with(b"GET /metrics") || buf.starts_with(b"get /metrics");
        let body = if is_metrics {
            dump(&core)
        } else {
            "miuturn-probe: GET /metrics\n".into()
        };
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = s.write_all(resp.as_bytes());
    }
}

fn print_usage() {
    println!(
        "miuturn-probe — bypass network-quality probe for TURN relays

USAGE:
    miuturn-probe [--config <path>]

OPTIONS:
    -c, --config <path>   probe.toml path (default: ./probe.toml)
    -h, --help            this help

Needs CAP_NET_RAW / root for packet capture. Prom-dumps on /metrics."
    );
}
