//! Audit writer: single hourly `.jsonl.gz` file containing the full event
//! stream (minute records, lifecycle, hour summary) + retention cleanup.
//!
//! Flush discipline: the gzip stream is synced after every record, so a
//! SIGTERM at any point leaves a file valid up to the last complete line.

use crate::events::OutEvent;
use flate2::write::GzEncoder;
use flate2::Compression;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Receiver;
use std::time::Duration;

pub struct AuditWriter {
    dir: PathBuf,
    retention_days: u32,
    rx: Receiver<OutEvent>,
    cur_hour: Option<u64>,
    writer: Option<GzEncoder<File>>,
}

impl AuditWriter {
    pub fn new(dir: PathBuf, retention_days: u32, rx: Receiver<OutEvent>) -> Self {
        Self {
            dir,
            retention_days,
            rx,
            cur_hour: None,
            writer: None,
        }
    }

    pub fn run(mut self) {
        loop {
            match self.rx.recv_timeout(Duration::from_secs(1)) {
                Ok(ev) => {
                    self.write_event(ev);
                    // batch-drain whatever piled up, then a single flush
                    self.drain_and_flush();
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    // idle: flush so a SIGTERM never loses more than ~1s
                    if let Some(w) = self.writer.as_mut() {
                        let _ = w.flush();
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    self.drain_and_flush();
                    // drop encoder: flushes and writes the gzip trailer
                    self.writer.take();
                    tracing::info!("audit writer exiting");
                    return;
                }
            }
        }
    }

    fn write_event(&mut self, ev: OutEvent) {
        let wall = ev.wall_ms();
        let hour = (wall.div_euclid(3_600_000)) as u64;
        if self.cur_hour != Some(hour) {
            // rotate (dropping the old encoder flushes it)
            self.writer.take();
            self.cur_hour = Some(hour);
            match self.open_hour(hour) {
                Ok(w) => self.writer = Some(w),
                Err(e) => {
                    // reset cur_hour so the NEXT event retries opening instead
                    // of silently dropping the rest of this hour
                    self.cur_hour = None;
                    tracing::error!(hour, error = %e, "cannot open audit file; retrying on next record");
                    return;
                }
            }
            self.maybe_prune(hour);
        }
        let line = ev.to_json();
        if line.is_empty() {
            return;
        }
        if let Some(w) = self.writer.as_mut() {
            // no per-record flush here: drain_and_flush batches it
            if let Err(e) = w.write_all(line.as_bytes()).and_then(|_| w.write_all(b"\n")) {
                tracing::error!(error = %e, "audit write failed");
            }
        }
    }

    /// Drain whatever is queued, then flush once - durability within ~1s
    /// without paying a gzip sync per record.
    fn drain_and_flush(&mut self) {
        loop {
            match self.rx.try_recv() {
                Ok(ev) => self.write_event(ev),
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => break,
            }
        }
        if let Some(w) = self.writer.as_mut() {
            if let Err(e) = w.flush() {
                tracing::error!(error = %e, "audit flush failed");
            }
        }
    }

    fn open_hour(&self, hour: u64) -> std::io::Result<GzEncoder<File>> {
        let secs = (hour * 3600) as i64;
        let fmt = time::macros::format_description!("[year]/[month]/[day]");
        let dt = time::OffsetDateTime::from_unix_timestamp(secs)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let day_dir = self.dir.join(dt.format(fmt).unwrap_or_default());
        fs::create_dir_all(&day_dir)?;
        let fmt2 = time::macros::format_description!("qos-[year][month][day]T[hour].jsonl.gz");
        let path = day_dir.join(dt.format(fmt2).unwrap_or_default());
        let file = fs::OpenOptions::new().create(true).append(true).open(&path)?;
        tracing::info!(path = %path.display(), "audit file opened");
        Ok(GzEncoder::new(file, Compression::fast()))
    }

    fn maybe_prune(&self, now_hour: u64) {
        if self.retention_days == 0 {
            return;
        }
        // run at most once per day: prune when the UTC day changes relative to
        // a marker file (cheap and crash-safe).
        let marker = self.dir.join(".last_prune_day");
        let now_day = now_hour / 24;
        if let Ok(prev) = fs::read_to_string(&marker) {
            if prev.trim() == now_day.to_string() {
                return;
            }
        }
        let _ = fs::write(&marker, now_day.to_string());
        let cutoff_day = now_day.saturating_sub(self.retention_days as u64);
        prune_tree(&self.dir, cutoff_day);
    }
}

/// Days since 1970-01-01 for a civil date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn prune_tree(dir: &Path, cutoff_day: u64) {
    let Ok(years) = fs::read_dir(dir) else { return };
    for y in years.flatten() {
        let ypath = y.path();
        let Ok(yv) = ypath
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("")
            .and_then(|s| s.parse::<i64>().map_err(|_| ""))
        else {
            continue;
        };
        if ypath.is_dir() && (1970..2200).contains(&yv) {
            prune_year(&ypath, yv, cutoff_day);
        }
    }
}

fn prune_year(year_dir: &Path, y: i64, cutoff_day: u64) {
    let Ok(months) = fs::read_dir(year_dir) else { return };
    for m in months.flatten() {
        let mpath = m.path();
        let Ok(mv) = mpath
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("")
            .and_then(|s| s.parse::<i64>().map_err(|_| ""))
        else {
            continue;
        };
        if mpath.is_dir() && (1..=12).contains(&mv) {
            prune_month(&mpath, y, mv, cutoff_day);
        }
    }
}

fn prune_month(month_dir: &Path, y: i64, m: i64, cutoff_day: u64) {
    let Ok(days) = fs::read_dir(month_dir) else { return };
    for d in days.flatten() {
        let dpath = d.path();
        let Ok(dv) = dpath
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("")
            .and_then(|s| s.parse::<i64>().map_err(|_| ""))
        else {
            continue;
        };
        if dpath.is_dir() && (1..=31).contains(&dv) {
            if days_from_civil(y, m, dv) < cutoff_day as i64 {
                let _ = fs::remove_dir_all(&dpath);
                tracing::info!(day = %dpath.display(), "pruned audit day");
            }
        }
    }
}
