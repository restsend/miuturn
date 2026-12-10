use crate::allocation::{AllocationTable, ChannelTable, ConnPacing, ServerStatsSnapshot};
use futures_util::FutureExt;
use crate::auth::{AuthManager, User, UserType};
use crate::config::ExpiredTokenPolicy;
use crate::message::{
    Attribute, ErrorCode, EventType, Message, MessageHeader, Method, encode_xor_address,
};
use crate::short_term::ShortTermCredentialManager;
use bytes::{Buf, Bytes, BytesMut};
use hmac::{Hmac, KeyInit, Mac};
use parking_lot::RwLock;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::RwLock as TokioRwLock;
use tracing::{debug, error, info, trace, warn};

type HmacSha1 = Hmac<sha1::Sha1>;

/// Format bytes into human-readable string
fn format_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;
    const TB: u64 = GB * 1024;

    if bytes >= TB {
        format!("{:.2} TB", bytes as f64 / TB as f64)
    } else if bytes >= GB {
        format!("{:.2} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.2} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.2} KB", bytes as f64 / KB as f64)
    } else {
        format!("{} B", bytes)
    }
}

/// Format bytes and rate for stats output
fn format_bytes_and_rate(total: u64, delta: u64, interval_secs: u64) -> (String, String) {
    let total_str = format_bytes(total);
    let rate = if interval_secs > 0 {
        delta / interval_secs
    } else {
        0
    };
    let rate_str = format!("{}/s", format_bytes(rate));
    (total_str, rate_str)
}

/// Format messages and rate for stats output
fn format_messages_and_rate(total: u64, delta: u64, interval_secs: u64) -> (String, String) {
    let total_str = format!("{}", total);
    let rate = if interval_secs > 0 {
        delta / interval_secs
    } else {
        0
    };
    let rate_str = format!("{}", rate);
    (total_str, rate_str)
}

#[derive(Clone)]
pub struct TurnServer {
    pub allocation_table: Arc<AllocationTable>,
    pub channel_table: Arc<TokioRwLock<ChannelTable>>,
    pub relay_addr: Ipv4Addr,
    pub relay_bind_addr: Ipv4Addr,
    pub realm: String,
    /// Maximum allocation duration in seconds. Also drives the channel binding
    /// lifetime so relay channels do not expire before their allocation.
    pub max_allocation_duration_secs: Option<u32>,
    nonce_map: Arc<RwLock<HashMap<String, NonceEntry>>>,
    auth_disabled: bool,
    auth_manager: Option<Arc<AuthManager>>,
    /// Validates/derives ephemeral REST API credentials (`expiry:user`
    /// usernames signed with the shared secret).
    short_term: Option<ShortTermCredentialManager>,
    expired_token_policy: ExpiredTokenPolicy,
    stats_dump_interval_secs: u64,
    stats_dump_skip_if_no_change: bool,
    server_name: String,
    /// Guards so background tasks are spawned at most once even when multiple
    /// listeners call run_udp/run_tcp (each used to re-spawn everything).
    bg_tasks: Arc<BackgroundTaskFlags>,
}

#[derive(Default)]
struct BackgroundTaskFlags {
    nonce_cleanup: std::sync::atomic::AtomicBool,
    channel_cleanup: std::sync::atomic::AtomicBool,
    allocation_cleanup: std::sync::atomic::AtomicBool,
    stats_dump: std::sync::atomic::AtomicBool,
    checkpoint: std::sync::atomic::AtomicBool,
    pacing_report: std::sync::atomic::AtomicBool,
}

impl BackgroundTaskFlags {
    /// Returns true only for the first caller (per flag).
    fn claim(flag: &std::sync::atomic::AtomicBool) -> bool {
        flag.compare_exchange(
            false,
            true,
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
        )
        .is_ok()
    }
}

/// Maximum number of nonces kept in the nonce map. Bounds memory under
/// unauthenticated-request floods (each 401 inserts a nonce); when the cap is
/// reached, entries are evicted cheaply (the affected client just retries and
/// gets a fresh nonce). Expired nonces are swept by the periodic cleanup task.
const MAX_NONCES: usize = 100_000;
const NONCE_EXPIRY_SECONDS: u64 = 600;

struct NonceEntry {
    created_at: std::time::Instant,
}

/// Compute the channel binding lifetime from the server's max allocation
/// duration. When unset, fall back to the RFC 5766 default of 600s.
fn channel_binding_lifetime(max_allocation_duration_secs: Option<u32>) -> std::time::Duration {
    std::time::Duration::from_secs(max_allocation_duration_secs.unwrap_or(600) as u64)
}

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// A resolved credential for a TURN username.
enum Credential {
    /// Static password from a configured user in the AuthManager.
    Static(String),
    /// Ephemeral REST API credential derived from the shared secret.
    Ephemeral { password: String, expires_at: u64 },
}

impl Credential {
    fn password(&self) -> &str {
        match self {
            Credential::Static(pw) => pw,
            Credential::Ephemeral { password, .. } => password,
        }
    }

    /// Token expiry (unix seconds), present only for ephemeral credentials.
    fn token_expires_at(&self) -> Option<u64> {
        match self {
            Credential::Static(_) => None,
            Credential::Ephemeral { expires_at, .. } => Some(*expires_at),
        }
    }
}

/// Result of successful TURN long-term credential verification.
#[derive(Debug)]
struct AuthInfo {
    username: String,
    /// Expiry of the ephemeral token (unix seconds) if the request was
    /// authenticated with an ephemeral credential.
    token_expires_at: Option<u64>,
}

/// A relay gap at least this long is reported as a `[PACE-STALL]` event.
const PACING_STALL_EVENT_MS: u64 = 300;
/// Maximum per-connection detail lines of each kind per report tick. Prevents a
/// global stall (every connection affected) from flooding the log.
const PACING_MAX_DETAIL_LINES: usize = 10;

/// Emit one pacing report.
///
/// Split from the reporting task so the log format and the anti-flood caps can
/// be unit-tested without sleeping for a tick.
fn log_pacing_report(conns: &[ConnPacing], now_ms: u64) {
    if conns.is_empty() {
        return;
    }

    let rx_pps: f64 = conns.iter().map(|c| c.rx.pps).sum();
    let tx_pps: f64 = conns.iter().map(|c| c.tx.pps).sum();
    let rx_bps: f64 = conns.iter().map(|c| c.rx.bps).sum();
    let stalled = conns
        .iter()
        .filter(|c| c.rx_gap_ms >= PACING_STALL_EVENT_MS || c.tx_gap_ms >= PACING_STALL_EVENT_MS)
        .count();
    let worst_rx = conns.iter().map(|c| c.rx_gap_ms).max().unwrap_or(0);
    let worst_tx = conns.iter().map(|c| c.tx_gap_ms).max().unwrap_or(0);
    let stalls = crate::pacing::stall_snapshot(now_ms);

    // L1: always-on summary. One line per tick regardless of connection count.
    tracing::info!(
        target: "miuturn::pacing",
        conns = conns.len(),
        rx_pps = format_args!("{rx_pps:.0}"),
        tx_pps = format_args!("{tx_pps:.0}"),
        rx_mbps = format_args!("{:.2}", rx_bps * 8.0 / 1_000_000.0),
        gaps_over_300ms = stalled,
        worst_rx_gap_ms = worst_rx,
        worst_tx_gap_ms = worst_tx,
        global_stall_slots_3s = stalls.slots_with_multiple,
        max_conns_stalled_together = stalls.max_conns_in_slot,
        "[PACE] relay pacing summary (per-conn window 3.2s)"
    );

    // L3: individual stall events, worst first, capped.
    let mut worst: Vec<&ConnPacing> = conns
        .iter()
        .filter(|c| c.rx_gap_ms >= PACING_STALL_EVENT_MS || c.tx_gap_ms >= PACING_STALL_EVENT_MS)
        .collect();
    worst.sort_by_key(|c| c.rx_gap_ms.max(c.tx_gap_ms));
    for c in worst.iter().rev().take(PACING_MAX_DETAIL_LINES) {
        let (dir, gap, snap) = if c.rx_gap_ms >= c.tx_gap_ms {
            ("rx", c.rx_gap_ms, &c.rx)
        } else {
            ("tx", c.tx_gap_ms, &c.tx)
        };
        tracing::warn!(
            target: "miuturn::pacing",
            direction = dir,
            gap_ms = gap,
            relayed = %c.relayed_addr,
            client = %c.client_addr,
            user = c.username.as_deref().unwrap_or("-"),
            pps = format_args!("{:.1}", snap.pps),
            burst_ratio = format_args!("{:.1}", snap.burst_ratio),
            slots_100ms = ?&snap.recent[..],
            peers_stalled_same_slot = stalls.max_conns_in_slot,
            "[PACE-STALL] relay gap on connection"
        );
    }

    // L2: bursty-but-not-stalled connections, debug only.
    let mut bursty: Vec<&ConnPacing> = conns
        .iter()
        .filter(|c| {
            c.rx.zero_run >= 2
                || c.tx.zero_run >= 2
                || c.rx.burst_ratio >= 5.0
                || c.tx.burst_ratio >= 5.0
        })
        .collect();
    bursty.sort_by(|a, b| {
        let ka = a.rx.burst_ratio.max(a.tx.burst_ratio);
        let kb = b.rx.burst_ratio.max(b.tx.burst_ratio);
        kb.partial_cmp(&ka).unwrap_or(std::cmp::Ordering::Equal)
    });
    for c in bursty.iter().take(PACING_MAX_DETAIL_LINES) {
        tracing::debug!(
            target: "miuturn::pacing",
            relayed = %c.relayed_addr,
            client = %c.client_addr,
            user = c.username.as_deref().unwrap_or("-"),
            rx_pps = format_args!("{:.1}", c.rx.pps),
            tx_pps = format_args!("{:.1}", c.tx.pps),
            rx_cv = format_args!("{:.2}", c.rx.cv),
            tx_cv = format_args!("{:.2}", c.tx.cv),
            rx_burst = format_args!("{:.1}", c.rx.burst_ratio),
            tx_burst = format_args!("{:.1}", c.tx.burst_ratio),
            rx_zero_slots = c.rx.zero_run,
            tx_zero_slots = c.tx.zero_run,
            "[PACE] bursty relay connection"
        );
    }
}

impl TurnServer {
    pub fn new(relay_addr: Ipv4Addr, realm: String) -> Self {
        Self::with_limits(relay_addr, realm, None, None, None)
    }

    pub fn set_stats_dump_interval(&mut self, interval_secs: u64) {
        self.stats_dump_interval_secs = interval_secs;
    }

    pub fn set_stats_dump_skip_if_no_change(&mut self, skip: bool) {
        self.stats_dump_skip_if_no_change = skip;
    }

    pub fn set_server_name(&mut self, server_name: String) {
        self.server_name = server_name;
    }

    /// Enable or disable RFC 5766 §10 permission enforcement on the peer→relay
    /// direction. Disabled by default (lenient, pre-0.2.0 behavior).
    pub fn set_enforce_peer_permissions(&self, enforce: bool) {
        self.allocation_table.set_enforce_peer_permissions(enforce);
    }

    /// Convenience constructor that registers a single static user
    /// (`admin`/`password`) via the AuthManager. The password only applies to
    /// that exact username; there is no global-password fallback.
    pub fn with_password(relay_addr: Ipv4Addr, realm: String, password: String) -> Self {
        let mut server = Self::with_limits(relay_addr, realm.clone(), None, None, None);
        server.auth_manager = Some(Self::single_user_auth_manager("admin", password, realm));
        server
    }

    pub fn with_auth_disabled(relay_addr: Ipv4Addr, realm: String) -> Self {
        let mut server = Self::with_limits(relay_addr, realm, None, None, None);
        server.auth_disabled = true;
        server
    }

    fn single_user_auth_manager(username: &str, password: String, realm: String) -> Arc<AuthManager> {
        let auth_manager = Arc::new(AuthManager::new(realm));
        auth_manager.add_user(User {
            username: username.to_string(),
            password,
            user_type: UserType::Fixed,
            created_at: unix_now_secs(),
            expires_at: None,
            max_allocations: 1000,
            bandwidth_limit: None,
            ip_whitelist: None,
            max_allocation_duration_secs: None,
        });
        auth_manager
    }

    /// Set the shared-secret manager that derives and validates ephemeral
    /// REST API credentials (`expiry:user` usernames).
    pub fn set_short_term_manager(&mut self, manager: ShortTermCredentialManager) {
        self.short_term = Some(manager);
    }

    /// Set the policy applied when an established allocation's ephemeral
    /// token has expired.
    pub fn set_expired_token_policy(&mut self, policy: ExpiredTokenPolicy) {
        self.expired_token_policy = policy;
    }

    pub fn with_port_range_and_password(
        relay_addr: Ipv4Addr,
        realm: String,
        min_port: u16,
        max_port: u16,
        password: String,
    ) -> Self {
        let mut server =
            Self::with_port_range(relay_addr, realm.clone(), min_port, max_port);
        server.auth_manager = Some(Self::single_user_auth_manager("admin", password, realm));
        server
    }

    pub fn with_port_range(
        relay_addr: Ipv4Addr,
        realm: String,
        min_port: u16,
        max_port: u16,
    ) -> Self {
        Self::with_port_range_and_bind_address(relay_addr, relay_addr, realm, min_port, max_port)
    }

    pub fn with_port_range_and_bind_address(
        relay_addr: Ipv4Addr,
        relay_bind_addr: Ipv4Addr,
        realm: String,
        min_port: u16,
        max_port: u16,
    ) -> Self {        let server = TurnServer {
            allocation_table: Arc::new(AllocationTable::with_port_range_and_bind_addr(
                relay_addr,
                relay_bind_addr,
                realm.clone(),
                min_port,
                max_port,
                None,
                None,
                None,
            )),
            channel_table: Arc::new(TokioRwLock::new(ChannelTable::new())),
            relay_addr,
            relay_bind_addr,
            realm,
            max_allocation_duration_secs: None,
            nonce_map: Arc::new(RwLock::new(HashMap::new())),
            auth_disabled: false,
            auth_manager: None,
            short_term: None,
            expired_token_policy: ExpiredTokenPolicy::default(),
            stats_dump_interval_secs: 30,
            stats_dump_skip_if_no_change: true,
            server_name: format!("{}/{}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION")),
            bg_tasks: Arc::new(BackgroundTaskFlags::default()),
        };
        server.start_nonce_cleanup_task();
        server.start_channel_cleanup_task();
        server.start_allocation_cleanup_task();
        server
    }

    /// Port range + distinct relay bind address + auth disabled. Used by the
    /// hairpin repro tests: the advertised relay address is a NAT VIP that is
    /// not assigned to the machine while relay sockets bind 0.0.0.0.
    pub fn with_port_range_bind_address_auth_disabled(
        relay_addr: Ipv4Addr,
        relay_bind_addr: Ipv4Addr,
        realm: String,
        min_port: u16,
        max_port: u16,
    ) -> Self {
        let mut server = Self::with_port_range_and_bind_address(
            relay_addr,
            relay_bind_addr,
            realm,
            min_port,
            max_port,
        );
        server.auth_disabled = true;
        server
    }

    pub fn with_port_range_limits(
        relay_addr: Ipv4Addr,
        realm: String,
        min_port: u16,
        max_port: u16,
        max_concurrent_allocations: Option<usize>,
        max_allocation_duration_secs: Option<u32>,
        max_bandwidth_bytes_per_sec: Option<usize>,
    ) -> Self {
        Self::with_port_range_limits_bind_address(
            relay_addr,
            relay_addr,
            realm,
            min_port,
            max_port,
            max_concurrent_allocations,
            max_allocation_duration_secs,
            max_bandwidth_bytes_per_sec,
            false,
        )
    }

    pub fn with_port_range_limits_bind_address(
        relay_addr: Ipv4Addr,
        relay_bind_addr: Ipv4Addr,
        realm: String,
        min_port: u16,
        max_port: u16,
        max_concurrent_allocations: Option<usize>,
        max_allocation_duration_secs: Option<u32>,
        max_bandwidth_bytes_per_sec: Option<usize>,
        auth_disabled: bool,
    ) -> Self {
        let server = TurnServer {
            allocation_table: Arc::new(AllocationTable::with_port_range_and_bind_addr(
                relay_addr,
                relay_bind_addr,
                realm.clone(),
                min_port,
                max_port,
                max_concurrent_allocations,
                max_allocation_duration_secs,
                max_bandwidth_bytes_per_sec,
            )),
            channel_table: Arc::new(TokioRwLock::new(ChannelTable::with_lifetime(
                channel_binding_lifetime(max_allocation_duration_secs),
            ))),
            relay_addr,
            relay_bind_addr,
            realm,
            max_allocation_duration_secs,
            nonce_map: Arc::new(RwLock::new(HashMap::new())),
            auth_disabled,
            auth_manager: None,
            short_term: None,
            expired_token_policy: ExpiredTokenPolicy::default(),
            stats_dump_interval_secs: 30,
            stats_dump_skip_if_no_change: true,
            server_name: format!("{}/{}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION")),
            bg_tasks: Arc::new(BackgroundTaskFlags::default()),
        };
        server.start_nonce_cleanup_task();
        server.start_channel_cleanup_task();
        server.start_allocation_cleanup_task();
        server
    }

    pub fn with_port_range_auth_disabled(
        relay_addr: Ipv4Addr,
        realm: String,
        min_port: u16,
        max_port: u16,
    ) -> Self {
        let server = TurnServer {
            allocation_table: Arc::new(AllocationTable::with_port_range(
                relay_addr,
                realm.clone(),
                min_port,
                max_port,
                None,
                None,
                None,
            )),
            channel_table: Arc::new(TokioRwLock::new(ChannelTable::new())),
            relay_addr,
            relay_bind_addr: relay_addr,
            realm,
            max_allocation_duration_secs: None,
            nonce_map: Arc::new(RwLock::new(HashMap::new())),
            auth_disabled: true,
            auth_manager: None,
            short_term: None,
            expired_token_policy: ExpiredTokenPolicy::default(),
            stats_dump_interval_secs: 30,
            stats_dump_skip_if_no_change: true,
            server_name: format!("{}/{}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION")),
            bg_tasks: Arc::new(BackgroundTaskFlags::default()),
        };
        server.start_nonce_cleanup_task();
        server.start_channel_cleanup_task();
        server.start_allocation_cleanup_task();
        server
    }

    pub fn with_limits(
        relay_addr: Ipv4Addr,
        realm: String,
        max_concurrent_allocations: Option<usize>,
        max_allocation_duration_secs: Option<u32>,
        max_bandwidth_bytes_per_sec: Option<usize>,
    ) -> Self {
        let server = TurnServer {
            allocation_table: Arc::new(AllocationTable::with_limits(
                relay_addr,
                realm.clone(),
                max_concurrent_allocations,
                max_allocation_duration_secs,
                max_bandwidth_bytes_per_sec,
            )),
            channel_table: Arc::new(TokioRwLock::new(ChannelTable::with_lifetime(
                channel_binding_lifetime(max_allocation_duration_secs),
            ))),
            relay_addr,
            relay_bind_addr: relay_addr,
            realm,
            max_allocation_duration_secs,
            nonce_map: Arc::new(RwLock::new(HashMap::new())),
            auth_disabled: false,
            auth_manager: None,
            short_term: None,
            expired_token_policy: ExpiredTokenPolicy::default(),
            stats_dump_interval_secs: 30,
            stats_dump_skip_if_no_change: true,
            server_name: format!("{}/{}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION")),
            bg_tasks: Arc::new(BackgroundTaskFlags::default()),
        };
        server.start_nonce_cleanup_task();
        server.start_channel_cleanup_task();
        server.start_allocation_cleanup_task();
        server
    }

    /// Set the auth manager for TURN password lookup and ACL checks.
    pub fn set_auth_manager(&mut self, auth_manager: Arc<AuthManager>) {
        self.auth_manager = Some(auth_manager);
    }

    /// Configure the minimum allocation lifetime before starting listeners.
    pub async fn set_min_allocation_duration_secs(&self, minimum: Option<u32>) -> Result<(), &'static str> {
        if minimum.zip(self.max_allocation_duration_secs).is_some_and(|(min, max)| min > max) {
            return Err("min_allocation_duration_secs must not exceed max_allocation_duration_secs");
        }
        self.allocation_table.set_min_allocation_duration_secs(minimum);
        self.channel_table.write().await.set_lifetime_floor(
            std::time::Duration::from_secs(minimum.unwrap_or(0) as u64),
        );
        Ok(())
    }

    /// Attach the metrics collector to the allocation table (recorded at
    /// allocation/channel lifecycle points and per handled request).
    pub fn set_metrics(&mut self, metrics: Option<crate::metrics::Metrics>) {
        self.allocation_table.set_metrics(metrics);
    }

    /// Resolve the credential for a username: static user password first,
    /// then an ephemeral REST API credential derived from the shared secret.
    /// There is no global-password fallback.
    fn resolve_credential(&self, username: &str) -> Option<Credential> {
        if let Some(ref am) = self.auth_manager {
            if am.uses_secret_credentials() {
                return am.get_user_password(username).map(Credential::Static);
            }
            if let Some(password) = am.get_user_password(username) {
                return Some(Credential::Static(password));
            }
        }
        if let Some(ref stm) = self.short_term {
            if let Some((expires_at, _user_id)) = stm.parse_username(username) {
                return Some(Credential::Ephemeral {
                    password: stm.compute_password(username),
                    expires_at,
                });
            }
        }
        None
    }

    /// Look up the password for a given username (static user or ephemeral
    /// HMAC derivation). Used for signing success responses.
    fn get_password_for_user(&self, username: &str) -> Option<String> {
        self.resolve_credential(username)
            .map(|cred| cred.password().to_string())
    }

    pub fn stats(&self) -> ServerStatsSnapshot {
        self.allocation_table.stats().snapshot()
    }

    /// Snapshot the nonces issued for long-term credential auth. Only fresh
    /// nonces are exported; the rest would be rejected on restore anyway.
    pub fn export_nonces(&self) -> Vec<crate::persist::PersistedNonce> {
        let now_epoch = crate::persist::epoch_secs_now();
        self.nonce_map
            .read()
            .iter()
            .filter_map(|(nonce, entry)| {
                // NONCE_EXPIRY_SECONDS is an age limit, not a timestamp.
                let age_secs = entry.created_at.elapsed().as_secs();
                if age_secs >= NONCE_EXPIRY_SECONDS {
                    return None;
                }
                Some(crate::persist::PersistedNonce {
                    nonce: nonce.clone(),
                    created_at_epoch: now_epoch.saturating_sub(age_secs),
                })
            })
            .collect()
    }

    /// Re-insert persisted nonces, dropping entries that expired while the
    /// server was down. Returns how many were restored. Clients whose nonce
    /// was dropped get a transparent `438 Stale Nonce` retry, so a partial
    /// restore is harmless.
    pub fn restore_nonces(&self, nonces: Vec<crate::persist::PersistedNonce>) -> usize {
        let now_epoch = crate::persist::epoch_secs_now();
        let mut map = self.nonce_map.write();
        let mut restored = 0;
        for saved in nonces {
            let age = now_epoch.saturating_sub(saved.created_at_epoch);
            if age >= NONCE_EXPIRY_SECONDS {
                continue;
            }
            map.insert(
                saved.nonce,
                NonceEntry {
                    created_at: crate::persist::instant_from_epoch(saved.created_at_epoch, now_epoch),
                },
            );
            restored += 1;
        }
        restored
    }

    /// Build a complete persistence snapshot of the current session state.
    pub async fn build_persisted_state(
        &self,
        fingerprint: &str,
    ) -> crate::persist::PersistedState {
        let (allocations, counters) = self.allocation_table.export_persisted();
        let owners: std::collections::HashSet<_> = allocations.iter().map(|a| a.relayed_addr).collect();
        let channels = self.channel_table.read().await.export_bindings().into_iter()
            .filter(|binding| owners.contains(&binding.relayed_addr)).collect();
        crate::persist::PersistedState {
            version: crate::persist::STATE_VERSION,
            saved_at_epoch: crate::persist::epoch_secs_now(),
            config_fingerprint: fingerprint.to_string(),
            allocations,
            channels,
            nonces: self.export_nonces(),
            counters,
        }
    }

    /// Start the periodic checkpoint task (`[persist]`). Writes an atomic
    /// snapshot every `checkpoint_interval_secs`, skipping intervals where
    /// nothing changed. A final unconditional save happens on shutdown in
    /// `main`.
    pub fn start_checkpoint_task(
        &self,
        settings: crate::persist::PersistSettings,
        fingerprint: String,
    ) -> Option<tokio::task::JoinHandle<()>> {
        if !settings.enabled {
            return None;
        }
        if tokio::runtime::Handle::try_current().is_err() {
            return None;
        }
        if !BackgroundTaskFlags::claim(&self.bg_tasks.checkpoint) {
            return None;
        }

        let server = self.clone();
        Some(tokio::spawn(async move {
            let interval =
                tokio::time::Duration::from_secs(settings.checkpoint_interval_secs.max(1));
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // The first tick is immediate; queued/in-progress restoration
            // must remain intact before any replacement snapshot is saved.
            let mut last_saved: Option<String> = None;

            loop {
                ticker.tick().await;
                if server.allocation_table.has_pending_restore() {
                    continue;
                }
                let state = server.build_persisted_state(&fingerprint).await;
                // `saved_at_epoch` differs every tick; compare without it so
                // an idle server neither rewrites the file nor logs.
                let key = match state.comparison_key() {
                    Ok(k) => k,
                    Err(e) => {
                        tracing::warn!("persist: checkpoint serialization failed: {}", e);
                        continue;
                    }
                };
                if last_saved.as_deref() == Some(key.as_str()) {
                    continue;
                }
                match crate::persist::save_state(&settings.path, &state) {
                    Ok(()) => {
                        last_saved = Some(key);
                        info!(
                            allocations = state.allocations.len(),
                            channels = state.channels.len(),
                            nonces = state.nonces.len(),
                            path = %settings.path.display(),
                            "persist: checkpoint saved"
                        );
                    }
                    Err(e) => {
                        tracing::warn!(
                            path = %settings.path.display(),
                            error = %e,
                            "persist: checkpoint save failed"
                        );
                    }
                }
            }
        }))
    }

    /// Start a background task to periodically dump statistics
    pub fn start_stats_dump_task(&self, interval_secs: u64, skip_if_no_change: bool) {
        if interval_secs == 0 {
            return;
        }

        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }

        if !BackgroundTaskFlags::claim(&self.bg_tasks.stats_dump) {
            return;
        }

        let stats = self.allocation_table.stats();

        tokio::spawn(async move {
            let mut interval =
                tokio::time::interval(tokio::time::Duration::from_secs(interval_secs));
            let mut prev_bytes = 0u64;
            let mut prev_messages = 0u64;
            let mut prev_active = 0u64;
            let mut prev_total = 0u64;

            loop {
                interval.tick().await;

                let current_bytes = stats
                    .total_bytes_relayed
                    .load(std::sync::atomic::Ordering::Relaxed);
                let current_messages = stats
                    .total_messages
                    .load(std::sync::atomic::Ordering::Relaxed);
                let active = stats
                    .active_allocations
                    .load(std::sync::atomic::Ordering::Relaxed) as u64;
                let total = stats
                    .total_allocations
                    .load(std::sync::atomic::Ordering::Relaxed) as u64;
                let current_stats = stats.snapshot();

                let has_change = if skip_if_no_change {
                    current_bytes != prev_bytes
                        || current_messages != prev_messages
                        || active != prev_active
                        || total != prev_total
                } else {
                    true
                };

                if has_change {
                    let bytes_delta = current_bytes.saturating_sub(prev_bytes);
                    let messages_delta = current_messages.saturating_sub(prev_messages);

                    // Format bytes
                    let (bytes_str, bytes_rate_str) =
                        format_bytes_and_rate(current_bytes, bytes_delta, interval_secs);
                    let (msg_str, msg_rate_str) =
                        format_messages_and_rate(current_messages, messages_delta, interval_secs);

                    tracing::info!(
                        "[STATS] Active: {} | Total: {} | Bytes: {} (+{}/s) | Messages: {} (+{}/s) | QueueFullDrops: {} | ClosedDrops: {} | WorkerPanics: {}",
                        active,
                        total,
                        bytes_str,
                        bytes_rate_str,
                        msg_str,
                        msg_rate_str,
                        current_stats.total_queue_drops,
                        current_stats.total_worker_closed_drops,
                        current_stats.worker_panics
                    );
                }

                prev_bytes = current_bytes;
                prev_messages = current_messages;
                prev_active = active;
                prev_total = total;
            }
        });
    }

    /// Start the relay pacing reporter.
    ///
    /// Every 10 s this prints:
    /// * one `[PACE]` summary line (info) — aggregate rate, worst gaps and how
    ///   many connections stalled *together* (global stall) vs alone;
    /// * up to 10 `[PACE]` per-connection anomaly lines (debug) — the
    ///   connections whose traffic is bursty rather than even;
    /// * up to 10 `[PACE-STALL]` event lines (warn) — connections whose worst
    ///   gap exceeded 300 ms in this interval, with their last 1.6 s of 100 ms
    ///   packet buckets (e.g. `0,0,0,0,38` = a hole followed by a catch-up).
    ///
    /// Detail lines are rate-limited and capped, so a global stall affecting
    /// every connection still produces a bounded number of lines.
    pub fn start_pacing_report_task(&self) {
        const INTERVAL_SECS: u64 = 10;

        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        if !BackgroundTaskFlags::claim(&self.bg_tasks.pacing_report) {
            return;
        }

        let table = self.allocation_table.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(tokio::time::Duration::from_secs(INTERVAL_SECS));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                let now_ms = crate::pacing::monotonic_ms();
                log_pacing_report(&table.pacing_snapshot(now_ms), now_ms);
            }
        });
    }

    /// Start the background task to clean up expired allocations
    pub fn start_allocation_cleanup_task(&self) {
        let allocation_table = self.allocation_table.clone();
        let channel_table = self.channel_table.clone();
        const CLEANUP_INTERVAL_SECONDS: u64 = 30;

        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }

        if !BackgroundTaskFlags::claim(&self.bg_tasks.allocation_cleanup) {
            return;
        }

        tokio::spawn(async move {
            let mut interval =
                tokio::time::interval(tokio::time::Duration::from_secs(CLEANUP_INTERVAL_SECONDS));
            loop {
                interval.tick().await;
                let ch_table = channel_table.read().await;
                let removed_count = allocation_table.cleanup_expired(Some(&*ch_table));
                drop(ch_table);
                if removed_count > 0 {
                    let (active_count, total_allocations) = allocation_table.port_stats();
                    tracing::info!(
                        active_count,
                        total_allocations,
                        removed_count,
                        "Cleaned up expired allocations"
                    );
                }
            }
        });
    }

    /// Start a background task to clean up expired nonces
    pub fn start_nonce_cleanup_task(&self) {
        let nonce_map = self.nonce_map.clone();
        const CLEANUP_INTERVAL_SECONDS: u64 = 30;

        // Check if we're running in a Tokio runtime context
        if tokio::runtime::Handle::try_current().is_err() {
            // Not in a runtime context, skip spawning (will be called again from run methods)
            return;
        }

        if !BackgroundTaskFlags::claim(&self.bg_tasks.nonce_cleanup) {
            return;
        }

        tokio::spawn(async move {
            let mut interval =
                tokio::time::interval(tokio::time::Duration::from_secs(CLEANUP_INTERVAL_SECONDS));
            loop {
                interval.tick().await;

                let now = std::time::Instant::now();
                let mut nonce_map = nonce_map.write();
                let initial_count = nonce_map.len();
                nonce_map.retain(|_, entry| {
                    now.duration_since(entry.created_at).as_secs() < NONCE_EXPIRY_SECONDS
                });
                let removed_count = initial_count.saturating_sub(nonce_map.len());
                drop(nonce_map);

                if removed_count > 0 {
                    tracing::info!("Cleaned up {} expired nonces", removed_count);
                }
            }
        });
    }

    /// Start a background task to clean up expired channel bindings
    pub fn start_channel_cleanup_task(&self) {
        let channel_table = self.channel_table.clone();
        let allocation_table = self.allocation_table.clone();
        const CLEANUP_INTERVAL_SECONDS: u64 = 60; // Check every minute

        // Check if we're running in a Tokio runtime context
        if tokio::runtime::Handle::try_current().is_err() {
            // Not in a runtime context, skip spawning (will be called again from run methods)
            return;
        }

        if !BackgroundTaskFlags::claim(&self.bg_tasks.channel_cleanup) {
            return;
        }

        tokio::spawn(async move {
            let mut interval =
                tokio::time::interval(tokio::time::Duration::from_secs(CLEANUP_INTERVAL_SECONDS));
            loop {
                interval.tick().await;

                let channel_table = channel_table.read().await;
                let removed_count = channel_table.cleanup_expired();
                drop(channel_table);

                if removed_count > 0 {
                    if let Some(metrics) = allocation_table.metrics() {
                        metrics.record_channels_unbound(removed_count);
                    }
                    tracing::info!("Cleaned up {} expired channel bindings", removed_count);
                }
            }
        });
    }

    /// Idle-read timeout for TURN-over-TCP connections. coturn's
    /// TCP_IDLE_TIMEOUT default (900 s): a live client refreshes its 600 s
    /// allocation on this connection well inside the window, so a read that
    /// idles out this long means a dead or hostile peer holding a socket.
    const TCP_IDLE_READ_TIMEOUT: core::time::Duration = core::time::Duration::from_secs(900);

    pub async fn run_tcp(
        &self,
        addr: SocketAddr,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let listener = TcpListener::bind(addr).await?;
        info!("TURN TCP server listening on {}", addr);
        loop {
            let (socket, peer_addr) = listener.accept().await?;
            debug!(%peer_addr, "TCP client connected");
            let server = self.clone();
            tokio::spawn(async move {
                let (mut tcp_reader, tcp_writer) = tokio::io::split(socket);
                // Bounded channel: both STUN responses AND peer→client relay
                // data flow through this channel to a single TCP writer task.
                // Sized for real WebRTC loads: audio+video over TCP TURN can
                // burst several hundred frames/sec, so 4096 (~6 MB of MTU-sized
                // frames per connection) absorbs multi-second TCP stalls while
                // still bounding memory from a malicious/slow client.
                const TCP_CLIENT_QUEUE_SIZE: usize = 4096;
                let (tcp_tx, mut tcp_rx) =
                    tokio::sync::mpsc::channel::<Vec<u8>>(TCP_CLIENT_QUEUE_SIZE);

                // Writer task: drain the channel into the TCP socket
                let wr = tokio::spawn(async move {
                    let mut w = tcp_writer;
                    while let Some(data) = tcp_rx.recv().await {
                        if w.write_all(&data).await.is_err() {
                            break;
                        }
                    }
                });

                // Lazy read buffer: starts small and grows to the peak demand
                // (BytesMut keeps capacity across frames). An upfront 64 KiB
                // per connection made idle-connection floods a cheap memory
                // amplification vector (64 KiB × N sockets before a single
                // byte of TURN traffic).
                let mut buf = BytesMut::with_capacity(2048);
                loop {
                    buf.reserve(1024);
                    // coturn's TCP_IDLE_TIMEOUT default: reap connections that
                    // stop sending. A live client refreshes its allocation
                    // (lifetime 600 s) well inside this window; a silent one
                    // is dead or hostile and only holds a socket + buffer.
                    let read = tokio::time::timeout(Self::TCP_IDLE_READ_TIMEOUT, tcp_reader.read_buf(&mut buf)).await;
                    match read {
                        Err(_elapsed) => {
                            info!(%peer_addr, "TCP client idle for {:?}, closing", Self::TCP_IDLE_READ_TIMEOUT);
                            break;
                        }
                        Ok(Ok(0)) => break,
                        Ok(Ok(n)) => {
                            trace!(n, %peer_addr, "TCP bytes read");
                            loop {
                                // RFC 5389 §7.2.2 / RFC 5766 §11.2: STUN over
                                // TCP is self-delimiting — no framing prefix.
                                // Demux by the first byte: types < 0x4000 are
                                // STUN (20-byte header carries the length),
                                // 0x4000-0x7FFF are ChannelData (4-byte header
                                // + payload padded to a 4-byte boundary).
                                if buf.len() < 4 {
                                    break;
                                }
                                let first = (buf[0] as u16) << 8 | buf[1] as u16;
                                let is_stun = first < 0x4000;
                                let total;
                                if is_stun {
                                    if buf.len() < 20 {
                                        break;
                                    }
                                    let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
                                    total = 20 + msg_len;
                                } else {
                                    let declared = u16::from_be_bytes([buf[2], buf[3]]) as usize;
                                    // RFC 8656 §12.5: over TCP the ChannelData
                                    // message is padded to a 4-byte boundary and
                                    // the padding is NOT counted in the length
                                    // field. Treat the padding as part of the
                                    // frame: a read chunk that ends between the
                                    // payload and its padding must not leak the
                                    // pad bytes into the demux as a "STUN"
                                    // header (first two bytes 00 00), which
                                    // desyncs the whole stream.
                                    total = 4 + declared + (4 - (declared % 4)) % 4;
                                }
                                if buf.len() < total {
                                    break;
                                }

                                let msg_bytes = buf.split_to(total).freeze();
                                let msg_data = msg_bytes.slice(..);

                                if let Some(response) =
                                    handle_tcp_message(&msg_data, &server, peer_addr).await
                                {
                                    let rlen = response.len();
                                    if rlen > 65535 {
                                        error!(
                                            "TCP response too large ({} B) from {}",
                                            rlen, peer_addr
                                        );
                                        break;
                                    }
                                    // Standard clients read responses
                                    // self-delimited (no framing prefix).
                                    match tcp_tx.try_send(response.to_vec()) {
                                        Ok(()) => {}
                                        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                                            warn!(
                                                %peer_addr,
                                                "TCP client queue full, dropping response frame"
                                            );
                                        }
                                        Err(_) => break,
                                    }
                                }

                                // Wire relay task's peer→client data through TCP
                                if let Some(relayed) = server
                                    .allocation_table
                                    .find_allocation_by_client(&peer_addr)
                                {
                                    if let Some(alloc) =
                                        server.allocation_table.get_allocation(&relayed)
                                    {
                                        if let Some(ref relay) = alloc.read().relay {
                                            let _ = relay.tx.try_send(
                                                crate::allocation::AllocationMessage::SetClientTx {
                                                    tx: tcp_tx.clone(),
                                                },
                                            );
                                        }
                                    }
                                }
                            }
                        }
                        Ok(Err(e)) => {
                            error!("TCP read error from {}: {}", peer_addr, e);
                            break;
                        }
                    }
                }
                wr.abort();
            });
        }
    }

    /// Restore after every configured UDP listener has been bound.
    pub async fn restore_udp_sessions(
        &self,
        sockets: &[Arc<UdpSocket>],
    ) -> Result<crate::allocation::RestoreSummary, std::io::Error> {
        let mut listeners = HashMap::new();
        for socket in sockets {
            listeners.insert(socket.local_addr()?, socket.clone());
        }
        let channels = self.channel_table.read().await.clone();
        let summary = self.allocation_table.restore_pending_with_sockets(&channels, &listeners).await;
        if summary.restored + summary.skipped_expired + summary.failed
            + summary.channels_restored + summary.channels_skipped_orphaned > 0 {
            info!(restored = summary.restored, skipped_expired = summary.skipped_expired,
                failed = summary.failed, channels_restored = summary.channels_restored,
                channels_skipped_orphaned = summary.channels_skipped_orphaned,
                "persist: session restore complete");
        }
        Ok(summary)
    }

    pub async fn run_udp(
        &self,
        addr: SocketAddr,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let socket = Arc::new(UdpSocket::bind(addr).await?);
        self.restore_udp_sessions(&[socket.clone()]).await?;
        self.run_udp_with_socket(socket).await
    }

    /// Start receiving on an already-bound listener after coordinated restore.
    pub async fn run_udp_with_socket(
        &self,
        socket: Arc<UdpSocket>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.start_nonce_cleanup_task();
        self.start_channel_cleanup_task();
        self.start_allocation_cleanup_task();
        self.start_stats_dump_task(self.stats_dump_interval_secs, self.stats_dump_skip_if_no_change);
        self.start_pacing_report_task();
        info!("TURN UDP server listening on {}", socket.local_addr()?);
        self.allocation_table.set_main_socket(socket.clone());

        // Optimized worker pool with stable per-client message distribution.
        //
        // TURN requests like CreatePermission and Send Indication are order-sensitive.
        // If packets from the same client are handled by different workers, Send may run
        // before CreatePermission is applied and get dropped spuriously.
        //
        // We therefore hash client_addr to pick a worker so packets from one client are
        // processed by the same worker in receive order.
        let num_workers = num_cpus::get().max(4);
        info!("Starting {} UDP worker tasks", num_workers);

        // Create mpsc channels for each worker instead of broadcast
        let mut senders: Vec<tokio::sync::mpsc::Sender<(Bytes, SocketAddr)>> =
            Vec::with_capacity(num_workers);

        // Per-worker queue size. Large enough to absorb bursts (ICE consent,
        // reconnect storms, client retransmit storms after a packet loss
        // episode) without dropping; overflow is still logged (rate-limited)
        // and counted in ServerStats::total_queue_drops.
        const WORKER_QUEUE_SIZE: usize = 16384;

        // Spawn worker tasks - each with its own channel
        for worker_idx in 0..num_workers {
            let server = self.clone();
            let socket = socket.clone();
            let stats_w = self.allocation_table.stats();
            let (tx, mut rx) = tokio::sync::mpsc::channel::<(Bytes, SocketAddr)>(WORKER_QUEUE_SIZE);
            senders.push(tx);

            tokio::spawn(async move {
                // Each worker processes only messages sent to its channel.
                //
                // The handler is panic-isolated (catch_unwind): a malformed
                // packet used to kill this task, after which the dispatch
                // channel stayed closed and *every* client hashed to this
                // bucket was silently dropped for as long as the process ran
                // (field: 2026-12-08, forged ChannelData → 24 h of "queue
                // full" that was really a closed channel). A panic now costs
                // exactly the one offending packet.
                while let Some((data, peer_addr)) = rx.recv().await {
                    tracing::trace!(worker = worker_idx, len = data.len(), "worker: packet dequeued");
                    let handled = std::panic::AssertUnwindSafe(handle_udp_message(
                        &socket,
                        data.clone(),
                        peer_addr,
                        &server,
                    ))
                    .catch_unwind()
                    .await;
                    tracing::trace!(worker = worker_idx, "worker: packet handled");
                    match handled {
                        Ok(Some(response)) => {
                            if let Err(e) = socket.send_to(&response, &peer_addr).await {
                                error!("UDP send error: {}", e);
                            }
                        }
                        Ok(None) => {}
                        Err(_panic) => {
                            stats_w.worker_panics.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            error!(
                                worker = worker_idx,
                                %peer_addr,
                                "worker: per-packet handler panicked — packet dropped, worker survived"
                            );
                        }
                    }
                }
            });
        }

        // Main loop - receives datagrams and distributes by stable client hash
        let socket_clone = socket.clone();
        let stats = self.allocation_table.stats();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            let last_drop_log: Vec<parking_lot::Mutex<Option<std::time::Instant>>> =
                (0..num_workers).map(|_| parking_lot::Mutex::new(None)).collect();

            loop {
                let (len, peer_addr) = match socket_clone.recv_from(&mut buf).await {
                    Ok(x) => x,
                    Err(e) => {
                        error!("UDP recv error: {}", e);
                        continue;
                    }
                };

                let worker_idx = {
                    let mut hasher = std::collections::hash_map::DefaultHasher::new();
                    peer_addr.hash(&mut hasher);
                    (hasher.finish() as usize) % num_workers
                };

                // Stable distribution by client address: preserves per-client ordering.
                let err = match senders[worker_idx].try_reserve() {
                    Ok(slot) => {
                        slot.send((Bytes::copy_from_slice(&buf[..len]), peer_addr));
                        continue;
                    }
                    Err(err) => err,
                };
                // Rate-limited: at storm rates an error-per-drop log line
                // itself steals the worker's CPU and deepens the stall.
                // First drop per second per worker logs; the rest only
                // bump the counter (visible in the stats dump).
                //
                // Closed and Full are different failures with different
                // remedies and must not share a counter: Full = traffic
                // exceeds drain rate (scale workers), Closed = the worker
                // task has died (grep for panics; pre-0.5.5 this used to
                // masquerade as endless "queue full" at trivial traffic).
                let closed = matches!(err, tokio::sync::mpsc::error::TrySendError::Closed(_));
                let now = std::time::Instant::now();
                let mut last = last_drop_log[worker_idx].lock();
                if last.map(|t| now.duration_since(t).as_secs() >= 1).unwrap_or(true) {
                    *last = Some(now);
                    if closed {
                        error!(
                            "Worker {} task is DEAD (channel closed) — every packet for its clients is now dropped until restart. Check for worker panics above.",
                            worker_idx
                        );
                    } else {
                        error!("Worker {} queue full, dropping messages (count in stats.total_queue_drops)", worker_idx);
                    }
                }
                if closed {
                    stats
                        .total_worker_closed_drops
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                } else {
                    stats
                        .total_queue_drops
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
        });

        Ok(())
    }
}

async fn handle_tcp_message(
    data: &Bytes,
    server: &TurnServer,
    peer_addr: SocketAddr,
) -> Option<Bytes> {
    // Handle ChannelData (RFC 5766 §11.4)
    if data.len() >= 4 {
        let channel_num = (data[0] as u16) << 8 | (data[1] as u16);
        if (0x4000..=0x7FFF).contains(&channel_num) {
            let declared_len = u16::from_be_bytes([data[2], data[3]]) as usize;
            // RFC 8656 §12.5: the length field excludes the 1-3 padding bytes
            // that frame the message to a 4-byte boundary on stream
            // transports. The demux guarantees the whole padded frame is
            // here, so declared_len wins and trailing padding is ignored —
            // mirroring the UDP path's tolerance.
            if 4 + declared_len > data.len() {
                warn!(
                    "TCP ChannelData length mismatch from {}: declared={} actual={}",
                    peer_addr,
                    declared_len,
                    data.len().saturating_sub(4)
                );
                return None;
            }
            let payload = data.slice(4..4 + declared_len);

            // Resolve the bound peer for this channel, then route through
            // send_to_peer so TCP channel traffic takes the same-server
            // internal-delivery short-circuit and the permission check
            // (ChannelBind installs the permission) like the UDP path.
            // An unbound channel is silently dropped per RFC 5766 §11.
            let allocation = server.allocation_table.get_allocation_by_client(&peer_addr);
            let relayed_addr = allocation.as_ref().map(|alloc| alloc.read().relayed_addr);
            // Clone the Arc-backed table and drop the Tokio read guard before
            // the relay await: the lookup below is the media hot path and must
            // not pin a guard across an await point.
            let table = server.channel_table.read().await.clone();
            let channel_peer = if let Some(relayed_addr) = relayed_addr {
                table
                    .get_by_channel_touching(relayed_addr, channel_num)
                    .map(|binding| binding.peer_addr)
            } else {
                None
            };

            match channel_peer {
                Some(peer) => {
                    // Keep the binding alive: client traffic on a bound channel
                    // refreshes its activity timestamp (same behavior as coturn).
                    // The touch already happened in `get_by_channel_touching`.
                    if server
                        .allocation_table
                        .send_to_peer(&peer_addr, peer, &payload)
                        .await
                        .is_none()
                    {
                        debug!(
                            %peer,
                            channel = channel_num,
                            "TCP ChannelData relay dropped (permission or send failure)"
                        );
                    }
                }
                None => {
                    debug!(
                        %peer_addr,
                        channel = channel_num,
                        "TCP ChannelData dropped: no channel binding for this allocation"
                    );
                }
            }
            return None;
        }
    }

    let start = std::time::Instant::now();
    if let Some(msg) = Message::parse(&data[..]) {
        let response = process_message(msg, server, peer_addr, None).await;
        record_request_metrics(server, &response, start);
        if let Some(r) = response {
            return Some(r);
        }
    }
    None
}

async fn handle_udp_message(
    socket: &Arc<UdpSocket>,
    data: Bytes,
    peer_addr: SocketAddr,
    server: &TurnServer,
) -> Option<Bytes> {
    if data.len() < 4 {
        return None;
    }
    let channel_num = (data[0] as u16) << 8 | (data[1] as u16);
    if (0x4000..=0x7FFF).contains(&channel_num) {
        let declared_len = u16::from_be_bytes([data[2], data[3]]) as usize;
        // RFC 5766 §11.4: UDP ChannelData MAY be padded to a 4-byte boundary;
        // the 1-3 padding bytes are NOT included in the length field. pion and
        // coturn clients pad, so accept trailing padding instead of strict
        // equality (which drops every padded message).
        let Some(payload) = udp_channeldata_payload(&data, declared_len, peer_addr) else {
            return None;
        };

        // Resolve the bound peer for this channel, then route through
        // send_to_peer so UDP channel traffic takes the same-server
        // internal-delivery short-circuit and the permission check (ChannelBind
        // installs the permission). An unbound channel is silently dropped per
        // RFC 5766 §11 — logged with the channel number for field diagnosis.
        let allocation = server.allocation_table.get_allocation_by_client(&peer_addr);
        let relayed_addr = allocation.as_ref().map(|alloc| alloc.read().relayed_addr);
        // Clone the Arc-backed table and drop the Tokio read guard before the
        // relay await (see handle_allocate): the lookup is the media hot path.
        let table = server.channel_table.read().await.clone();
        let channel_peer = if let Some(relayed_addr) = relayed_addr {
            table
                .get_by_channel_touching(relayed_addr, channel_num)
                .map(|binding| binding.peer_addr)
        } else {
            None
        };

        match channel_peer {
            Some(peer) => {
                // Keep the binding alive: client traffic on a bound channel
                // refreshes its activity timestamp (same behavior as coturn).
                // The touch already happened in `get_by_channel_touching`.
                if server
                    .allocation_table
                    .send_to_peer(&peer_addr, peer, &payload)
                    .await
                    .is_none()
                {
                    debug!(
                        %peer,
                        channel = channel_num,
                        "UDP ChannelData relay dropped (permission or send failure)"
                    );
                }
            }
            None => {
                debug!(
                    %peer_addr,
                    channel = channel_num,
                    has_alloc = relayed_addr.is_some(),
                    "UDP ChannelData dropped: no channel binding for this allocation"
                );
            }
        }
        return None;
    }

    // Try to parse as STUN message
    let start = std::time::Instant::now();
    if let Some(msg) = Message::parse(&data[..]) {
        let response = process_message(msg, server, peer_addr, Some(socket.clone())).await;
        record_request_metrics(server, &response, start);
        return response;
    }

    // If parsing fails, check if it might be a TURN message with non-standard header
    // The turn crate may send messages where first 2 bytes are the method
    if data.len() >= 20 {
        let method_bytes = (data[0] as u16) << 8 | (data[1] as u16);
        let len_bytes = (data[2] as u16) << 8 | (data[3] as u16);
        if len_bytes > 0
            && len_bytes < 1500
            && data[4] == 0x21
            && data[5] == 0x12
            && data[6] == 0xa4
            && data[7] == 0x42
        {
            let mut transaction_id = [0u8; 12];
            transaction_id.copy_from_slice(&data[8..20]);

            let method = match method_bytes {
                0x0001 => crate::message::Method::Binding,
                0x0003 => crate::message::Method::Allocate,
                0x0004 => crate::message::Method::Refresh,
                0x0006 => crate::message::Method::Send,
                0x0007 => crate::message::Method::Data,
                0x0009 => crate::message::Method::ChannelBind,
                _ => return None,
            };

            let header = MessageHeader {
                method,
                event_type: crate::message::EventType::Request,
                message_length: len_bytes,
                magic_cookie: 0x2112A442,
                transaction_id,
            };

            let mut offset = 20;
            let mut attributes = Vec::new();
            let end = 20 + len_bytes as usize;
            while offset < end && offset + 4 <= data.len() {
                let attr_type = (data[offset] as u16) << 8 | (data[offset + 1] as u16);
                let attr_len = (data[offset + 2] as u16) << 8 | (data[offset + 3] as u16);
                if offset + 4 + attr_len as usize <= data.len() {
                    let value =
                        Bytes::copy_from_slice(&data[offset + 4..offset + 4 + attr_len as usize]);
                    attributes.push(Attribute { attr_type, value });
                    let padding = (4 - ((attr_len + 4) % 4)) % 4;
                    offset += 4 + attr_len as usize + padding as usize;
                } else {
                    break;
                }
            }

            let msg = Message { header, attributes };
            let response = process_message(msg, server, peer_addr, Some(socket.clone())).await;
            record_request_metrics(server, &response, start);
            return response;
        }
    }

    None
}

/// Demux a UDP datagram whose first two bytes fall in the ChannelData range
/// (0x4000-0x7FFF) into its framed payload. Returns `None` when the frame is
/// truncated, forged (declared length exceeding the datagram), or padded
/// beyond RFC 5766 §11.4's 3-byte allowance.
///
/// The truncation check must use checked arithmetic: a `saturating_sub` here
/// masks a forged header (declared_len far beyond the datagram saturates to
/// padding=0) and lets the `slice` below panic, which kills the UDP worker
/// task and takes the whole listener down (observed in the field as
/// `range end out of bounds: 18003 <= 242`).
pub fn udp_channeldata_payload(
    data: &Bytes,
    declared_len: usize,
    peer_addr: SocketAddr,
) -> Option<Bytes> {
    let Some(trailing) = data.len().checked_sub(4 + declared_len) else {
        warn!(
            "UDP ChannelData truncated from {}: declared={} actual={}",
            peer_addr,
            declared_len,
            data.len().saturating_sub(4)
        );
        return None;
    };
    if trailing > 3 {
        warn!(
            "UDP ChannelData length mismatch from {}: declared={} actual={}",
            peer_addr,
            declared_len,
            data.len().saturating_sub(4)
        );
        return None;
    }
    Some(data.slice(4..4 + declared_len))
}

/// Record a handled STUN request in the metrics collector (when configured).
/// Called once per request (never per relayed packet), so the cost is bounded.
fn record_request_metrics(
    server: &TurnServer,
    response: &Option<Bytes>,
    start: std::time::Instant,
) {
    if let Some(metrics) = server.allocation_table.metrics() {
        let (success, auth_failed) = match response {
            Some(r) => {
                // Classify by STUN response type: class 2 = Success, class 3 = Error.
                let msg_type = if r.len() >= 2 {
                    u16::from_be_bytes([r[0], r[1]])
                } else {
                    0
                };
                let class = ((msg_type & 0x0100) >> 7) | ((msg_type & 0x0010) >> 4);
                (class == 2, is_error_401(r))
            }
            None => (false, false),
        };
        metrics.record_request(success, start.elapsed(), auth_failed);
    }
}

/// True when `response` is a STUN error response carrying ERROR-CODE 401.
fn is_error_401(response: &[u8]) -> bool {
    if response.len() < 20 {
        return false;
    }
    let msg_type = u16::from_be_bytes([response[0], response[1]]);
    let class = ((msg_type & 0x0100) >> 7) | ((msg_type & 0x0010) >> 4);
    if class != 3 {
        return false;
    }
    let msg_len = u16::from_be_bytes([response[2], response[3]]) as usize;
    let end = (20 + msg_len).min(response.len());
    let mut off = 20usize;
    while off + 4 <= end {
        let a_type = u16::from_be_bytes([response[off], response[off + 1]]);
        let a_len = u16::from_be_bytes([response[off + 2], response[off + 3]]) as usize;
        if a_type == 0x0009 && off + 4 + a_len <= response.len() {
            let val = &response[off + 4..off + 4 + a_len];
            if val.len() >= 4 {
                let code = (val[2] as u16) * 100 + val[3] as u16;
                return code == 401;
            }
            return false;
        }
        off += 4 + a_len + ((4 - (a_len % 4)) % 4);
    }
    false
}

async fn process_message(
    msg: Message,
    server: &TurnServer,
    client_addr: SocketAddr,
    recv_socket: Option<Arc<UdpSocket>>,
) -> Option<Bytes> {
    match msg.header.method {
        Method::Binding => handle_binding(msg, client_addr).await,
        Method::Allocate => handle_allocate(msg, server, client_addr, recv_socket).await,
        Method::Refresh => handle_refresh(msg, server, client_addr).await,
        Method::CreatePermission => handle_create_permission(msg, server, client_addr).await,
        Method::ChannelBind => handle_channel_bind(msg, server, client_addr).await,
        Method::Send => handle_send(msg, server, client_addr).await,
        _ => None,
    }
}

async fn handle_binding(msg: Message, client_addr: SocketAddr) -> Option<Bytes> {
    // Use fast path for STUN binding response
    Some(crate::message::create_binding_response_fast(
        msg.header.transaction_id,
        client_addr,
    ))
}

fn generate_nonce() -> String {
    use rand::Rng;
    let mut hash: [u8; 16] = [0; 16];
    rand::rng().fill_bytes(&mut hash);
    hex::encode(hash)
}

fn compute_message_integrity_key(username: &str, realm: &str, password: &str) -> Vec<u8> {
    let key_input = format!("{}:{}:{}", username, realm, password);
    md5::compute(key_input.as_bytes()).to_vec()
}

fn verify_message_integrity(msg: &Message, key: &[u8]) -> bool {
    let integrity_attr = match msg.get_attribute(Attribute::MESSAGE_INTEGRITY) {
        Some(a) => a,
        None => return false,
    };

    // Per RFC 5389 and stun crate implementation:
    // HMAC is computed over: STUN header (with message_length including MI)
    // + all attributes BEFORE MESSAGE-INTEGRITY.
    // The MI attribute bytes themselves are NOT included.
    let mut partial_msg = Message {
        header: msg.header.clone(),
        attributes: Vec::new(),
    };

    for attr in &msg.attributes {
        if attr.attr_type == Attribute::MESSAGE_INTEGRITY {
            break;
        }
        partial_msg.attributes.push(attr.clone());
    }

    // Manually encode with adjusted message_length = attrs_before_MI + 24 (MI size)
    let mut attr_buf = BytesMut::new();
    for attr in &partial_msg.attributes {
        attr.encode(&mut attr_buf);
    }
    let mut header = partial_msg.header.clone();
    header.message_length = (attr_buf.len() + 24) as u16; // include MI: 4 header + 20 value
    header.magic_cookie = 0x2112A442;
    let mut buf = BytesMut::new();
    header.encode(&mut buf);
    buf.extend_from_slice(&attr_buf.freeze());

    if integrity_attr.value.len() < 20 {
        debug!(
            "MESSAGE-INTEGRITY value too short ({} bytes)",
            integrity_attr.value.len()
        );
        return false;
    }

    let mut mac = HmacSha1::new_from_slice(key).ok().unwrap();
    mac.update(&buf);
    let computed = mac.finalize().into_bytes();
    computed[..20] == integrity_attr.value[..20]
}

fn add_response_message_integrity(response: &mut Message, key: &[u8]) {
    let mut attr_buf = BytesMut::new();
    for attr in &response.attributes {
        attr.encode(&mut attr_buf);
    }

    // MESSAGE-INTEGRITY is 24 bytes total on wire (type+len+20-byte HMAC value).
    let mut header = response.header.clone();
    header.message_length = (attr_buf.len() + 24) as u16;
    header.magic_cookie = 0x2112A442;

    let mut buf = BytesMut::new();
    header.encode(&mut buf);
    buf.extend_from_slice(&attr_buf.freeze());

    let mut mac = HmacSha1::new_from_slice(key).ok().unwrap();
    mac.update(&buf);
    let computed = mac.finalize().into_bytes();

    response.attributes.push(Attribute {
        attr_type: Attribute::MESSAGE_INTEGRITY,
        value: Bytes::copy_from_slice(&computed[..20]),
    });
}

/// Verify TURN long-term credential auth (nonce + username + MESSAGE-INTEGRITY).
/// Returns Ok(AuthInfo) on success, or an error response on failure.
///
/// Stale/unknown/expired nonces yield 438 (Stale Nonce) per RFC 5389 §10.2.3
/// so clients transparently retry with the fresh nonce included in the
/// response; credential problems yield 401.
fn verify_turn_auth(
    msg: &Message,
    server: &TurnServer,
    client_addr: SocketAddr,
) -> Result<AuthInfo, Bytes> {
    if server.auth_disabled {
        // Return username from attribute if present, or empty string
        if let Some(username_attr) = msg.get_attribute(Attribute::USERNAME) {
            return Ok(AuthInfo {
                username: String::from_utf8_lossy(&username_attr.value).to_string(),
                token_expires_at: None,
            });
        }
        return Ok(AuthInfo {
            username: String::new(),
            token_expires_at: None,
        });
    }

    if let Some(ref am) = server.auth_manager {
        let client_ip = client_addr.ip().to_string();
        if !am.check_acl(&client_ip) {
            return Err(create_error_response_bytes(
                msg,
                ErrorCode::Forbidden,
                server,
            ));
        }
    }

    let nonce_attr = msg.get_attribute(Attribute::NONCE);
    let username_attr = msg.get_attribute(Attribute::USERNAME);

    if nonce_attr.is_none() || username_attr.is_none() {
        debug!(
            %client_addr,
            method = ?msg.header.method,
            "Returning 401: missing nonce or username attribute"
        );
        return Err(create_401_response(msg, server, client_addr, None));
    }

    let nonce = String::from_utf8_lossy(&nonce_attr.unwrap().value).to_string();
    let username = String::from_utf8_lossy(&username_attr.unwrap().value).to_string();

    // Validate nonce exists and hasn't expired
    let nonce_map = server.nonce_map.read();
    if !nonce_map.contains_key(&nonce) {
        drop(nonce_map);
        debug!(
            %client_addr,
            method = ?msg.header.method,
            %username,
            %nonce,
            "Returning 438: invalid nonce"
        );
        return Err(create_stale_nonce_response(msg, server, client_addr));
    }
    let nonce_entry = nonce_map.get(&nonce).unwrap();
    let nonce_age = nonce_entry.created_at.elapsed();
    drop(nonce_map);

    // Nonce expires after NONCE_EXPIRY_SECONDS
    if nonce_age.as_secs() > NONCE_EXPIRY_SECONDS {
        debug!(
            %client_addr,
            method = ?msg.header.method,
            %username,
            %nonce,
            nonce_age_secs = nonce_age.as_secs(),
            "Returning 438: nonce expired"
        );
        return Err(create_stale_nonce_response(msg, server, client_addr));
    }

    // Resolve the credential (static user password or ephemeral HMAC).
    let credential = match server.resolve_credential(&username) {
        Some(cred) => cred,
        None => {
            debug!(
                %client_addr,
                method = ?msg.header.method,
                %username,
                "Returning 401: unknown user or credentials expired"
            );
            return Err(create_401_response(
                msg,
                server,
                client_addr,
                Some("Unknown user".to_string()),
            ));
        }
    };

    let token_expires_at = credential.token_expires_at();

    // Apply the expired-token policy:
    // - renew: only Allocate checks expiry (token gates admission)
    // - strict: every request checks expiry (coturn behavior)
    // - cap: only Allocate checks expiry; granted lifetime is clamped by the
    //   handlers to the token's remaining validity
    let enforce_expiry = match server.expired_token_policy {
        ExpiredTokenPolicy::Strict => true,
        ExpiredTokenPolicy::Renew | ExpiredTokenPolicy::Cap => {
            msg.header.method == Method::Allocate
        }
    };
    if enforce_expiry
        && let Some(expires_at) = token_expires_at
        && expires_at < unix_now_secs()
    {
        debug!(
            %client_addr,
            method = ?msg.header.method,
            %username,
            expires_at,
            "Returning 401: ephemeral credentials expired"
        );
        return Err(create_401_response(
            msg,
            server,
            client_addr,
            Some("Credentials expired".to_string()),
        ));
    }

    let key = compute_message_integrity_key(&username, &server.realm, credential.password());

    if !verify_message_integrity(msg, &key) {
        // Interop diagnostics: when a client's authenticated message fails
        // HMAC, dump the re-encoded pre-MI bytes + attribute list so the
        // exact HMAC input can be compared with the client's construction.
        let mut dbg_partial = Message {
            header: msg.header.clone(),
            attributes: Vec::new(),
        };
        for attr in &msg.attributes {
            if attr.attr_type == Attribute::MESSAGE_INTEGRITY {
                break;
            }
            dbg_partial.attributes.push(attr.clone());
        }
        let mut dbg_buf = BytesMut::new();
        dbg_partial.header.encode(&mut dbg_buf);
        let _hdr_len = dbg_buf.len();
        for attr in &dbg_partial.attributes {
            attr.encode(&mut dbg_buf);
        }
        let attr_types: Vec<u16> = msg
            .attributes
            .iter()
            .map(|a| a.attr_type)
            .collect();
        debug!(
            %client_addr,
            wire_len = dbg_buf.len(),
            declared_len = msg.header.message_length,
            ?attr_types,
            hex = %dbg_buf
                .iter()
                .map(|b| format!("{:02x}", b))
                .collect::<Vec<_>>()
                .join(""),
            "401 integrity debug dump"
        );
        debug!(
            %client_addr,
            method = ?msg.header.method,
            %username,
            "Returning 401: message integrity verification failed"
        );
        return Err(create_401_response(
            msg,
            server,
            client_addr,
            Some("Bad integrity".to_string()),
        ));
    }

    // Refresh the nonce's created_at so it stays valid as long as the client
    // keeps authenticating with it (e.g. periodic Refresh requests during a call).
    // Without this, the nonce expires independently after 600 seconds and causes
    // "invalid nonce" errors on Refresh, leading to allocation expiry and silent
    // audio drops in long-running WebRTC calls.
    if let Some(mut map_lock) = server.nonce_map.try_write()
        && let Some(entry) = map_lock.get_mut(&nonce)
    {
        entry.created_at = std::time::Instant::now();
    }

    Ok(AuthInfo {
        username,
        token_expires_at,
    })
}

async fn handle_allocate(
    msg: Message,
    server: &TurnServer,
    client_addr: SocketAddr,
    recv_socket: Option<Arc<UdpSocket>>,
) -> Option<Bytes> {
    // Verify auth
    let auth_info = match verify_turn_auth(&msg, server, client_addr) {
        Ok(info) => info,
        Err(resp) => return Some(resp),
    };
    let username = auth_info.username.as_str();

    let lifetime = get_lifetime(&msg);
    trace!(
        %client_addr,
        %username,
        lifetime,
        "received TURN Allocate request"
    );

    // Clone the (Arc-backed, internally locked) ChannelTable and release the
    // TokioRwLock guard BEFORE awaiting: holding the read guard across the
    // allocation create (which binds a socket) would let a pending ChannelBind
    // write block every ChannelData reader and stall media relay.
    let ch_table = server.channel_table.read().await.clone();

    // Remove any existing allocation for this client before creating a new one.
    // This prevents stale state (channel bindings, permissions) from leaking
    // into the new allocation when the same client rapidly recycles.
    if let Some(old_relayed) = server
        .allocation_table
        .find_allocation_by_client(&client_addr)
    {
        tracing::info!(
            %client_addr,
            old_relayed = %old_relayed,
            "removing existing allocation before creating new one"
        );
        server
            .allocation_table
            .remove_allocation(&old_relayed, Some(&ch_table));
    }
    let client_is_tcp = recv_socket.is_none();
    let allocation = match server
        .allocation_table
        .create_allocation_for_transport(client_addr, Some(lifetime), &ch_table, recv_socket, client_is_tcp)
        .await
    {
        Ok(a) => a,
        Err(err) => {
            let (code, reason) = match &err {
                crate::errors::Error::AllocationQuotaReached => (
                    ErrorCode::AllocationQuotaReached,
                    "server allocation quota reached".to_string(),
                ),
                crate::errors::Error::RelayPortExhausted
                | crate::errors::Error::RelayBindFailed { .. } => {
                    (ErrorCode::InsufficientCapacity, err.to_string())
                }
                _ => (ErrorCode::ServerError, err.to_string()),
            };

            warn!(
                %client_addr,
                %username,
                lifetime,
                error = %err,
                reason = %reason,
                ?code,
                "TURN Allocate request failed"
            );

            return Some(create_error_response_bytes_with_reason(
                &msg, code, &reason, server,
            ));
        }
    };

    let relayed_addr = allocation.read().relayed_addr;
    // Record the owning username so NAT-rebind Refresh requests can be matched
    // back to this allocation when the client's transport address changes.
    allocation.write().username = Some(username.to_string());
    let mut granted_lifetime = server
        .allocation_table
        .effective_allocation_lifetime(Some(lifetime));
    // `cap` policy: clamp the granted lifetime to the token's remaining
    // validity so the allocation cannot outlive the token.
    if server.expired_token_policy == ExpiredTokenPolicy::Cap
        && let Some(expires_at) = auth_info.token_expires_at
    {
        let remaining = expires_at.saturating_sub(unix_now_secs()).max(1) as u32;
        if remaining < granted_lifetime {
            let _ = server
                .allocation_table
                .set_allocation_lifetime_exact(&relayed_addr, remaining);
            granted_lifetime = remaining;
        }
    }
    let magic = 0x2112A442;

    let mut response = Message {
        header: MessageHeader {
            method: msg.header.method,
            event_type: EventType::Success,
            message_length: 0,
            magic_cookie: magic,
            transaction_id: msg.header.transaction_id,
        },
        attributes: Vec::new(),
    };

    response.attributes.push(Attribute {
        attr_type: Attribute::XOR_RELAYED_ADDRESS,
        value: encode_xor_address(relayed_addr, magic, &msg.header.transaction_id),
    });
    response.attributes.push(Attribute {
        attr_type: Attribute::XOR_MAPPED_ADDRESS,
        value: encode_xor_address(client_addr, magic, &msg.header.transaction_id),
    });
    response.attributes.push(Attribute {
        attr_type: Attribute::LIFETIME,
        value: Bytes::from(granted_lifetime.to_be_bytes().to_vec()),
    });
    response.attributes.push(Attribute {
        attr_type: Attribute::REALM,
        value: Bytes::from(server.realm.as_bytes().to_vec()),
    });
    response.attributes.push(Attribute {
        attr_type: Attribute::SOFTWARE,
        value: Bytes::from(server.server_name.as_bytes().to_vec()),
    });

    if !server.auth_disabled {
        if let Some(password) = server.get_password_for_user(username) {
            let key = compute_message_integrity_key(username, &server.realm, &password);
            add_response_message_integrity(&mut response, &key);
        } else {
            warn!(
                %client_addr,
                %username,
                "could not add MESSAGE-INTEGRITY to Allocate success response because user password was unavailable"
            );
        }
    }

    info!(
        %client_addr,
        %username,
        relayed_addr = %relayed_addr,
        requested_lifetime = lifetime,
        granted_lifetime,
        "TURN Allocate request succeeded"
    );

    Some(response.encode())
}

async fn handle_refresh(
    msg: Message,
    server: &TurnServer,
    client_addr: SocketAddr,
) -> Option<Bytes> {
    // Verify auth
    let auth_info = match verify_turn_auth(&msg, server, client_addr) {
        Ok(info) => info,
        Err(resp) => return Some(resp),
    };
    let username = auth_info.username.as_str();

    let lifetime = get_lifetime(&msg);

    // Resolve the target allocation: exact client-address match first. When
    // that fails (client NAT rebind), fall back to the single allocation owned
    // by the authenticated username and atomically move its client address so
    // subsequent lookups and relayed traffic follow the new transport address.
    let relayed_opt: Option<SocketAddr> = match server
        .allocation_table
        .find_allocation_by_client(&client_addr)
    {
        Some(r) => Some(r),
        None => {
            let single = server
                .allocation_table
                .find_single_allocation_by_username(&username);
            match single {
                Some(alloc) => {
                    let relayed = alloc.read().relayed_addr;
                    if let Some(old) = server
                        .allocation_table
                        .move_client_addr(&relayed, client_addr)
                    {
                        tracing::info!(
                            %client_addr,
                            old = %old,
                            relayed = %relayed,
                            "NAT rebind detected on Refresh; client address moved"
                        );
                        // Notify the relay task reliably (bounded wait) so
                        // peer→client traffic follows the client immediately.
                        let tx_opt = alloc.read().relay.as_ref().map(|r| r.tx.clone());
                        if let Some(tx) = tx_opt {
                            let update = crate::allocation::AllocationMessage::UpdateClientAddr {
                                client_addr,
                            };
                            if tokio::time::timeout(
                                std::time::Duration::from_millis(200),
                                tx.send(update),
                            )
                            .await
                            .is_err()
                            {
                                warn!(
                                    %client_addr,
                                    relayed = %relayed,
                                    "relay task did not accept UpdateClientAddr in time"
                                );
                            }
                        }
                    }
                    Some(relayed)
                }
                None => None,
            }
        }
    };

    let mut granted_lifetime: u32 = 0;
    if let Some(relayed) = relayed_opt {
        if lifetime == 0 {
            // Refresh with lifetime=0 means explicit deletion (RFC 5766 §7).
            // Remove immediately instead of waiting for the cleanup task.
            let ch_table = server.channel_table.read().await.clone();
            if let Some(alloc_arc) = server
                .allocation_table
                .remove_allocation(&relayed, Some(&ch_table))
            {
                let a = alloc_arc.read();
                let bytes = a.bytes_forwarded.load(std::sync::atomic::Ordering::Relaxed);
                let messages = a
                    .messages_forwarded
                    .load(std::sync::atomic::Ordering::Relaxed);
                let permission_count = a.permissions.read().len();
                let lived_secs = a.created_at.elapsed().as_secs();
                let refresh_age_secs = a.refreshed_at.elapsed().as_secs();
                tracing::info!(
                    %client_addr,
                    relayed = %relayed,
                    lived_secs,
                    refresh_age_secs,
                    bytes_forwarded = bytes,
                    messages_forwarded = messages,
                    permission_count,
                    "TURN Refresh lifetime=0: allocation removed"
                );
            }
        } else {
            // Compute the lifetime to grant. The `cap` policy clamps the
            // granted lifetime to the token's remaining validity (never 0,
            // which would delete the allocation).
            let mut granted = server
                .allocation_table
                .effective_allocation_lifetime(Some(lifetime));
            if server.expired_token_policy == ExpiredTokenPolicy::Cap
                && let Some(expires_at) = auth_info.token_expires_at
            {
                let remaining = expires_at.saturating_sub(unix_now_secs()).max(1) as u32;
                granted = granted.min(remaining);
            }
            if server
                .allocation_table
                .set_allocation_lifetime_exact(&relayed, granted)
                .is_err()
            {
                return Some(create_error_response_bytes(
                    &msg,
                    ErrorCode::AllocationMismatch,
                    server,
                ));
            }
            // Update client address in the relay task (handles NAT rebind)
            if let Some(alloc) = server.allocation_table.get_allocation(&relayed) {
                if let Some(ref relay) = alloc.read().relay {
                    let _ =
                        relay
                            .tx
                            .try_send(crate::allocation::AllocationMessage::UpdateClientAddr {
                                client_addr,
                            });
                }
            }
            tracing::info!(
                %client_addr,
                relayed = %relayed,
                requested_lifetime = lifetime,
                granted_lifetime = granted,
                "TURN Refresh succeeded"
            );
            granted_lifetime = granted;
        }
        // Return Refresh Success with LIFETIME (0 when the allocation was deleted)
        let mut response = crate::message::create_success_response(&msg.header);
        response.attributes.push(Attribute {
            attr_type: Attribute::LIFETIME,
            value: Bytes::from(granted_lifetime.to_be_bytes().to_vec()),
        });
        if !server.auth_disabled {
            if let Some(password) = server.get_password_for_user(username) {
                let key = compute_message_integrity_key(username, &server.realm, &password);
                add_response_message_integrity(&mut response, &key);
            }
        }
        return Some(response.encode());
    }
    Some(create_error_response_bytes(
        &msg,
        ErrorCode::AllocationMismatch,
        server,
    ))
}

/// Handle CreatePermission (RFC 5766 Section 9).
/// Creates a permission for the client to send data to peers via the relay.
async fn handle_create_permission(
    msg: Message,
    server: &TurnServer,
    client_addr: SocketAddr,
) -> Option<Bytes> {
    // Verify auth
    let username = match verify_turn_auth(&msg, server, client_addr) {
        Ok(info) => info.username,
        Err(resp) => return Some(resp),
    };

    // Client must have an active allocation
    let relayed_addr = match server
        .allocation_table
        .find_allocation_by_client(&client_addr)
    {
        Some(addr) => addr,
        None => {
            debug!(
                %client_addr,
                "CreatePermission rejected because client has no active allocation"
            );
            return Some(create_error_response_bytes(
                &msg,
                ErrorCode::AllocationMismatch,
                server,
            ));
        }
    };

    // Parse XOR-PEER-ADDRESS attributes and add permissions
    let mut peers = Vec::new();
    for attr in &msg.attributes {
        if attr.attr_type == Attribute::PEER_ADDRESS {
            if let Some(peer_addr) = crate::message::decode_xor_address(
                &attr.value,
                0x2112A442,
                &msg.header.transaction_id,
            ) {
                peers.push(peer_addr);
            }
        }
    }

    if peers.is_empty() {
        debug!(
            %client_addr,
            %relayed_addr,
            transaction_id = ?msg.header.transaction_id,
            "CreatePermission rejected because no valid XOR-PEER-ADDRESS was provided"
        );
        return Some(create_error_response_bytes(
            &msg,
            ErrorCode::BadRequest,
            server,
        ));
    }

    let added = server
        .allocation_table
        .add_permissions(&client_addr, &peers);
    if !added {
        debug!(
            %client_addr,
            %relayed_addr,
            peers = ?peers,
            transaction_id = ?msg.header.transaction_id,
            "CreatePermission raced with allocation removal while updating permissions"
        );
        return Some(create_error_response_bytes(
            &msg,
            ErrorCode::AllocationMismatch,
            server,
        ));
    }

    info!(
        %client_addr,
        %relayed_addr,
        peers = ?peers,
        transaction_id = %hex::encode(msg.header.transaction_id),
        peer_count = peers.len(),
        "CreatePermission succeeded"
    );

    // Return CreatePermission Success
    let mut response = crate::message::create_success_response(&msg.header);
    if !server.auth_disabled {
        if let Some(password) = server.get_password_for_user(&username) {
            let key = compute_message_integrity_key(&username, &server.realm, &password);
            add_response_message_integrity(&mut response, &key);
        }
    }
    Some(response.encode())
}

async fn handle_channel_bind(
    msg: Message,
    server: &TurnServer,
    client_addr: SocketAddr,
) -> Option<Bytes> {
    // Verify auth
    let username = match verify_turn_auth(&msg, server, client_addr) {
        Ok(info) => info.username,
        Err(resp) => return Some(resp),
    };

    if let Some(relayed_addr) = server
        .allocation_table
        .find_allocation_by_client(&client_addr)
    {
        let peer_attr = msg.get_attribute(Attribute::PEER_ADDRESS);
        if let Some(peer_attr) = peer_attr {
            let peer_addr = crate::message::decode_xor_address(
                &peer_attr.value,
                0x2112A442,
                &msg.header.transaction_id,
            )
            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
            let channel_attr = msg.get_attribute(Attribute::CHANNEL_NUMBER);
            if let Some(channel_attr) = channel_attr {
                if channel_attr.value.len() < 2 {
                    debug!(
                        %client_addr,
                        "ChannelBind rejected because CHANNEL-NUMBER value is too short ({} bytes)",
                        channel_attr.value.len()
                    );
                    return Some(create_error_response_bytes(
                        &msg,
                        ErrorCode::BadRequest,
                        server,
                    ));
                }
                let channel_num =
                    ((channel_attr.value[0] as u16) << 8) | (channel_attr.value[1] as u16);
                if server
                    .channel_table
                    .write()
                    .await
                    .bind(channel_num, peer_addr, relayed_addr)
                    .is_ok()
                {
                    // RFC 5766 §11: a ChannelBind also installs a permission
                    // towards the peer, so peer→relay traffic for this peer is
                    // accepted even without an explicit CreatePermission.
                    server
                        .allocation_table
                        .add_permissions(&client_addr, &[peer_addr]);
                    if let Some(metrics) = server.allocation_table.metrics() {
                        metrics.record_channel_bind();
                    }
                    debug!(
                        %client_addr,
                        %peer_addr,
                        %relayed_addr,
                        channel_num,
                        "ChannelBind succeeded"
                    );
                    let mut response = crate::message::create_success_response(&msg.header);
                    if !server.auth_disabled {
                        if let Some(password) = server.get_password_for_user(&username) {
                            let key =
                                compute_message_integrity_key(&username, &server.realm, &password);
                            add_response_message_integrity(&mut response, &key);
                        }
                    }
                    return Some(response.encode());
                }
                debug!(
                    %client_addr,
                    %peer_addr,
                    %relayed_addr,
                    channel_num,
                    "ChannelBind failed while creating binding"
                );
                return Some(create_error_response_bytes_with_reason(
                    &msg,
                    ErrorCode::BadRequest,
                    "Channel number already bound for this allocation",
                    server,
                ));
            }
        }
    }
    debug!(
        %client_addr,
        "ChannelBind ignored because required attributes or allocation were missing"
    );
    None
}

/// Handle Send Indication (RFC 5766 Section 11).
/// Relays data from the client to a peer via the XOR-PEER-ADDRESS.
async fn handle_send(msg: Message, server: &TurnServer, client_addr: SocketAddr) -> Option<Bytes> {
    // Send indications don't require MESSAGE-INTEGRITY (they're indications, not requests)
    // But the client must have an allocation
    if server
        .allocation_table
        .find_allocation_by_client(&client_addr)
        .is_none()
    {
        debug!(
            %client_addr,
            "Send indication dropped because client has no active allocation"
        );
        return None;
    }

    let peer_attr = match msg.get_attribute(Attribute::PEER_ADDRESS) {
        Some(attr) => attr,
        None => {
            debug!(
                %client_addr,
                "Send indication dropped because PEER-ADDRESS is missing"
            );
            return None;
        }
    };
    let peer_addr = match crate::message::decode_xor_address(
        &peer_attr.value,
        0x2112A442,
        &msg.header.transaction_id,
    ) {
        Some(addr) => addr,
        None => {
            debug!(
                %client_addr,
                transaction_id = ?msg.header.transaction_id,
                "Send indication dropped because PEER-ADDRESS could not be decoded"
            );
            return None;
        }
    };

    let data_attr = match msg.get_attribute(Attribute::DATA) {
        Some(attr) => attr,
        None => {
            debug!(
                %client_addr,
                %peer_addr,
                "Send indication dropped because DATA is missing"
            );
            return None;
        }
    };
    let data = &data_attr.value;

    // Relay data through the allocation's relay socket (enforces permission check)
    if server
        .allocation_table
        .send_to_peer(&client_addr, peer_addr, data)
        .await
        .is_none()
    {
        debug!(
            %client_addr,
            %peer_addr,
            payload_len = data.len(),
            "Send indication dropped because permission check failed or relay socket was unavailable"
        );
        return None;
    }
    // Send indication doesn't generate a response
    None
}

fn create_401_response(
    msg: &Message,
    server: &TurnServer,
    client_addr: SocketAddr,
    reason: Option<String>,
) -> Bytes {
    create_nonce_challenge_response(
        msg,
        server,
        client_addr,
        ErrorCode::Unauthorized,
        reason,
        "Creating 401 Unauthorized response",
    )
}

/// Build a 438 (Stale Nonce) response with a fresh nonce so clients can
/// transparently retry. Used when the presented nonce is unknown or expired
/// (RFC 5389 §10.2.3).
fn create_stale_nonce_response(
    msg: &Message,
    server: &TurnServer,
    client_addr: SocketAddr,
) -> Bytes {
    create_nonce_challenge_response(
        msg,
        server,
        client_addr,
        ErrorCode::StaleCredentials,
        Some("Stale Nonce".to_string()),
        "Creating 438 Stale Nonce response",
    )
}

fn create_nonce_challenge_response(
    msg: &Message,
    server: &TurnServer,
    client_addr: SocketAddr,
    code: ErrorCode,
    reason: Option<String>,
    log_msg: &str,
) -> Bytes {
    let nonce = generate_nonce();
    debug!(
        %client_addr,
        method = ?msg.header.method,
        transaction_id = %hex::encode(msg.header.transaction_id),
        nonce = %nonce,
        reason = ?reason,
        "{}",
        log_msg
    );
    insert_nonce_capped(&server.nonce_map, nonce.clone());

    let mut response = crate::message::create_error_response_with_reason(
        &msg.header,
        code,
        reason.as_deref(),
    );
    response.attributes.push(Attribute {
        attr_type: Attribute::REALM,
        value: Bytes::from(server.realm.as_bytes().to_vec()),
    });
    response.attributes.push(Attribute {
        attr_type: Attribute::NONCE,
        value: Bytes::from(nonce.into_bytes()),
    });
    response.attributes.push(Attribute {
        attr_type: Attribute::SOFTWARE,
        value: Bytes::from(server.server_name.as_bytes().to_vec()),
    });
    response.encode()
}

/// Insert a nonce into the map while bounding total memory usage (C2). Under an
/// unauthenticated-request flood every 401 inserts a nonce; without a cap the
/// map grows with request rate × nonce lifetime. When the cap is reached we
/// evict arbitrary entries (O(1)-ish, so the flood path itself is not a CPU
/// DoS). Evicting a valid nonce is benign: the client simply receives a fresh
/// 401 + nonce on its next request. Expired nonces are swept by the periodic
/// cleanup task.
fn insert_nonce_capped(nonce_map: &RwLock<HashMap<String, NonceEntry>>, nonce: String) {
    let mut map = nonce_map.write();
    while map.len() >= MAX_NONCES {
        let Some(key) = map.keys().next().cloned() else {
            break;
        };
        map.remove(&key);
    }
    map.insert(
        nonce,
        NonceEntry {
            created_at: std::time::Instant::now(),
        },
    );
}

fn create_error_response_bytes(msg: &Message, code: ErrorCode, server: &TurnServer) -> Bytes {
    let mut response = crate::message::create_error_response(&msg.header, code);
    response.attributes.push(Attribute {
        attr_type: Attribute::SOFTWARE,
        value: Bytes::from(server.server_name.as_bytes().to_vec()),
    });
    response.encode()
}

fn create_error_response_bytes_with_reason(
    msg: &Message,
    code: ErrorCode,
    reason: &str,
    server: &TurnServer,
) -> Bytes {
    let mut response =
        crate::message::create_error_response_with_reason(&msg.header, code, Some(reason));
    response.attributes.push(Attribute {
        attr_type: Attribute::SOFTWARE,
        value: Bytes::from(server.server_name.as_bytes().to_vec()),
    });
    response.encode()
}

fn get_lifetime(msg: &Message) -> u32 {
    if let Some(attr) = msg.get_attribute(Attribute::LIFETIME) {
        if attr.value.len() >= 4 {
            let mut buf = attr.value.clone();
            buf.get_u32()
        } else {
            debug!(
                "LIFETIME attribute too short ({} bytes), using default",
                attr.value.len()
            );
            600
        }
    } else {
        600
    }
}

pub struct TurnServerHandle {
    pub allocation_table: Arc<AllocationTable>,
    pub channel_table: Arc<TokioRwLock<ChannelTable>>,
}

impl TurnServerHandle {
    pub fn new(relay_addr: Ipv4Addr, realm: String) -> Self {
        TurnServerHandle {
            allocation_table: Arc::new(AllocationTable::new(relay_addr, realm)),
            channel_table: Arc::new(TokioRwLock::new(ChannelTable::new())),
        }
    }

    pub fn stats(&self) -> ServerStatsSnapshot {
        self.allocation_table.stats().snapshot()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_allocate_request(transaction_id: [u8; 12]) -> Message {
        Message {
            header: MessageHeader {
                method: Method::Allocate,
                event_type: EventType::Request,
                message_length: 0,
                magic_cookie: 0x2112A442,
                transaction_id,
            },
            attributes: vec![Attribute {
                attr_type: Attribute::REQUESTED_TRANSPORT,
                value: Bytes::from_static(&[0x11, 0x00, 0x00, 0x00]),
            }],
        }
    }

    fn build_authenticated_allocate_request(
        transaction_id: [u8; 12],
        username: &str,
        realm: &str,
        nonce: &str,
        password: &str,
    ) -> Message {
        let mut msg = build_allocate_request(transaction_id);
        msg.attributes.push(Attribute {
            attr_type: Attribute::USERNAME,
            value: Bytes::copy_from_slice(username.as_bytes()),
        });
        msg.attributes.push(Attribute {
            attr_type: Attribute::REALM,
            value: Bytes::copy_from_slice(realm.as_bytes()),
        });
        msg.attributes.push(Attribute {
            attr_type: Attribute::NONCE,
            value: Bytes::copy_from_slice(nonce.as_bytes()),
        });

        let key = compute_message_integrity_key(username, realm, password);
        add_response_message_integrity(&mut msg, &key);
        msg
    }

    #[test]
    fn test_create_server() {
        let server = TurnServer::new(Ipv4Addr::new(0, 0, 0, 0), "test".to_string());
        assert_eq!(server.relay_addr, Ipv4Addr::new(0, 0, 0, 0));
        assert_eq!(server.relay_bind_addr, Ipv4Addr::new(0, 0, 0, 0));
    }

    #[tokio::test]
    async fn test_stats() {
        let server = TurnServer::new(Ipv4Addr::new(0, 0, 0, 0), "test".to_string());
        let stats = server.stats();
        assert_eq!(stats.total_allocations, 0);
    }

    #[test]
    fn test_server_with_limits() {
        let server = TurnServer::with_limits(
            Ipv4Addr::new(127, 0, 0, 1),
            "test-realm".to_string(),
            Some(100),
            Some(600),
            Some(1024),
        );
        assert_eq!(server.relay_addr, Ipv4Addr::new(127, 0, 0, 1));
        assert_eq!(server.relay_bind_addr, Ipv4Addr::new(127, 0, 0, 1));
    }

    #[test]
    fn test_nonce_generation() {
        let nonce1 = generate_nonce();
        let nonce2 = generate_nonce();
        assert_ne!(nonce1, nonce2);
        assert_eq!(nonce1.len(), 32);
        // Verify nonce bytes are not all identical (bug: old LCG produced "151515...")
        let unique_bytes = nonce1
            .as_bytes()
            .chunks(2)
            .collect::<std::collections::HashSet<_>>()
            .len();
        assert!(
            unique_bytes > 4,
            "nonce has too few unique bytes: {}",
            nonce1
        );
    }

    #[test]
    fn test_message_integrity_key() {
        let key = compute_message_integrity_key("user", "realm", "pass");
        assert_eq!(key.len(), 16);
    }

    #[test]
    fn test_turn_rest_auth_credentials_and_expiry() {
        use crate::auth::{User, UserType};
        use crate::short_term::ShortTermCredentialManager;

        let mut server = TurnServer::with_password(
            Ipv4Addr::LOCALHOST, "test-realm".to_string(), "global-password".to_string(),
        );
        let mut config = crate::config::Config::default();
        config.auth = toml::from_str("use_auth_secret = true\nsecret = 'interop-secret'").unwrap();
        assert!(config.http.is_none());
        let manager = ShortTermCredentialManager::from_auth_config(&config.auth).unwrap().unwrap();
        let auth = Arc::new(
            AuthManager::new("test-realm".to_string())
                .with_secret_credentials(Some(manager.clone())),
        );
        server.set_auth_manager(auth.clone());
        let nonce = generate_nonce();
        insert_nonce_capped(&server.nonce_map, nonce.clone());
        let client_addr = "127.0.0.1:50000".parse().unwrap();

        // Same independent vector as RustPBX's browser ICE configuration test.
        let username = "4102444800:rustpbx";
        let credential = "+dOIp7n9DHzIT8uNfVz8tNFZoLs=";
        let valid = build_authenticated_allocate_request(
            [1; 12], username, "test-realm", &nonce, credential,
        );
        assert_eq!(
            verify_turn_auth(&valid, &server, client_addr).unwrap().username,
            username
        );
        assert!(auth.list_users().is_empty(), "secret credentials require no stored users");

        for (user, password) in [
            // The former hex password must not authenticate in Base64 mode.
            (username, "f9d388a7b9fd0c7cc84fcb8d7d5cfcb4d159a0bb".to_string()),
            (username, "wrong-secret".to_string()),
            (username, "global-password".to_string()),
            ("unknown-user", "global-password".to_string()),
            ("1:expired", manager.compute_password("1:expired")),
            ("1:expired", "global-password".to_string()),
            ("invalid:user", "global-password".to_string()),
            ("4102444800:user:extra", manager.compute_password("4102444800:user:extra")),
            ("4102444800:tampered", credential.to_string()),
        ] {
            let request = build_authenticated_allocate_request(
                [2; 12], user, "test-realm", &nonce, &password,
            );
            assert!(verify_turn_auth(&request, &server, client_addr).is_err(), "accepted {user}");
        }

        // Stored users do not override shared-secret authentication.
        let mut user = User {
            username: username.to_string(),
            password: "stored-password".to_string(),
            user_type: UserType::Fixed,
            created_at: 0,
            expires_at: None,
            max_allocations: 10,
            bandwidth_limit: None,
            ip_whitelist: None,
            max_allocation_duration_secs: None,
        };
        auth.add_user(user.clone());
        let stored_request = build_authenticated_allocate_request(
            [5; 12], username, "test-realm", &nonce, &user.password,
        );
        assert!(verify_turn_auth(&stored_request, &server, client_addr).is_err());
        assert!(verify_turn_auth(&valid, &server, client_addr).is_ok());

        // Shared-secret mode does not consult the stored user's expiry either.
        user.expires_at = Some(1);
        auth.add_user(user.clone());
        assert!(verify_turn_auth(&stored_request, &server, client_addr).is_err());
        assert!(verify_turn_auth(&valid, &server, client_addr).is_ok());
        let global_request = build_authenticated_allocate_request(
            [6; 12], username, "test-realm", &nonce, "global-password",
        );
        assert!(verify_turn_auth(&global_request, &server, client_addr).is_err());
        // Omitting the secret selects stored-user authentication, including expiry.
        let stored_auth = Arc::new(AuthManager::new("test-realm".to_string()));
        stored_auth.add_user(user.clone());
        server.set_auth_manager(stored_auth.clone());
        assert!(verify_turn_auth(&stored_request, &server, client_addr).is_err());
        assert!(verify_turn_auth(&valid, &server, client_addr).is_err());
        user.expires_at = None;
        stored_auth.add_user(user);
        assert!(verify_turn_auth(&stored_request, &server, client_addr).is_ok());
        assert!(verify_turn_auth(&valid, &server, client_addr).is_err());

        // Global-password fallback was removed (cnb 37f59cb): with no auth
        // manager nothing authenticates except ephemeral short-term creds.
        let static_request = build_authenticated_allocate_request(
            [4; 12], "legacy-user", "test-realm", &nonce, "global-password",
        );
        assert!(verify_turn_auth(&static_request, &server, client_addr).is_err());
        server.auth_manager = None;
        assert!(verify_turn_auth(&static_request, &server, client_addr).is_err());
    }

    #[tokio::test]
    async fn test_authenticated_allocate_success_contains_required_attributes() {
        let realm = "test-realm".to_string();
        let username = "admin";
        let password = "password";
        let server = TurnServer::with_password(
            Ipv4Addr::new(127, 0, 0, 1),
            realm.clone(),
            password.to_string(),
        );
        let client_addr: SocketAddr = "127.0.0.1:50000".parse().unwrap();

        // First Allocate without auth to obtain nonce.
        let unauth_msg = build_allocate_request([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
        let nonce_response = process_message(unauth_msg, &server, client_addr, None)
            .await
            .unwrap();
        let nonce_msg = Message::parse(&nonce_response).unwrap();
        assert_eq!(nonce_msg.header.event_type, EventType::Error);
        let nonce = String::from_utf8(
            nonce_msg
                .get_attribute(Attribute::NONCE)
                .unwrap()
                .value
                .to_vec(),
        )
        .unwrap();

        // Retry Allocate with long-term auth and verify success attributes.
        // Under parallel test load, relay port contention can cause transient 486/508.
        let mut success_msg: Option<Message> = None;
        for attempt in 0..5 {
            let mut tid = [0u8; 12];
            tid[11] = attempt;
            let auth_msg =
                build_authenticated_allocate_request(tid, username, &realm, &nonce, password);
            let response = process_message(auth_msg, &server, client_addr, None)
                .await
                .unwrap();
            let parsed = Message::parse(&response).unwrap();

            if parsed.header.event_type == EventType::Success {
                success_msg = Some(parsed);
                break;
            }

            let err_attr = parsed
                .get_attribute(Attribute::ERROR_CODE)
                .expect("error response should include ERROR-CODE");
            let raw = u32::from_be_bytes([
                err_attr.value[0],
                err_attr.value[1],
                err_attr.value[2],
                err_attr.value[3],
            ]);
            let code = ((raw >> 8) & 0x7) * 100 + (raw & 0xff);
            assert!(
                code == 486 || code == 508,
                "unexpected Allocate error code in auth test: {}",
                code
            );
        }

        let success_msg = success_msg.expect(
            "authenticated Allocate should eventually succeed (no Success after transient retries)",
        );

        assert_eq!(success_msg.header.method, Method::Allocate);
        assert_eq!(success_msg.header.event_type, EventType::Success);
        assert!(
            success_msg
                .get_attribute(Attribute::MESSAGE_INTEGRITY)
                .is_some()
        );
        assert!(
            success_msg
                .get_attribute(Attribute::XOR_RELAYED_ADDRESS)
                .is_some()
        );
        assert!(
            success_msg
                .get_attribute(Attribute::XOR_MAPPED_ADDRESS)
                .is_some()
        );
        assert!(success_msg.get_attribute(Attribute::LIFETIME).is_some());
    }

    fn build_authenticated_create_permission_request(
        transaction_id: [u8; 12],
        peer_addr: SocketAddr,
        username: &str,
        realm: &str,
        nonce: &str,
        password: &str,
    ) -> Message {
        let mut msg = Message {
            header: MessageHeader {
                method: Method::CreatePermission,
                event_type: EventType::Request,
                message_length: 0,
                magic_cookie: 0x2112A442,
                transaction_id,
            },
            attributes: Vec::new(),
        };
        msg.attributes.push(Attribute {
            attr_type: Attribute::USERNAME,
            value: Bytes::copy_from_slice(username.as_bytes()),
        });
        msg.attributes.push(Attribute {
            attr_type: Attribute::REALM,
            value: Bytes::copy_from_slice(realm.as_bytes()),
        });
        msg.attributes.push(Attribute {
            attr_type: Attribute::NONCE,
            value: Bytes::copy_from_slice(nonce.as_bytes()),
        });
        msg.attributes.push(Attribute {
            attr_type: Attribute::PEER_ADDRESS,
            value: crate::message::encode_xor_address(peer_addr, 0x2112A442, &transaction_id),
        });
        let key = compute_message_integrity_key(username, realm, password);
        add_response_message_integrity(&mut msg, &key);
        msg
    }

    fn build_authenticated_channel_bind_request(
        transaction_id: [u8; 12],
        peer_addr: SocketAddr,
        channel_num: u16,
        username: &str,
        realm: &str,
        nonce: &str,
        password: &str,
    ) -> Message {
        let mut msg = Message {
            header: MessageHeader {
                method: Method::ChannelBind,
                event_type: EventType::Request,
                message_length: 0,
                magic_cookie: 0x2112A442,
                transaction_id,
            },
            attributes: Vec::new(),
        };
        msg.attributes.push(Attribute {
            attr_type: Attribute::USERNAME,
            value: Bytes::copy_from_slice(username.as_bytes()),
        });
        msg.attributes.push(Attribute {
            attr_type: Attribute::REALM,
            value: Bytes::copy_from_slice(realm.as_bytes()),
        });
        msg.attributes.push(Attribute {
            attr_type: Attribute::NONCE,
            value: Bytes::copy_from_slice(nonce.as_bytes()),
        });
        msg.attributes.push(Attribute {
            attr_type: Attribute::PEER_ADDRESS,
            value: crate::message::encode_xor_address(peer_addr, 0x2112A442, &transaction_id),
        });
        msg.attributes.push(Attribute {
            attr_type: Attribute::CHANNEL_NUMBER,
            value: Bytes::from(vec![(channel_num >> 8) as u8, (channel_num & 0xFF) as u8]),
        });
        let key = compute_message_integrity_key(username, realm, password);
        add_response_message_integrity(&mut msg, &key);
        msg
    }

    fn build_authenticated_refresh_request(
        transaction_id: [u8; 12],
        lifetime: u32,
        username: &str,
        realm: &str,
        nonce: &str,
        password: &str,
    ) -> Message {
        let mut msg = Message {
            header: MessageHeader {
                method: Method::Refresh,
                event_type: EventType::Request,
                message_length: 0,
                magic_cookie: 0x2112A442,
                transaction_id,
            },
            attributes: Vec::new(),
        };
        msg.attributes.push(Attribute {
            attr_type: Attribute::USERNAME,
            value: Bytes::copy_from_slice(username.as_bytes()),
        });
        msg.attributes.push(Attribute {
            attr_type: Attribute::REALM,
            value: Bytes::copy_from_slice(realm.as_bytes()),
        });
        msg.attributes.push(Attribute {
            attr_type: Attribute::NONCE,
            value: Bytes::copy_from_slice(nonce.as_bytes()),
        });
        msg.attributes.push(Attribute {
            attr_type: Attribute::LIFETIME,
            value: Bytes::from(lifetime.to_be_bytes().to_vec()),
        });
        let key = compute_message_integrity_key(username, realm, password);
        add_response_message_integrity(&mut msg, &key);
        msg
    }

    #[tokio::test]
    async fn test_authenticated_create_permission_success_contains_message_integrity() {
        let realm = "test-realm".to_string();
        let username = "admin";
        let password = "password";
        let server = TurnServer::with_password(
            Ipv4Addr::new(127, 0, 0, 1),
            realm.clone(),
            password.to_string(),
        );
        let client_addr: SocketAddr = "127.0.0.1:50001".parse().unwrap();

        let unauth_msg = build_allocate_request([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
        let nonce_response = process_message(unauth_msg, &server, client_addr, None)
            .await
            .unwrap();
        let nonce_msg = Message::parse(&nonce_response).unwrap();
        let nonce = String::from_utf8(
            nonce_msg
                .get_attribute(Attribute::NONCE)
                .unwrap()
                .value
                .to_vec(),
        )
        .unwrap();

        let mut relayed_addr = None;
        for attempt in 0..5 {
            let mut tid = [0u8; 12];
            tid[11] = attempt;
            let auth_msg =
                build_authenticated_allocate_request(tid, username, &realm, &nonce, password);
            let response = process_message(auth_msg, &server, client_addr, None)
                .await
                .unwrap();
            let parsed = Message::parse(&response).unwrap();
            if parsed.header.event_type == EventType::Success {
                if let Some(attr) = parsed.get_attribute(Attribute::XOR_RELAYED_ADDRESS) {
                    relayed_addr = crate::message::decode_xor_address(
                        &attr.value,
                        0x2112A442,
                        &parsed.header.transaction_id,
                    );
                }
                break;
            }
        }
        let relayed_addr = relayed_addr.expect("allocation should succeed");

        let cp_msg = build_authenticated_create_permission_request(
            [11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
            relayed_addr,
            username,
            &realm,
            &nonce,
            password,
        );
        let cp_response = process_message(cp_msg, &server, client_addr, None)
            .await
            .unwrap();
        let cp_parsed = Message::parse(&cp_response).unwrap();
        assert_eq!(cp_parsed.header.event_type, EventType::Success);
        assert!(
            cp_parsed
                .get_attribute(Attribute::MESSAGE_INTEGRITY)
                .is_some(),
            "CreatePermission success should include MESSAGE-INTEGRITY"
        );
    }

    #[tokio::test]
    async fn test_authenticated_channel_bind_success_contains_message_integrity() {
        let realm = "test-realm".to_string();
        let username = "admin";
        let password = "password";
        let server = TurnServer::with_password(
            Ipv4Addr::new(127, 0, 0, 1),
            realm.clone(),
            password.to_string(),
        );
        let client_addr: SocketAddr = "127.0.0.1:50002".parse().unwrap();

        let unauth_msg = build_allocate_request([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
        let nonce_response = process_message(unauth_msg, &server, client_addr, None)
            .await
            .unwrap();
        let nonce_msg = Message::parse(&nonce_response).unwrap();
        let nonce = String::from_utf8(
            nonce_msg
                .get_attribute(Attribute::NONCE)
                .unwrap()
                .value
                .to_vec(),
        )
        .unwrap();

        let mut relayed_addr = None;
        for attempt in 0..5 {
            let mut tid = [0u8; 12];
            tid[11] = attempt;
            let auth_msg =
                build_authenticated_allocate_request(tid, username, &realm, &nonce, password);
            let response = process_message(auth_msg, &server, client_addr, None)
                .await
                .unwrap();
            let parsed = Message::parse(&response).unwrap();
            if parsed.header.event_type == EventType::Success {
                if let Some(attr) = parsed.get_attribute(Attribute::XOR_RELAYED_ADDRESS) {
                    relayed_addr = crate::message::decode_xor_address(
                        &attr.value,
                        0x2112A442,
                        &parsed.header.transaction_id,
                    );
                }
                break;
            }
        }
        let _relayed_addr = relayed_addr.expect("allocation should succeed");

        let peer_addr: SocketAddr = "127.0.0.1:9999".parse().unwrap();
        let cb_msg = build_authenticated_channel_bind_request(
            [11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
            peer_addr,
            0x4000,
            username,
            &realm,
            &nonce,
            password,
        );
        let cb_response = process_message(cb_msg, &server, client_addr, None)
            .await
            .unwrap();
        let cb_parsed = Message::parse(&cb_response).unwrap();
        assert_eq!(cb_parsed.header.event_type, EventType::Success);
        assert!(
            cb_parsed
                .get_attribute(Attribute::MESSAGE_INTEGRITY)
                .is_some(),
            "ChannelBind success should include MESSAGE-INTEGRITY"
        );
    }

    #[tokio::test]
    async fn test_authenticated_refresh_success_contains_message_integrity() {
        let realm = "test-realm".to_string();
        let username = "admin";
        let password = "password";
        let server = TurnServer::with_password(
            Ipv4Addr::new(127, 0, 0, 1),
            realm.clone(),
            password.to_string(),
        );
        let client_addr: SocketAddr = "127.0.0.1:50003".parse().unwrap();

        let unauth_msg = build_allocate_request([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
        let nonce_response = process_message(unauth_msg, &server, client_addr, None)
            .await
            .unwrap();
        let nonce_msg = Message::parse(&nonce_response).unwrap();
        let nonce = String::from_utf8(
            nonce_msg
                .get_attribute(Attribute::NONCE)
                .unwrap()
                .value
                .to_vec(),
        )
        .unwrap();

        for attempt in 0..5 {
            let mut tid = [0u8; 12];
            tid[11] = attempt;
            let auth_msg =
                build_authenticated_allocate_request(tid, username, &realm, &nonce, password);
            let response = process_message(auth_msg, &server, client_addr, None)
                .await
                .unwrap();
            let parsed = Message::parse(&response).unwrap();
            if parsed.header.event_type == EventType::Success {
                break;
            }
            if attempt == 4 {
                panic!("allocation should succeed");
            }
        }

        let refresh_msg = build_authenticated_refresh_request(
            [11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
            600,
            username,
            &realm,
            &nonce,
            password,
        );
        let refresh_response = process_message(refresh_msg, &server, client_addr, None)
            .await
            .unwrap();
        let refresh_parsed = Message::parse(&refresh_response).unwrap();
        assert_eq!(refresh_parsed.header.event_type, EventType::Success);
        assert!(
            refresh_parsed
                .get_attribute(Attribute::MESSAGE_INTEGRITY)
                .is_some(),
            "Refresh success should include MESSAGE-INTEGRITY"
        );
        assert!(
            refresh_parsed.get_attribute(Attribute::LIFETIME).is_some(),
            "Refresh success should include LIFETIME"
        );
    }

    /// Verify that Refresh with lifetime=0 immediately removes the allocation
    /// and its channel bindings, without waiting for the cleanup task.
    #[tokio::test]
    async fn test_refresh_lifetime_zero_immediately_removes_allocation() {
        let realm = "test-realm".to_string();
        let username = "admin";
        let password = "password";
        let server = TurnServer::with_password(
            Ipv4Addr::new(127, 0, 0, 1),
            realm.clone(),
            password.to_string(),
        );
        let client_addr: SocketAddr = "127.0.0.1:50010".parse().unwrap();

        // Get nonce
        let unauth_msg = build_allocate_request([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
        let nonce_response = process_message(unauth_msg, &server, client_addr, None)
            .await
            .unwrap();
        let nonce_msg = Message::parse(&nonce_response).unwrap();
        let nonce = String::from_utf8(
            nonce_msg
                .get_attribute(Attribute::NONCE)
                .unwrap()
                .value
                .to_vec(),
        )
        .unwrap();

        // Create allocation
        for attempt in 0..5 {
            let mut tid = [0u8; 12];
            tid[11] = attempt;
            let auth_msg =
                build_authenticated_allocate_request(tid, username, &realm, &nonce, password);
            let response = process_message(auth_msg, &server, client_addr, None)
                .await
                .unwrap();
            let parsed = Message::parse(&response).unwrap();
            if parsed.header.event_type == EventType::Success {
                break;
            }
            if attempt == 4 {
                panic!("allocation should succeed");
            }
        }

        // Verify allocation exists
        assert!(
            server
                .allocation_table
                .find_allocation_by_client(&client_addr)
                .is_some(),
            "allocation should exist before refresh"
        );

        // Bind a channel to verify it gets cleaned up
        let relayed = server
            .allocation_table
            .find_allocation_by_client(&client_addr)
            .unwrap();
        let peer: SocketAddr = "10.0.0.2:5000".parse().unwrap();
        server
            .channel_table
            .write()
            .await
            .bind(0x4000, peer, relayed)
            .unwrap();
        assert_eq!(server.channel_table.read().await.len(), 1);

        // Refresh with lifetime=0
        let refresh_msg = build_authenticated_refresh_request(
            [11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
            0,
            username,
            &realm,
            &nonce,
            password,
        );
        let refresh_response = process_message(refresh_msg, &server, client_addr, None)
            .await
            .unwrap();
        let refresh_parsed = Message::parse(&refresh_response).unwrap();
        assert_eq!(refresh_parsed.header.event_type, EventType::Success);

        // Allocation should be immediately gone
        assert!(
            server
                .allocation_table
                .find_allocation_by_client(&client_addr)
                .is_none(),
            "allocation should be removed immediately after Refresh lifetime=0"
        );
        // Active count should be 0
        assert_eq!(
            server
                .allocation_table
                .stats()
                .active_allocations
                .load(std::sync::atomic::Ordering::Relaxed),
            0,
            "active_allocations should be 0 after Refresh lifetime=0"
        );
        // Channel bindings should be cleaned up
        assert_eq!(
            server.channel_table.read().await.len(),
            0,
            "channel bindings should be cleaned up after Refresh lifetime=0"
        );
    }

    /// Verify that successful auth refreshes the nonce's created_at so it doesn't
    /// expire during long-running calls. This is the fix for the "no audio after
    /// several minutes" bug where nonce expiry caused Refresh to fail → allocation
    /// expired → relay stopped.
    #[tokio::test]
    async fn test_nonce_refreshed_on_successful_auth() {
        let realm = "test-realm".to_string();
        let username = "admin";
        let password = "password";
        let server = TurnServer::with_password(
            Ipv4Addr::new(127, 0, 0, 1),
            realm.clone(),
            password.to_string(),
        );
        let client_addr: SocketAddr = "127.0.0.1:50020".parse().unwrap();

        // Step 1: Get an initial nonce via unauthenticated Allocate
        let unauth_msg = build_allocate_request([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
        let nonce_response = process_message(unauth_msg, &server, client_addr, None)
            .await
            .unwrap();
        let nonce_msg = Message::parse(&nonce_response).unwrap();
        let nonce1 = String::from_utf8(
            nonce_msg
                .get_attribute(Attribute::NONCE)
                .unwrap()
                .value
                .to_vec(),
        )
        .unwrap();

        // Step 2: Allocate with nonce1
        for attempt in 0..5 {
            let mut tid = [0u8; 12];
            tid[11] = attempt;
            let auth_msg =
                build_authenticated_allocate_request(tid, username, &realm, &nonce1, password);
            let response = process_message(auth_msg, &server, client_addr, None)
                .await
                .unwrap();
            let parsed = Message::parse(&response).unwrap();
            if parsed.header.event_type == EventType::Success {
                break;
            }
            if attempt == 4 {
                panic!("allocation should succeed");
            }
        }

        assert!(
            server
                .allocation_table
                .find_allocation_by_client(&client_addr)
                .is_some(),
            "allocation should be created"
        );

        // Step 3: After successful Allocate, nonce1's created_at should be recent
        // (the fix refreshes it on every successful auth)
        {
            let nonce1_age = server
                .nonce_map
                .read()
                .get(&nonce1)
                .unwrap()
                .created_at
                .elapsed();
            assert!(
                nonce1_age.as_secs() < 5,
                "nonce1 created_at should be refreshed to recent after successful Allocate, age={}s",
                nonce1_age.as_secs()
            );
        }

        // Step 4: Simulate nonce expiry — manually age nonce1 to 601 seconds old
        {
            let mut map = server.nonce_map.write();
            let entry = map.get_mut(&nonce1).unwrap();
            entry.created_at = std::time::Instant::now() - std::time::Duration::from_secs(601);
        }

        // Step 5: Refresh with expired nonce1 → must fail with 438 Stale Nonce
        let refresh_msg1 = build_authenticated_refresh_request(
            [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
            600,
            username,
            &realm,
            &nonce1,
            password,
        );
        let refresh_response1 = process_message(refresh_msg1, &server, client_addr, None)
            .await
            .unwrap();
        let refresh_parsed1 = Message::parse(&refresh_response1).unwrap();
        assert_eq!(
            refresh_parsed1.header.event_type,
            EventType::Error,
            "expired nonce should be rejected"
        );
        assert_eq!(
            error_code_of(&refresh_parsed1),
            Some(438),
            "expired nonce must yield 438 Stale Nonce, got {:?}",
            error_code_of(&refresh_parsed1)
        );

        // Extract new nonce from the 438 response
        let nonce2 = String::from_utf8(
            refresh_parsed1
                .get_attribute(Attribute::NONCE)
                .unwrap()
                .value
                .to_vec(),
        )
        .unwrap();
        assert_ne!(
            nonce1, nonce2,
            "server should issue a new nonce when old one expires"
        );

        // Step 6: Refresh with new nonce2 → must succeed
        let refresh_msg2 = build_authenticated_refresh_request(
            [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
            600,
            username,
            &realm,
            &nonce2,
            password,
        );
        let refresh_response2 = process_message(refresh_msg2, &server, client_addr, None)
            .await
            .unwrap();
        let refresh_parsed2 = Message::parse(&refresh_response2).unwrap();
        assert_eq!(
            refresh_parsed2.header.event_type,
            EventType::Success,
            "Refresh with new nonce after expiry should succeed"
        );

        // Step 7: Verify nonce2's created_at was refreshed by the fix
        {
            let nonce2_age = server
                .nonce_map
                .read()
                .get(&nonce2)
                .unwrap()
                .created_at
                .elapsed();
            assert!(
                nonce2_age.as_secs() < 5,
                "nonce2 created_at should be refreshed after successful Refresh, age={}s",
                nonce2_age.as_secs()
            );
        }

        // Step 8: Manually age nonce2 to 590s (near expiry but still valid)
        {
            let mut map = server.nonce_map.write();
            let entry = map.get_mut(&nonce2).unwrap();
            entry.created_at = std::time::Instant::now() - std::time::Duration::from_secs(590);
        }

        // Step 9: Refresh with near-expiry nonce2 — should succeed and reset created_at
        let refresh_msg3 = build_authenticated_refresh_request(
            [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13],
            600,
            username,
            &realm,
            &nonce2,
            password,
        );
        let refresh_response3 = process_message(refresh_msg3, &server, client_addr, None)
            .await
            .unwrap();
        let refresh_parsed3 = Message::parse(&refresh_response3).unwrap();
        assert_eq!(
            refresh_parsed3.header.event_type,
            EventType::Success,
            "Refresh with near-expiry nonce should still succeed"
        );

        // Step 10: Verify nonce2's created_at is recent again
        {
            let nonce2_age_after = server
                .nonce_map
                .read()
                .get(&nonce2)
                .unwrap()
                .created_at
                .elapsed();
            assert!(
                nonce2_age_after.as_secs() < 5,
                "nonce2 created_at should be reset to recent after successful Refresh, age={}s",
                nonce2_age_after.as_secs()
            );
        }

        // Allocation should still be alive after all this
        assert!(
            server
                .allocation_table
                .find_allocation_by_client(&client_addr)
                .is_some(),
            "allocation should persist after successful Refresh"
        );
    }

    /// C2 regression: the nonce map is capped; flooding 401s cannot grow it
    /// without bound.
    #[test]
    fn test_c2_nonce_cap_enforced() {
        let server = TurnServer::with_password(
            Ipv4Addr::new(127, 0, 0, 1),
            "test-realm".to_string(),
            "password".to_string(),
        );

        // Insert well over the cap; the map must stay bounded.
        for i in 0..(MAX_NONCES as u32 + 1000) {
            insert_nonce_capped(&server.nonce_map, format!("nonce-{}", i));
        }

        let len = server.nonce_map.read().len();
        assert!(
            len <= MAX_NONCES,
            "nonce map exceeded cap: {} > {}",
            len,
            MAX_NONCES
        );

        // A freshly inserted nonce is still usable.
        let fresh = "fresh-nonce";
        insert_nonce_capped(&server.nonce_map, fresh.to_string());
        assert!(server.nonce_map.read().contains_key(fresh));
    }

    /// Extract the numeric error code from a parsed STUN error response.
    fn error_code_of(msg: &Message) -> Option<u32> {
        let attr = msg.get_attribute(Attribute::ERROR_CODE)?;
        if attr.value.len() < 4 {
            return None;
        }
        let raw = u32::from_be_bytes([
            attr.value[0],
            attr.value[1],
            attr.value[2],
            attr.value[3],
        ]);
        Some(((raw >> 8) & 0x7) * 100 + (raw & 0xff))
    }

    /// Extract the LIFETIME attribute from a success response.
    fn lifetime_of(msg: &Message) -> Option<u32> {
        let attr = msg.get_attribute(Attribute::LIFETIME)?;
        if attr.value.len() < 4 {
            return None;
        }
        Some(u32::from_be_bytes([
            attr.value[0],
            attr.value[1],
            attr.value[2],
            attr.value[3],
        ]))
    }

    /// Perform the initial unauthenticated Allocate to obtain a nonce.
    async fn obtain_nonce(server: &TurnServer, client_addr: SocketAddr) -> String {
        let unauth_msg = build_allocate_request([9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9]);
        let response = process_message(unauth_msg, server, client_addr, None)
            .await
            .unwrap();
        let parsed = Message::parse(&response).unwrap();
        assert_eq!(parsed.header.event_type, EventType::Error);
        String::from_utf8(
            parsed
                .get_attribute(Attribute::NONCE)
                .unwrap()
                .value
                .to_vec(),
        )
        .unwrap()
    }

    /// Send an authenticated Allocate, retrying transient relay-port failures.
    async fn allocate_with_retries(
        server: &TurnServer,
        client_addr: SocketAddr,
        nonce: &str,
        username: &str,
        realm: &str,
        password: &str,
    ) -> Message {
        for attempt in 0..5u8 {
            let mut tid = [0u8; 12];
            tid[11] = attempt;
            let msg =
                build_authenticated_allocate_request(tid, username, realm, nonce, password);
            let response = process_message(msg, server, client_addr, None).await.unwrap();
            let parsed = Message::parse(&response).unwrap();
            if parsed.header.event_type == EventType::Success {
                return parsed;
            }
            let code = error_code_of(&parsed).unwrap_or(0);
            assert!(
                code == 486 || code == 508,
                "unexpected Allocate error in auth test: {} ({:?})",
                code,
                parsed
            );
        }
        panic!("authenticated Allocate should eventually succeed");
    }

    #[tokio::test]
    async fn review_checkpoint_preserves_pending_restore() {
        let server = TurnServer::new(Ipv4Addr::LOCALHOST, "review".into());
        let now = crate::persist::epoch_secs_now();
        let saved = crate::persist::PersistedAllocation {
            id: [4; 12], client_addr: "127.0.0.1:45006".parse().unwrap(),
            server_addr: "127.0.0.1:3478".parse().unwrap(),
            relayed_addr: "127.0.0.1:55300".parse().unwrap(), username: None,
            created_at_epoch: now, refreshed_at_epoch: now, lifetime_secs: 600,
            permissions: vec![], bytes_forwarded: 0, messages_forwarded: 0,
        };
        let mut state = server.build_persisted_state("review").await;
        state.allocations.push(saved.clone());
        let path = std::env::temp_dir().join(format!("miuturn-pending-regression-{}.json", std::process::id()));
        crate::persist::save_state(&path, &state).unwrap();
        server.allocation_table.set_pending_restore(vec![saved], vec![]);
        let _ = server.start_checkpoint_task(crate::persist::PersistSettings {
            enabled: true, path: path.clone(), checkpoint_interval_secs: 1,
        }, "review".into());
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let saved_count = crate::persist::load_state(&path).unwrap().allocations.len();
        let _ = std::fs::remove_file(&path);
        assert_eq!(saved_count, 1, "pending restore cannot be replaced by an empty checkpoint");
    }

    #[tokio::test]
    async fn review_tcp_channels_are_not_persisted_without_udp_owner() {
        let server = TurnServer::new(Ipv4Addr::LOCALHOST, "review".into());
        let channels = server.channel_table.read().await.clone();
        let allocation = server.allocation_table.create_allocation_for_transport(
            "127.0.0.1:45007".parse().unwrap(), None, &channels, None, true,
        ).await.unwrap();
        let relay = allocation.read().relayed_addr;
        channels.bind(0x4000, "127.0.0.1:45008".parse().unwrap(), relay).unwrap();
        let snapshot = server.build_persisted_state("review").await;
        assert!(snapshot.allocations.is_empty());
        assert!(snapshot.channels.is_empty(), "channel snapshots must have a persisted UDP owner");
        server.allocation_table.remove_allocation(&relay, Some(&channels));
    }

    /// A TurnServer with only ephemeral (shared-secret) credentials enabled.
    fn ephemeral_server(realm: &str, policy: ExpiredTokenPolicy) -> (TurnServer, ShortTermCredentialManager) {
        let mut server = TurnServer::new(Ipv4Addr::new(127, 0, 0, 1), realm.to_string());
        let manager = ShortTermCredentialManager::new("test-shared-secret".to_string());
        server.set_short_term_manager(manager.clone());
        server.set_expired_token_policy(policy);
        (server, manager)
    }

    #[tokio::test]
    async fn test_ephemeral_credential_allocate_succeeds() {
        let realm = "test-realm".to_string();
        let (server, manager) = ephemeral_server(&realm, ExpiredTokenPolicy::Renew);
        let client_addr: SocketAddr = "127.0.0.1:51001".parse().unwrap();
        let (username, password, _) = manager.generate("alice", Some(3600));

        let nonce = obtain_nonce(&server, client_addr).await;
        let parsed =
            allocate_with_retries(&server, client_addr, &nonce, &username, &realm, &password).await;

        assert_eq!(parsed.header.method, Method::Allocate);
        assert!(
            parsed.get_attribute(Attribute::MESSAGE_INTEGRITY).is_some(),
            "Allocate success must be signed with the HMAC-derived key"
        );
    }

    #[tokio::test]
    async fn test_expired_ephemeral_credential_allocate_rejected() {
        let realm = "test-realm".to_string();
        let (server, manager) = ephemeral_server(&realm, ExpiredTokenPolicy::Renew);
        let client_addr: SocketAddr = "127.0.0.1:51002".parse().unwrap();

        // Token that expired in the past.
        let username = format!("{}:alice", unix_now_secs() - 3600);
        let password = manager.compute_password(&username);

        let nonce = obtain_nonce(&server, client_addr).await;
        let msg =
            build_authenticated_allocate_request([1; 12], &username, &realm, &nonce, &password);
        let response = process_message(msg, &server, client_addr, None).await.unwrap();
        let parsed = Message::parse(&response).unwrap();
        assert_eq!(parsed.header.event_type, EventType::Error);
        assert_eq!(error_code_of(&parsed), Some(401));
    }

    #[tokio::test]
    async fn test_ephemeral_credential_wrong_hmac_rejected() {
        let realm = "test-realm".to_string();
        let (server, _manager) = ephemeral_server(&realm, ExpiredTokenPolicy::Renew);
        let client_addr: SocketAddr = "127.0.0.1:51003".parse().unwrap();

        let future = format!("{}:alice", unix_now_secs() + 3600);
        let wrong_password = "definitely-not-the-hmac";

        let nonce = obtain_nonce(&server, client_addr).await;
        let msg =
            build_authenticated_allocate_request([1; 12], &future, &realm, &nonce, wrong_password);
        let response = process_message(msg, &server, client_addr, None).await.unwrap();
        let parsed = Message::parse(&response).unwrap();
        assert_eq!(parsed.header.event_type, EventType::Error);
        assert_eq!(error_code_of(&parsed), Some(401));
    }

    /// renew: an expired token can still Refresh an established session.
    #[tokio::test]
    async fn test_expired_token_refresh_succeeds_under_renew_policy() {
        let realm = "test-realm".to_string();
        let (server, manager) = ephemeral_server(&realm, ExpiredTokenPolicy::Renew);
        let client_addr: SocketAddr = "127.0.0.1:51004".parse().unwrap();
        let (username, password, _) = manager.generate("alice", Some(3600));

        let nonce = obtain_nonce(&server, client_addr).await;
        let _ = allocate_with_retries(&server, client_addr, &nonce, &username, &realm, &password)
            .await;

        // Refresh signed with an already-expired token: HMAC valid, time out.
        let expired_username = format!("{}:alice", unix_now_secs() - 1);
        let expired_password = manager.compute_password(&expired_username);
        let refresh = build_authenticated_refresh_request(
            [7; 12],
            600,
            &expired_username,
            &realm,
            &nonce,
            &expired_password,
        );
        let response = process_message(refresh, &server, client_addr, None).await.unwrap();
        let parsed = Message::parse(&response).unwrap();
        assert_eq!(
            parsed.header.event_type,
            EventType::Success,
            "renew policy must keep established sessions refreshable after token expiry"
        );
        assert_eq!(lifetime_of(&parsed), Some(600));
    }

    /// strict: an expired token is rejected on Refresh (coturn behavior).
    #[tokio::test]
    async fn test_expired_token_refresh_rejected_under_strict_policy() {
        let realm = "test-realm".to_string();
        let (server, manager) = ephemeral_server(&realm, ExpiredTokenPolicy::Strict);
        let client_addr: SocketAddr = "127.0.0.1:51005".parse().unwrap();
        let (username, password, _) = manager.generate("alice", Some(3600));

        let nonce = obtain_nonce(&server, client_addr).await;
        let _ = allocate_with_retries(&server, client_addr, &nonce, &username, &realm, &password)
            .await;

        let expired_username = format!("{}:alice", unix_now_secs() - 1);
        let expired_password = manager.compute_password(&expired_username);
        let refresh = build_authenticated_refresh_request(
            [7; 12],
            600,
            &expired_username,
            &realm,
            &nonce,
            &expired_password,
        );
        let response = process_message(refresh, &server, client_addr, None).await.unwrap();
        let parsed = Message::parse(&response).unwrap();
        assert_eq!(parsed.header.event_type, EventType::Error);
        assert_eq!(
            error_code_of(&parsed),
            Some(401),
            "strict policy must reject Refresh with an expired token"
        );
    }

    /// cap: granted lifetimes are clamped to the token's remaining validity.
    #[tokio::test]
    async fn test_cap_policy_clamps_lifetime_to_token_expiry() {
        let realm = "test-realm".to_string();
        let (server, manager) = ephemeral_server(&realm, ExpiredTokenPolicy::Cap);
        let client_addr: SocketAddr = "127.0.0.1:51006".parse().unwrap();
        let (username, password, _) = manager.generate("alice", Some(3));

        let nonce = obtain_nonce(&server, client_addr).await;
        let allocated =
            allocate_with_retries(&server, client_addr, &nonce, &username, &realm, &password).await;
        let granted = lifetime_of(&allocated).expect("Allocate success carries LIFETIME");
        assert!(
            granted >= 1 && granted <= 3,
            "cap policy must clamp granted lifetime to token validity, got {}",
            granted
        );

        // Refresh also clamps, even when the request asks for more.
        let refresh = build_authenticated_refresh_request(
            [7; 12],
            600,
            &username,
            &realm,
            &nonce,
            &password,
        );
        let response = process_message(refresh, &server, client_addr, None).await.unwrap();
        let parsed = Message::parse(&response).unwrap();
        assert_eq!(parsed.header.event_type, EventType::Success);
        let granted = lifetime_of(&parsed).expect("Refresh success carries LIFETIME");
        assert!(
            granted >= 1 && granted <= 3,
            "cap policy must clamp Refresh lifetime to token validity, got {}",
            granted
        );
    }

    /// An unknown/invalid nonce yields 438 Stale Nonce with a fresh nonce.
    #[tokio::test]
    async fn test_invalid_nonce_returns_438_with_fresh_nonce() {
        let realm = "test-realm".to_string();
        let (server, manager) = ephemeral_server(&realm, ExpiredTokenPolicy::Renew);
        let client_addr: SocketAddr = "127.0.0.1:51007".parse().unwrap();
        let (username, password, _) = manager.generate("alice", Some(3600));

        let msg = build_authenticated_allocate_request(
            [3; 12],
            &username,
            &realm,
            "f00dbabe-f00dbabe-f00dbabe-f00dbabe",
            &password,
        );
        let response = process_message(msg, &server, client_addr, None).await.unwrap();
        let parsed = Message::parse(&response).unwrap();
        assert_eq!(parsed.header.event_type, EventType::Error);
        assert_eq!(error_code_of(&parsed), Some(438));
        assert!(
            parsed.get_attribute(Attribute::NONCE).is_some(),
            "438 response must carry a fresh nonce for transparent retry"
        );
    }

    /// Static (auth.users) and ephemeral credentials can coexist; the static
    /// exact-match user takes precedence.
    #[tokio::test]
    async fn test_static_user_coexists_with_ephemeral_credentials() {
        let realm = "test-realm".to_string();
        let (mut server, _manager) = ephemeral_server(&realm, ExpiredTokenPolicy::Renew);
        let auth_manager = Arc::new(AuthManager::new(realm.clone()));
        auth_manager.add_user(User {
            username: "bob".to_string(),
            password: "bob-password".to_string(),
            user_type: UserType::Fixed,
            created_at: 0,
            expires_at: None,
            max_allocations: 10,
            bandwidth_limit: None,
            ip_whitelist: None,
            max_allocation_duration_secs: None,
        });
        server.set_auth_manager(auth_manager);
        let client_addr: SocketAddr = "127.0.0.1:51008".parse().unwrap();

        let nonce = obtain_nonce(&server, client_addr).await;
        let parsed =
            allocate_with_retries(&server, client_addr, &nonce, "bob", &realm, "bob-password")
                .await;
        assert_eq!(parsed.header.event_type, EventType::Success);

        // Unknown static users must NOT fall through to any global password.
        let unknown = build_authenticated_allocate_request(
            [4; 12],
            "mallory",
            &realm,
            &nonce,
            "password", // the removed hardcoded global password
        );
        let response = process_message(unknown, &server, client_addr, None).await.unwrap();
        let parsed = Message::parse(&response).unwrap();
        assert_eq!(parsed.header.event_type, EventType::Error);
        assert_eq!(error_code_of(&parsed), Some(401));
    }

    // -------------------------------------------------------------------
    // Pacing report: log format + anti-flood caps
    // -------------------------------------------------------------------

    /// Captures tracing output on the current thread.
    #[derive(Clone, Default)]
    struct LogBuf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for LogBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuf {
        type Writer = LogBuf;
        fn make_writer(&'a self) -> LogBuf {
            self.clone()
        }
    }

    fn pacing_snap(pps: f64, burst_ratio: f64, zero_run: u32) -> crate::pacing::DirectionSnapshot {
        crate::pacing::DirectionSnapshot {
            packets: 100,
            bytes: 120_000,
            window_packets: 100,
            active_slots: 10,
            max_slot: 30,
            zero_run,
            pps,
            bps: pps * 1200.0,
            cv: 0.3,
            burst_ratio,
            recent: [0; crate::pacing::RECENT_SLOTS],
        }
    }

    fn conn(i: u8, rx_gap: u64, burst: f64) -> ConnPacing {
        ConnPacing {
            relayed_addr: format!("10.0.0.{i}:50000").parse().unwrap(),
            client_addr: format!("192.168.0.{i}:40000").parse().unwrap(),
            username: Some(format!("user{i}")),
            rx_gap_ms: rx_gap,
            tx_gap_ms: 0,
            rx: pacing_snap(50.0, burst, if burst > 5.0 { 3 } else { 0 }),
            tx: pacing_snap(50.0, 1.0, 0),
        }
    }

    #[test]
    fn pacing_report_has_bounded_output_and_a_summary() {
        let buf = LogBuf::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .finish();

        // 40 connections: 25 stalled (>300 ms gap) and 15 bursty (no stall).
        let mut conns: Vec<ConnPacing> = Vec::new();
        for i in 0..25u8 {
            conns.push(conn(i, 400, 1.0));
        }
        for i in 25..40u8 {
            conns.push(conn(i, 10, 8.0));
        }

        tracing::subscriber::with_default(subscriber, || {
            log_pacing_report(&conns, crate::pacing::monotonic_ms());
        });

        let out = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert_eq!(
            out.matches("[PACE] relay pacing summary").count(),
            1,
            "exactly one summary line per tick:\n{out}"
        );
        assert!(
            out.contains("gaps_over_300ms=25"),
            "summary must count every stalled connection:\n{out}"
        );
        assert_eq!(
            out.matches("[PACE-STALL]").count(),
            PACING_MAX_DETAIL_LINES,
            "stall detail lines must be capped:\n{out}"
        );
        assert_eq!(
            out.matches("[PACE] bursty relay connection").count(),
            PACING_MAX_DETAIL_LINES,
            "burst detail lines must be capped:\n{out}"
        );
        assert!(out.contains("direction=\"rx\""), "direction field:\n{out}");
        assert!(out.contains("slots_100ms="), "bucket series:\n{out}");

        // Worst case: every connection stalled. Only WARN is enabled here, so
        // this also proves the summary is info-level and the detail is not.
        let all_stalled: Vec<ConnPacing> = (0..50u8).map(|i| conn(i, 500, 1.0)).collect();
        let buf2 = LogBuf::default();
        let subscriber2 = tracing_subscriber::fmt()
            .with_writer(buf2.clone())
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(subscriber2, || {
            log_pacing_report(&all_stalled, crate::pacing::monotonic_ms());
        });
        let out2 = String::from_utf8(buf2.0.lock().unwrap().clone()).unwrap();
        assert_eq!(
            out2.matches("[PACE-STALL]").count(),
            PACING_MAX_DETAIL_LINES
        );
        assert!(
            !out2.contains("relay pacing summary"),
            "summary must stay at info level:\n{out2}"
        );
    }

    #[tokio::test]
    async fn allocation_lifetime_floor_preserves_limits_and_explicit_release() {
        let server = TurnServer::with_limits(Ipv4Addr::LOCALHOST, "floor-test".into(), None, Some(14_400), None);
        assert_eq!(server.allocation_table.effective_allocation_lifetime(Some(600)), 600);
        assert!(server.set_min_allocation_duration_secs(Some(14_401)).await.is_err());
        server.set_min_allocation_duration_secs(Some(14_400)).await.unwrap();
        assert_eq!(server.allocation_table.effective_allocation_lifetime(Some(600)), 14_400);
        assert_eq!(server.allocation_table.effective_allocation_lifetime(Some(28_800)), 14_400);
        assert_eq!(server.allocation_table.effective_allocation_lifetime(Some(0)), 0);
    }

}
