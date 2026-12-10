use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Debug, Deserialize, Serialize)]
pub struct Config {
    pub server: ServerConfig,
    #[serde(default)]
    pub http: Option<HttpConfig>,
    pub auth: AuthConfig,
    #[serde(default)]
    pub log: LogConfig,
    /// State persistence across restarts. Disabled by default: when enabled,
    /// active UDP allocations / channel bindings / nonces / lifetime counters
    /// are checkpointed to a JSON file so a restart (docker stop, systemd
    /// restart, SIGUSR2) resumes sessions instead of dropping them.
    #[serde(default)]
    pub persist: PersistConfig,
}

/// `[persist]` configuration: restart state persistence.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq)]
pub struct PersistConfig {
    /// Master switch. `false` (default) keeps the pre-persistence behavior:
    /// restarts drop all in-memory sessions.
    #[serde(default)]
    pub enabled: bool,
    /// Path of the state file (written atomically). In container deployments
    /// this must live on a persistent volume (e.g. `/var/lib/miuturn`).
    #[serde(default = "PersistConfig::default_path")]
    pub path: String,
    /// How often (seconds) to checkpoint state while running. Checkpoints
    /// where nothing changed are skipped. A final save always happens on
    /// SIGINT / SIGTERM / SIGUSR2.
    #[serde(default = "PersistConfig::default_checkpoint_interval_secs")]
    pub checkpoint_interval_secs: u64,
}

impl PersistConfig {
    fn default_path() -> String {
        "/var/lib/miuturn/state.json".to_string()
    }

    fn default_checkpoint_interval_secs() -> u64 {
        30
    }
}

impl Default for PersistConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: Self::default_path(),
            checkpoint_interval_secs: Self::default_checkpoint_interval_secs(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct ServerConfig {
    pub realm: String,
    /// Static relay address or fallback for `auto_external_ip`.
    /// May be omitted when startup discovery supplies the address.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub external_ip: String,
    /// Optional HTTP(S) endpoint that reports the machine's public IPv4
    /// address, fetched once at startup (e.g. `"https://ifconfig.me"`), or an
    /// environment-variable reference (`"$IP_URL"` / `"${IP_URL}"`).
    /// On failure the server uses `external_ip` if one is configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_external_ip: Option<String>,
    #[serde(default)]
    pub relay_bind_ip: Option<String>,
    pub start_port: u16,
    pub end_port: u16,
    pub listening: Vec<ListenConfig>,
    pub max_concurrent_allocations: Option<usize>,
    pub max_bandwidth_bytes_per_sec: Option<u64>,
    pub max_allocation_duration_secs: Option<u32>,
    /// Minimum nonzero Allocate/Refresh lifetime, disabled by default.
    #[serde(default)]
    pub min_allocation_duration_secs: Option<u32>,
    #[serde(default = "ServerConfig::default_stats_dump_interval_secs")]
    pub stats_dump_interval_secs: u64,
    #[serde(default = "ServerConfig::default_stats_dump_skip_if_no_change")]
    pub stats_dump_skip_if_no_change: bool,
    #[serde(default = "ServerConfig::default_server_name")]
    pub server_name: String,
    /// When `true`, enforce RFC 5766 §10 permission checks on the peer→relay
    /// direction: packets from an IP that has no TURN permission are dropped.
    /// When `false` (default, matches the pre-0.2.0 behavior), peer→client
    /// traffic is relayed without a source-IP permission check so clients that
    /// only create permissions for private/host peer addresses still receive
    /// media arriving from the peer's public address.
    #[serde(default)]
    pub relay_enforce_peer_permissions: bool,
}

impl ServerConfig {
    fn default_stats_dump_interval_secs() -> u64 {
        30
    }

    fn default_stats_dump_skip_if_no_change() -> bool {
        true
    }

    fn default_server_name() -> String {
        format!("{}/{}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"))
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct ListenConfig {
    pub protocol: String,
    pub address: String,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct HttpConfig {
    pub address: String,
    /// Enable TURN REST API for WebRTC credential generation
    pub turn_rest_enabled: Option<bool>,
    /// Secret key for TURN REST API HMAC authentication
    pub turn_rest_secret: Option<String>,
    /// Default lifetime for TURN REST credentials in seconds
    pub turn_rest_default_lifetime: Option<u64>,
    /// Admin console username (separate from auth.users)
    pub admin_username: Option<String>,
    /// Admin console password
    pub admin_password: Option<String>,
    /// Admin console ACL: list of allowed IPs/CIDRs (default: ["127.0.0.1"])
    #[serde(default = "HttpConfig::default_admin_acl")]
    pub admin_acl: Vec<String>,
    /// Trust X-Forwarded-For and X-Real-IP headers for admin ACL IP detection
    #[serde(default = "HttpConfig::default_trust_proxy")]
    pub trust_proxy: Option<bool>,
}

impl HttpConfig {
    fn default_admin_acl() -> Vec<String> {
        vec!["127.0.0.1".to_string()]
    }
    fn default_trust_proxy() -> Option<bool> {
        Some(false)
    }
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            address: "0.0.0.0:8080".to_string(),
            turn_rest_enabled: Some(false),
            turn_rest_secret: None,
            turn_rest_default_lifetime: Some(3600),
            admin_username: None,
            admin_password: None,
            admin_acl: Self::default_admin_acl(),
            trust_proxy: Self::default_trust_proxy(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct LogConfig {
    pub log_file: Option<String>,
    #[serde(default = "LogConfig::default_level")]
    pub log_level: String,
}

impl LogConfig {
    fn default_level() -> String {
        "info".to_string()
    }
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            log_file: None,
            log_level: Self::default_level(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct AuthConfig {
    /// Select shared-secret TURN authentication instead of stored passwords; startup only.
    #[serde(default)]
    pub use_auth_secret: bool,
    /// Shared secret required when use_auth_secret is enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    /// Default credential generation lifetime in seconds; defaults to 3600.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifetime: Option<u64>,
    #[serde(default)]
    pub users: Vec<UserConfig>,
    #[serde(default)]
    pub api_keys: HashMap<String, String>,
    #[serde(default)]
    pub acl_rules: Vec<AclRuleConfig>,
    /// Shared HMAC secret for TURN REST API ephemeral credentials
    /// (shared between an agent server and miuturn). Takes precedence over
    /// the legacy `http.turn_rest_secret`.
    #[serde(default)]
    pub shared_secret: Option<String>,
    /// Policy applied when an established allocation's ephemeral token has
    /// expired. Only relevant when `shared_secret` is configured.
    #[serde(default)]
    pub expired_token_policy: ExpiredTokenPolicy,
}

/// Policy for handling Refresh requests whose ephemeral (REST API) token
/// has already expired.
#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum ExpiredTokenPolicy {
    /// Token only gates new Allocate requests; established sessions renew
    /// indefinitely as long as the HMAC is valid (default).
    #[default]
    Renew,
    /// Expired tokens are rejected on every request (coturn behavior).
    Strict,
    /// Allocation lifetime is capped at the token expiry: granted lifetime =
    /// min(requested, token remaining seconds).
    Cap,
}

impl AuthConfig {
    /// Resolve the shared secret, preferring `auth.shared_secret` over the
    /// legacy `http.turn_rest_secret`.
    pub fn resolve_shared_secret(&self, http: Option<&HttpConfig>) -> Option<String> {
        if let Some(ref secret) = self.shared_secret {
            return Some(secret.clone());
        }
        http.and_then(|h| h.turn_rest_secret.clone())
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct UserConfig {
    pub username: String,
    pub password: String,
    pub user_type: String,
    pub expires_at: Option<u64>,
    pub max_allocations: Option<usize>,
    pub bandwidth_limit: Option<u64>,
    pub ip_whitelist: Option<Vec<String>>,
    pub max_allocation_duration_secs: Option<u32>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct AclRuleConfig {
    pub ip_range: String,
    pub action: String,
    pub priority: Option<u32>,
}

impl Config {
    pub fn load(path: PathBuf) -> Result<Self, Box<dyn std::error::Error>> {
        let content = std::fs::read_to_string(path)?;
        let config: Config = toml::from_str(&content)?;
        Ok(config)
    }

    pub fn save(&self, path: PathBuf) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let content = toml::to_string_pretty(self)?;
        std::fs::write(path, content)?;
        Ok(())
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            server: ServerConfig {
                realm: "miuturn".to_string(),
                external_ip: "0.0.0.0".to_string(),
                auto_external_ip: None,
                relay_bind_ip: None,
                start_port: 49152,
                end_port: 65535,
                listening: vec![
                    ListenConfig {
                        protocol: "udp".to_string(),
                        address: "0.0.0.0:3478".to_string(),
                    },
                    ListenConfig {
                        protocol: "tcp".to_string(),
                        address: "0.0.0.0:3478".to_string(),
                    },
                ],
                max_concurrent_allocations: None,
                max_bandwidth_bytes_per_sec: None,
                max_allocation_duration_secs: None,
                min_allocation_duration_secs: None,
                stats_dump_interval_secs: 30,
                stats_dump_skip_if_no_change: true,
                server_name: ServerConfig::default_server_name(),
                relay_enforce_peer_permissions: false,
            },
            http: None,
            log: LogConfig::default(),
            persist: PersistConfig::default(),
            auth: AuthConfig {
                use_auth_secret: false,
                secret: None,
                lifetime: None,
                users: vec![],
                api_keys: HashMap::new(),
                shared_secret: None,
                expired_token_policy: ExpiredTokenPolicy::default(),
                acl_rules: vec![AclRuleConfig {
                    ip_range: "0.0.0.0/0".to_string(),
                    action: "Allow".to_string(),
                    priority: Some(0),
                }],
            },
        }
    }
}

impl ListenConfig {
    pub fn addr(&self) -> SocketAddr {
        self.address.parse().unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_default() {
        let config = Config::default();
        assert_eq!(config.server.realm, "miuturn");
        assert_eq!(config.server.external_ip, "0.0.0.0");
        assert_eq!(config.server.relay_bind_ip, None);
        assert_eq!(config.server.start_port, 49152);
        assert_eq!(config.server.end_port, 65535);
        assert!(config.server.max_concurrent_allocations.is_none());
        assert!(config.server.auto_external_ip.is_none());
    }

    #[test]
    fn test_auto_external_ip_parses_and_is_optional() {
        let toml_content = r#"
[server]
realm = "r"
external_ip = "0.0.0.0"
auto_external_ip = "https://ifconfig.me"
start_port = 49152
end_port = 65535

[[server.listening]]
protocol = "udp"
address = "0.0.0.0:3478"

[auth]
users = []
"#;
        let config: Config = toml::from_str(toml_content).unwrap();
        assert_eq!(
            config.server.auto_external_ip.as_deref(),
            Some("https://ifconfig.me")
        );

        // Absent → None, and a default config round-trips without the field.
        let config2 = Config::default();
        let serialized = toml::to_string_pretty(&config2).unwrap();
        assert!(!serialized.contains("auto_external_ip"));
        let restored: Config = toml::from_str(&serialized).unwrap();
        assert!(restored.server.auto_external_ip.is_none());
    }

    #[test]
    fn test_http_config_default() {
        let http = HttpConfig::default();
        assert_eq!(http.address, "0.0.0.0:8080");
        assert_eq!(http.turn_rest_enabled, Some(false));
        assert_eq!(http.turn_rest_default_lifetime, Some(3600));
        assert!(http.turn_rest_secret.is_none());
    }

    #[test]
    fn test_config_toml_roundtrip() {
        let config = Config::default();
        let serialized = toml::to_string_pretty(&config).unwrap();
        let deserialized: Config = toml::from_str(&serialized).unwrap();
        assert_eq!(deserialized.server.realm, config.server.realm);
        assert_eq!(deserialized.server.external_ip, config.server.external_ip);
    }

    #[test]
    fn test_turn_rest_auth_secret_config() {
        let auth: AuthConfig = toml::from_str(
            "use_auth_secret = true\nsecret = 'auth-secret'\nlifetime = 7200",
        ).unwrap();
        assert!(auth.use_auth_secret);
        assert_eq!(auth.secret.as_deref(), Some("auth-secret"));
        assert_eq!(auth.lifetime, Some(7200));
        let serialized = toml::to_string(&auth).unwrap();
        assert!(serialized.contains("use_auth_secret = true"));
        let restored: AuthConfig = toml::from_str(&serialized).unwrap();
        assert_eq!(restored.use_auth_secret, auth.use_auth_secret);
        assert_eq!(restored.secret, auth.secret);
        assert_eq!(restored.lifetime, auth.lifetime);

        let auth: AuthConfig = toml::from_str("users = []").unwrap();
        assert!(!auth.use_auth_secret);
        assert!(auth.secret.is_none());
        assert!(auth.lifetime.is_none());
        let auth: AuthConfig = toml::from_str("use_auth_secret = true\nsecret = 'auth-secret'").unwrap();
        assert!(auth.use_auth_secret);
        assert!(auth.lifetime.is_none());
        assert!(toml::from_str::<AuthConfig>("use_auth_secret = 'auth-secret'").is_err());
    }

    #[test]
    fn test_config_with_turn_rest() {
        let toml_content = r#"
[server]
realm = "test-realm"
external_ip = "192.168.1.1"
relay_bind_ip = "0.0.0.0"
start_port = 49152
end_port = 65535
max_concurrent_allocations = 100
max_allocation_duration_secs = 600

[[server.listening]]
protocol = "udp"
address = "0.0.0.0:3478"

[[server.listening]]
protocol = "tcp"
address = "0.0.0.0:3478"

[http]
address = "0.0.0.0:8080"
turn_rest_enabled = true
turn_rest_secret = "my-secret-key"
turn_rest_default_lifetime = 7200

[auth]
users = []

[auth.api_keys]
key1 = "user1"

[[auth.acl_rules]]
ip_range = "0.0.0.0/0"
action = "Allow"
priority = 0
"#;
        let config: Config = toml::from_str(toml_content).unwrap();
        assert_eq!(config.server.realm, "test-realm");
        assert_eq!(config.server.external_ip, "192.168.1.1");
        assert_eq!(config.server.relay_bind_ip.as_deref(), Some("0.0.0.0"));
        assert_eq!(config.http.as_ref().unwrap().turn_rest_enabled, Some(true));
        assert_eq!(
            config.http.as_ref().unwrap().turn_rest_secret,
            Some("my-secret-key".to_string())
        );
        assert_eq!(
            config.http.as_ref().unwrap().turn_rest_default_lifetime,
            Some(7200)
        );
        assert_eq!(config.auth.api_keys.get("key1"), Some(&"user1".to_string()));
    }

    #[test]
    fn test_listen_config_addr() {
        let config = ListenConfig {
            protocol: "udp".to_string(),
            address: "192.168.1.1:3478".to_string(),
        };
        let addr = config.addr();
        assert_eq!(addr.port(), 3478);
    }

    #[test]
    fn test_user_config() {
        let user = UserConfig {
            username: "testuser".to_string(),
            password: "testpass".to_string(),
            user_type: "fixed".to_string(),
            expires_at: Some(9999999999),
            max_allocations: Some(5),
            bandwidth_limit: Some(1000000),
            ip_whitelist: None,
            max_allocation_duration_secs: Some(600),
        };
        assert_eq!(user.username, "testuser");
        assert_eq!(user.user_type, "fixed");
        assert!(user.expires_at.is_some());
    }

    #[test]
    fn test_acl_rule_config() {
        let rule = AclRuleConfig {
            ip_range: "10.0.0.0/8".to_string(),
            action: "Allow".to_string(),
            priority: Some(10),
        };
        assert_eq!(rule.ip_range, "10.0.0.0/8");
        assert_eq!(rule.action, "Allow");
        assert_eq!(rule.priority, Some(10));
    }

    #[test]
    fn test_config_toml_with_full_user_config() {
        let toml_content = r#"
[server]
realm = "test-realm"
external_ip = "192.168.1.1"
start_port = 49152
end_port = 65535

[[server.listening]]
protocol = "udp"
address = "0.0.0.0:3478"

[http]
address = "0.0.0.0:8080"

[[auth.users]]
username = "fulluser"
password = "secret"
user_type = "fixed"
max_allocations = 5
bandwidth_limit = 1048576
max_allocation_duration_secs = 600
ip_whitelist = ["192.168.1.0/24", "10.0.0.1"]

[auth.api_keys]

[[auth.acl_rules]]
ip_range = "0.0.0.0/0"
action = "Allow"
priority = 0
"#;
        let config: Config = toml::from_str(toml_content).unwrap();
        assert_eq!(config.auth.users.len(), 1);
        let user = &config.auth.users[0];
        assert_eq!(user.username, "fulluser");
        assert_eq!(user.bandwidth_limit, Some(1048576));
        assert_eq!(user.max_allocation_duration_secs, Some(600));
        assert_eq!(user.ip_whitelist.as_ref().unwrap().len(), 2);
        assert!(
            user.ip_whitelist
                .as_ref()
                .unwrap()
                .contains(&"192.168.1.0/24".to_string())
        );
    }

    #[test]
    fn test_user_config_with_minimal_fields() {
        let user = UserConfig {
            username: "minimal".to_string(),
            password: "pass".to_string(),
            user_type: "temporary".to_string(),
            expires_at: None,
            max_allocations: None,
            bandwidth_limit: None,
            ip_whitelist: None,
            max_allocation_duration_secs: None,
        };
        assert_eq!(user.username, "minimal");
        assert!(user.bandwidth_limit.is_none());
        assert!(user.ip_whitelist.is_none());
        assert!(user.max_allocation_duration_secs.is_none());
    }

    #[test]
    fn test_user_config_serialize_to_toml() {
        let user = UserConfig {
            username: "test".to_string(),
            password: "pass".to_string(),
            user_type: "fixed".to_string(),
            expires_at: Some(1234567890),
            max_allocations: Some(10),
            bandwidth_limit: Some(2097152),
            ip_whitelist: Some(vec!["192.168.0.0/16".to_string()]),
            max_allocation_duration_secs: Some(1800),
        };
        let toml = toml::to_string(&user).unwrap();
        assert!(toml.contains("bandwidth_limit = 2097152"));
        assert!(toml.contains("max_allocation_duration_secs = 1800"));
        assert!(toml.contains("\"192.168.0.0/16\""));
    }

    #[test]
    fn test_user_config_empty_ip_whitelist() {
        let toml_content = r#"
username = "nowhitelist"
password = "pass"
user_type = "fixed"
ip_whitelist = []
"#;
        let user: UserConfig = toml::from_str(toml_content).unwrap();
        assert_eq!(user.ip_whitelist.as_ref().unwrap().len(), 0);
    }

    #[test]
    fn test_server_config_relay_enforce_peer_permissions_default_false() {
        // The field is optional: absent → default false (lenient).
        let config: Config = toml::from_str(
            r#"
[server]
realm = "r"
external_ip = "127.0.0.1"
start_port = 49152
end_port = 65535

[[server.listening]]
protocol = "udp"
address = "0.0.0.0:3478"

[auth]
users = []
"#,
        )
        .unwrap();
        assert!(!config.server.relay_enforce_peer_permissions);
    }

    #[test]
    fn test_server_config_relay_enforce_peer_permissions_parse() {
        let config: Config = toml::from_str(
            r#"
[server]
realm = "r"
external_ip = "127.0.0.1"
start_port = 49152
end_port = 65535
relay_enforce_peer_permissions = true

[[server.listening]]
protocol = "udp"
address = "0.0.0.0:3478"

[auth]
users = []
"#,
        )
        .unwrap();
        assert!(config.server.relay_enforce_peer_permissions);

        let default = Config::default();
        assert!(!default.server.relay_enforce_peer_permissions);
    }

    #[test]
    fn test_auth_shared_secret_and_policy() {
        let toml_content = r#"
[server]
realm = "test-realm"
external_ip = "192.168.1.1"
start_port = 49152
end_port = 65535

[[server.listening]]
protocol = "udp"
address = "0.0.0.0:3478"

[auth]
shared_secret = "top-secret"
expired_token_policy = "cap"
"#;
        let config: Config = toml::from_str(toml_content).unwrap();
        assert_eq!(
            config.auth.shared_secret.as_deref(),
            Some("top-secret"),
        );
        assert_eq!(config.auth.expired_token_policy, ExpiredTokenPolicy::Cap);
        // No http section: resolution falls back to the auth key.
        assert_eq!(
            config.auth.resolve_shared_secret(config.http.as_ref()).as_deref(),
            Some("top-secret"),
        );
    }

    #[test]
    fn test_expired_token_policy_defaults_to_renew() {
        let toml_content = r#"
[server]
realm = "r"
external_ip = "0.0.0.0"
start_port = 49152
end_port = 65535

[[server.listening]]
protocol = "udp"
address = "0.0.0.0:3478"

[auth]
"#;
        let config: Config = toml::from_str(toml_content).unwrap();
        assert_eq!(config.auth.expired_token_policy, ExpiredTokenPolicy::Renew);
    }

    #[test]
    fn test_shared_secret_precedence_over_legacy_key() {
        let toml_content = r#"
[server]
realm = "r"
external_ip = "0.0.0.0"
start_port = 49152
end_port = 65535

[[server.listening]]
protocol = "udp"
address = "0.0.0.0:3478"

[http]
address = "0.0.0.0:8080"
turn_rest_secret = "legacy-secret"

[auth]
shared_secret = "new-secret"
"#;
        let config: Config = toml::from_str(toml_content).unwrap();
        assert_eq!(
            config.auth.resolve_shared_secret(config.http.as_ref()).as_deref(),
            Some("new-secret"),
        );

        // Without auth.shared_secret, the legacy key is used.
        let toml_no_auth_secret = toml_content.replace("shared_secret = \"new-secret\"", "");
        let config2: Config = toml::from_str(&toml_no_auth_secret).unwrap();
        assert_eq!(
            config2.auth.resolve_shared_secret(config2.http.as_ref()).as_deref(),
            Some("legacy-secret"),
        );
    }

    #[test]
    fn test_invalid_expired_token_policy_rejected() {
        let toml_content = r#"
[server]
realm = "r"
external_ip = "0.0.0.0"
start_port = 49152
end_port = 65535

[[server.listening]]
protocol = "udp"
address = "0.0.0.0:3478"

[auth]
expired_token_policy = "bogus"
"#;
        assert!(toml::from_str::<Config>(toml_content).is_err());
    }
}
