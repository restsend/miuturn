//! Startup public-IP discovery for `server.auto_external_ip`.
//!
//! Only plain HTTP(S) "what is my IP" endpoints are supported, e.g.
//!
//! ```toml
//! [server]
//! auto_external_ip = "https://ifconfig.me"
//! external_ip = "0.0.0.0"   # fallback when discovery fails
//! ```
//!
//! The response body is scanned for the first IPv4 literal, so both plain-text
//! endpoints (`1.2.3.4`) and JSON endpoints (`{"ip":"1.2.3.4"}`) work.
//! The spec may also be an environment-variable reference such as `"$IP_URL"`
//! or `"${IP_URL}"`, expanded once at startup.
//!
//! Startup discovery makes one HTTP/1.1 GET without following redirects.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{Request, client::conn::http1, header};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

/// Total time budget for one discovery request (DNS + connect + TLS + body).
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Stop buffering responses larger than this; a public-IP endpoint returns a
/// few bytes, anything bigger is not something we should scan anyway.
const MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// Resolve the public IPv4 address advertised in `server.auto_external_ip`.
///
/// `spec` is an `http://` / `https://` URL, a literal IPv4 address, or an
/// environment-variable reference (`"$NAME"` / `"${NAME}"`) whose value is one
/// of those. The first IPv4 literal in the response body is returned. Errors
/// are human-readable; startup can fall back to `server.external_ip` when a
/// static address is configured.
pub async fn resolve(spec: &str) -> Result<Ipv4Addr, String> {
    resolve_with_env(spec, |name| std::env::var(name).ok()).await
}

async fn resolve_with_env(
    spec: &str,
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<Ipv4Addr, String> {
    let spec = expand_env_with(spec, &lookup)?;
    let spec = spec.trim();
    if spec.is_empty() {
        return Err("auto_external_ip is empty".to_string());
    }

    // Allow pinning a literal IP in the same field for symmetry.
    if let Ok(ip) = spec.parse::<Ipv4Addr>() {
        return if ip.is_unspecified() {
            Err("auto_external_ip must not be 0.0.0.0".to_string())
        } else {
            Ok(ip)
        };
    }

    let url = Url::parse(spec)?;

    let body = tokio::time::timeout(REQUEST_TIMEOUT, fetch(&url))
        .await
        .map_err(|_| format!("GET {spec} timed out after {REQUEST_TIMEOUT:?}"))??;

    extract_ipv4(&body).ok_or_else(|| {
        format!(
            "no IPv4 address found in response from {spec} (body: {})",
            preview(&body)
        )
    })
}

/// Expand a whole-value environment reference: `"$NAME"` or `"${NAME}"`.
///
/// Anything else (URLs, IP literals, strings containing `$` elsewhere) is
/// returned unchanged. Missing or empty variables are reported as errors so a
/// typo in the config surfaces as a startup warning instead of a silent
/// fallback.
pub fn expand_env(spec: &str) -> Result<String, String> {
    expand_env_with(spec, &|name| std::env::var(name).ok())
}

fn expand_env_with(spec: &str, lookup: &impl Fn(&str) -> Option<String>) -> Result<String, String> {
    let spec = spec.trim();
    let name = if let Some(name) = spec.strip_prefix("${").and_then(|rest| rest.strip_suffix('}'))
    {
        name
    } else if let Some(name) = spec.strip_prefix('$') {
        name
    } else {
        return Ok(spec.to_string());
    };

    // Only treat `$NAME` as a variable when NAME looks like a variable name;
    // otherwise let normal URL parsing produce the error.
    let valid_name = !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !valid_name {
        return Ok(spec.to_string());
    }

    match lookup(name) {
        Some(value) if value.trim().is_empty() => Err(format!(
            "environment variable {name} is set but empty (auto_external_ip = {spec:?})"
        )),
        Some(value) => Ok(value),
        None => Err(format!(
            "environment variable {name} is not set (auto_external_ip = {spec:?})"
        )),
    }
}

/// Find the first valid IPv4 literal in `body`.
///
/// Splitting on every character that cannot be part of an address keeps this
/// tolerant of plain text (`"1.2.3.4\n"`), JSON (`{"ip":"1.2.3.4"}`) and
/// endpoints that wrap the address in extra prose.
pub fn extract_ipv4(body: &str) -> Option<Ipv4Addr> {
    body.split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .filter(|token| !token.is_empty())
        .find_map(|token| token.parse::<Ipv4Addr>().ok())
        .filter(|ip| !ip.is_unspecified())
}

#[derive(Debug, PartialEq)]
struct Url {
    tls: bool,
    host: String,
    port: u16,
    /// Path plus query, always starting with `/`.
    path: String,
}

impl Url {
    fn parse(spec: &str) -> Result<Self, String> {
        let (tls, rest) = match spec.split_once("://") {
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") => (false, rest),
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("https") => (true, rest),
            _ => {
                return Err(format!(
                    "unsupported auto_external_ip {spec:?}: expected an http:// or https:// URL"
                ));
            }
        };
        let default_port = if tls { 443 } else { 80 };

        let (authority, path) = match rest.find(['/', '?', '#']) {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };

        // Drop optional userinfo; credentials in this URL are not meaningful.
        let authority = authority.rsplit('@').next().unwrap_or(authority);
        if authority.is_empty() {
            return Err(format!("auto_external_ip {spec:?} has no host"));
        }

        // Authority is either `host[:port]` or `[ipv6][:port]`.
        let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
            let (host, after) = rest
                .split_once(']')
                .ok_or_else(|| format!("auto_external_ip {spec:?} has an unterminated IPv6 host"))?;
            let port = match after {
                "" => default_port,
                _ => after
                    .strip_prefix(':')
                    .ok_or_else(|| format!("auto_external_ip {spec:?} has an invalid authority"))?
                    .parse::<u16>()
                    .map_err(|_| format!("auto_external_ip {spec:?} has an invalid port"))?,
            };
            (host, port)
        } else {
            match authority.rsplit_once(':') {
                Some((host, port)) => {
                    let port = port
                        .parse::<u16>()
                        .map_err(|_| format!("auto_external_ip {spec:?} has an invalid port"))?;
                    (host, port)
                }
                None => (authority, default_port),
            }
        };
        if host.is_empty() {
            return Err(format!("auto_external_ip {spec:?} has no host"));
        }

        let path = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };

        Ok(Self {
            tls,
            host: host.to_string(),
            port,
            path,
        })
    }

    fn host_header(&self) -> String {
        let default_port = if self.tls { 443 } else { 80 };
        if self.host.contains(':') {
            // IPv6 literal.
            if self.port == default_port {
                format!("[{}]", self.host)
            } else {
                format!("[{}]:{}", self.host, self.port)
            }
        } else if self.port == default_port {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

async fn fetch(url: &Url) -> Result<String, String> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((url.host.as_str(), url.port))
        .await
        .map_err(|e| format!("resolving {}: {e}", url.host))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("resolving {}: no addresses", url.host));
    }

    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(stream) => {
                return if url.tls {
                    fetch_tls(stream, url).await
                } else {
                    fetch_http(stream, url).await
                };
            }
            Err(e) => last_err = Some(format!("connecting to {addr}: {e}")),
        }
    }
    Err(last_err.unwrap_or_else(|| "no address to connect to".to_string()))
}

async fn fetch_tls(stream: TcpStream, url: &Url) -> Result<String, String> {
    let roots: rustls::RootCertStore = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));

    let server_name = match url.host.parse::<IpAddr>() {
        Ok(ip) => rustls::pki_types::ServerName::IpAddress(ip.into()),
        Err(_) => rustls::pki_types::ServerName::try_from(url.host.clone())
            .map_err(|e| format!("invalid TLS server name {:?}: {e}", url.host))?,
    };

    let stream = connector
        .connect(server_name, stream)
        .await
        .map_err(|e| format!("TLS handshake with {} failed: {e}", url.host))?;
    fetch_http(stream, url).await
}

async fn fetch_http<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    url: &Url,
) -> Result<String, String> {
    let request = Request::get(&url.path)
        .header(header::HOST, url.host_header())
        .header(
            header::USER_AGENT,
            concat!("miuturn/", env!("CARGO_PKG_VERSION")),
        )
        .header(header::ACCEPT, "*/*")
        .header(header::CONNECTION, "close")
        .body(Empty::<Bytes>::new())
        .map_err(|err| format!("building request: {err}"))?;
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|err| format!("opening HTTP connection: {err}"))?;

    let read = async move {
        let response = sender
            .send_request(request)
            .await
            .map_err(|err| format!("sending request: {err}"))?;
        let (parts, body) = response.into_parts();
        let status = parts.status;
        if status.is_redirection()
            && let Some(location) = parts
                .headers
                .get(header::LOCATION)
                .and_then(|value| value.to_str().ok())
        {
            return Err(format!(
                "endpoint returned HTTP {} redirect to {location}; \
                 set auto_external_ip to that https:// URL",
                status.as_u16()
            ));
        }

        let body = Limited::new(body, MAX_RESPONSE_BYTES)
            .collect()
            .await
            .map_err(|err| format!("reading response: {err}"))?
            .to_bytes();
        let body = String::from_utf8_lossy(&body);
        if !status.is_success() {
            return Err(format!(
                "endpoint returned HTTP {} (body: {})",
                status.as_u16(),
                preview(&body)
            ));
        }
        Ok(body.into_owned())
    };

    // Drive the connection and read its decoded body within the same timeout.
    tokio::select! {
        result = read => result,
        Err(err) = connection => Err(format!("HTTP connection failed: {err}")),
    }
}

fn preview(body: &str) -> String {
    const MAX: usize = 200;
    let trimmed = body.trim();
    if trimmed.chars().count() <= MAX {
        trimmed.to_string()
    } else {
        let cut: String = trimmed.chars().take(MAX).collect();
        format!("{cut}…")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn extract_ipv4_plain_text() {
        assert_eq!(
            extract_ipv4("203.0.113.7\n"),
            Some(Ipv4Addr::new(203, 0, 113, 7))
        );
    }

    #[test]
    fn extract_ipv4_json() {
        assert_eq!(
            extract_ipv4(r#"{"ip":"198.51.100.42","country":"XX"}"#),
            Some(Ipv4Addr::new(198, 51, 100, 42))
        );
    }

    #[test]
    fn extract_ipv4_skips_invalid_tokens() {
        // "1.2.3" is not a valid IPv4 literal; the next candidate wins.
        assert_eq!(
            extract_ipv4("version 1.2.3 from 192.0.2.9"),
            Some(Ipv4Addr::new(192, 0, 2, 9))
        );
    }

    #[test]
    fn extract_ipv4_missing() {
        assert_eq!(extract_ipv4("no address here"), None);
        assert_eq!(extract_ipv4("0.0.0.0"), None);
    }

    #[test]
    fn url_parse_defaults() {
        assert_eq!(
            Url::parse("https://ifconfig.me").unwrap(),
            Url {
                tls: true,
                host: "ifconfig.me".to_string(),
                port: 443,
                path: "/".to_string(),
            }
        );
        assert_eq!(
            Url::parse("http://example.com/ip?format=text").unwrap(),
            Url {
                tls: false,
                host: "example.com".to_string(),
                port: 80,
                path: "/ip?format=text".to_string(),
            }
        );
        assert_eq!(
            Url::parse("https://127.0.0.1:8443/ip").unwrap(),
            Url {
                tls: true,
                host: "127.0.0.1".to_string(),
                port: 8443,
                path: "/ip".to_string(),
            }
        );
    }

    #[test]
    fn url_parse_rejects_other_schemes() {
        let err = Url::parse("stun:stun.example.com:3478").unwrap_err();
        assert!(err.contains("http://"), "unexpected error: {err}");
        assert!(Url::parse("https://").is_err());
        assert!(Url::parse("https://example.com:notaport/ip").is_err());
    }

    #[test]
    fn host_header_includes_non_default_port_only() {
        assert_eq!(
            Url::parse("https://ifconfig.me/ip").unwrap().host_header(),
            "ifconfig.me"
        );
        assert_eq!(
            Url::parse("http://ifconfig.me:8080/ip")
                .unwrap()
                .host_header(),
            "ifconfig.me:8080"
        );
    }

    #[test]
    fn url_parse_ipv6_host() {
        let url = Url::parse("https://[2001:db8::1]:8443/ip").unwrap();
        assert_eq!(url.host, "2001:db8::1");
        assert_eq!(url.port, 8443);
        assert_eq!(url.path, "/ip");
        assert_eq!(url.host_header(), "[2001:db8::1]:8443");

        let url = Url::parse("https://[2001:db8::1]").unwrap();
        assert_eq!(url.host_header(), "[2001:db8::1]");
    }

    #[tokio::test]
    async fn resolve_rejects_non_http_spec() {
        let err = resolve("stun:stun.example.com:3478").await.unwrap_err();
        assert!(err.contains("http://"), "unexpected error: {err}");
    }

    #[test]
    fn expand_env_forms() {
        let lookup = |name: &str| match name {
            "IP_URL" => Some("https://ifconfig.me".to_string()),
            _ => None,
        };
        assert_eq!(
            expand_env_with("$IP_URL", &lookup).unwrap(),
            "https://ifconfig.me"
        );
        assert_eq!(
            expand_env_with("${IP_URL}", &lookup).unwrap(),
            "https://ifconfig.me"
        );
        // Non-references pass through unchanged.
        assert_eq!(
            expand_env_with(" https://ifconfig.me ", &lookup).unwrap(),
            "https://ifconfig.me"
        );
        assert_eq!(expand_env_with("203.0.113.1", &lookup).unwrap(), "203.0.113.1");

        let err = expand_env_with("$MISSING", &lookup).unwrap_err();
        assert!(err.contains("MISSING"), "unexpected error: {err}");

        let empty = |_: &str| Some("   ".to_string());
        let err = expand_env_with("$EMPTY", &empty).unwrap_err();
        assert!(err.contains("empty"), "unexpected error: {err}");
    }

    #[test]
    fn expand_env_ignores_non_variable_dollar_forms() {
        let lookup = |name: &str| Some(format!("value-{name}"));
        for spec in ["$", "${}", "https://example.com/$PATH", "a$B"] {
            assert_eq!(
                expand_env_with(spec, &lookup).unwrap(),
                spec,
                "should not expand {spec:?}"
            );
        }
    }

    #[tokio::test]
    async fn resolve_expands_env_reference() {
        let url = mock_http_server("200 OK", "203.0.113.8\n").await;
        let lookup = move |name: &str| (name == "IP_URL").then(|| url.clone());
        assert_eq!(
            resolve_with_env("$IP_URL", lookup).await.unwrap(),
            Ipv4Addr::new(203, 0, 113, 8)
        );
    }

    #[tokio::test]
    async fn resolve_accepts_literal_ip() {
        assert_eq!(
            resolve(" 203.0.113.1 ").await.unwrap(),
            Ipv4Addr::new(203, 0, 113, 1)
        );
    }

    #[tokio::test]
    async fn resolve_rejects_unspecified_ipv4() {
        assert!(resolve("0.0.0.0").await.is_err());
    }

    /// Spawn a one-shot HTTP server that answers with `status` and `body`.
    async fn mock_http_server(status: &'static str, body: &'static str) -> String {
        mock_http_raw(format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ))
        .await
    }

    /// Spawn a one-shot HTTP server that answers with a verbatim response.
    async fn mock_http_raw(response: String) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 1024];
            let _ = socket.read(&mut request).await.unwrap();
            let _ = socket.write_all(response.as_bytes()).await;
            let _ = socket.shutdown().await;
        });
        format!("http://{addr}/ip")
    }

    #[tokio::test]
    async fn resolve_fetches_ip_from_http_endpoint() {
        let url = mock_http_server("200 OK", "203.0.113.7\n").await;
        assert_eq!(resolve(&url).await.unwrap(), Ipv4Addr::new(203, 0, 113, 7));
    }

    #[tokio::test]
    async fn resolve_handles_chunked_response() {
        let url = mock_http_raw(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
             9\r\n203.0.113\r\n3\r\n.5\n\r\n0\r\n\r\n"
                .to_string(),
        )
        .await;
        assert_eq!(resolve(&url).await.unwrap(), Ipv4Addr::new(203, 0, 113, 5));
    }

    #[tokio::test]
    async fn resolve_reports_http_error_status() {
        let url = mock_http_server("503 Service Unavailable", "try later").await;
        let err = resolve(&url).await.unwrap_err();
        assert!(err.contains("503"), "unexpected error: {err}");
    }

    #[tokio::test]
    async fn resolve_reports_redirect_target() {
        let url = mock_http_raw(
            "HTTP/1.1 301 Moved Permanently\r\nLocation: https://ifconfig.me/ip\r\n\
             Content-Length: 0\r\nConnection: close\r\n\r\n"
                .to_string(),
        )
        .await;
        let err = resolve(&url).await.unwrap_err();
        assert!(err.contains("301"), "unexpected error: {err}");
        assert!(
            err.contains("https://ifconfig.me/ip"),
            "redirect target should be reported: {err}"
        );
    }
}
