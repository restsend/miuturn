# miuturn

A high-performance TURN server written in Rust.

![Admin Console](admin.png)

## Features

- **STUN/TURN Protocol Support**: RFC 5389/5766 compliant
- **Web Admin Console**: Built-in HTTP admin UI with real-time metrics dashboard
- **TURN REST API**: WebRTC credential generation with HMAC authentication
- **Shared-Secret Auth**: coturn-style ephemeral credentials (`expiry:user` + HMAC-SHA1), validated on the TURN port itself
- **User Management**: Fixed, temporary, and API key users with per-user limits
- **ACL Rules**: IP-based access control with priority ordering
- **Real-time Metrics**: Live throughput and active allocations charts
- **Config Persistence**: UI changes auto-save to TOML
- **Session Persistence Across Restarts**: allocations, channel bindings and nonces survive SIGTERM/SIGUSR2 restarts (`[persist]`)
- **Prometheus Metrics**: Built-in metrics export
- **TCP & UDP**: Dual protocol support

## Quick Start

### Binary

```bash
cargo build --release
./target/release/miuturn
```

### Docker

#### Using Pre-built Image (Recommended)

```bash
docker run -p 3478:3478 -p 3478:3478/udp -p 8080:8080 docker.cnb.cool/miuda.ai/miuturn:latest
```

#### Build from Source

```bash
docker build -t miuturn .
docker run -p 3478:3478 -p 3478:3478/udp -p 8080:8080 miuturn
```

## Configuration

Create `miuturn.toml`:

```toml
[server]
realm = "miuturn"
external_ip = "YOUR PUBLIC IP HERE"
# Optional: discover the public IPv4 at startup instead of hardcoding it.
# Fetched once from an http(s) endpoint; on failure external_ip is used.
#auto_external_ip = "https://ifconfig.me"
# Or read the URL/IP from an environment variable:
#auto_external_ip = "$PUBLIC_IP_ENDPOINT"
relay_bind_ip = "0.0.0.0"
start_port = 49152
end_port = 65535
max_concurrent_allocations = 1000
max_bandwidth_bytes_per_sec = 10485760
max_allocation_duration_secs = 3600

[[server.listening]]
protocol = "udp"
address = "0.0.0.0:3478"

[[server.listening]]
protocol = "tcp"
address = "0.0.0.0:3478"

[http]
address = "0.0.0.0:8080"
# Admin console credentials (separate from TURN users)
admin_username = "admin"
admin_password = "changeme"
turn_rest_enabled = true
turn_rest_default_lifetime = 3600

[auth]
# Shared HMAC secret for ephemeral TURN credentials (see "Agent-issued tokens").
shared_secret = "your-secret-key"
# What happens when an established session outlives its token:
#   "renew"  - token only gates new Allocate requests (default)
#   "strict" - expired tokens are rejected on every request (coturn behavior)
#   "cap"    - allocation lifetime capped at the token expiry
expired_token_policy = "renew"

[[auth.users]]
username = "regular_user"
password = "userpass"
user_type = "fixed"
max_allocations = 5
bandwidth_limit = 1048576  # 1 MB/s limit
ip_whitelist = ["192.168.0.0/16"]

[[auth.users]]
username = "temp_user"
password = "temp123"
user_type = "temporary"
expires_at = 1735689600
max_allocations = 2

[auth.api_keys]
key1 = "admin"

[[auth.acl_rules]]
ip_range = "10.0.0.0/8"
action = "Allow"
priority = 10

[[auth.acl_rules]]
ip_range = "0.0.0.0/0"
action = "Deny"
priority = 1

# Optional: persist sessions across restarts (see "Persistence & Zero-Downtime
# Restarts"). In Docker the state directory MUST be a mounted volume.
# [persist]
# enabled = true
# path = "/var/lib/miuturn/state.json"
# checkpoint_interval_secs = 30
```

With `[auth].use_auth_secret = true` and a nonempty `[auth].secret`,
TURN protocol authentication uses only temporary credentials minted with that secret.
Stored user passwords are not accepted in this mode, including for usernames present
in `[[auth.users]]`. Set `use_auth_secret = false` or omit it to use stored-user authentication.
The optional `auth.lifetime` sets the credential manager's default generation lifetime
in seconds (3600 when omitted). Authentication checks the expiry embedded in the
provided username; this setting does not change credentials issued by RustPBX.
User/API management and ACL checks remain separate from this credential mode.
HTTP configuration is not required. The global password is used only by servers
without an auth manager.
The username is `<expiry Unix timestamp>:<user id>` and the password is the
standard padded Base64 encoding of `HMAC-SHA1(secret, username)`, compatible with
coturn's TURN REST convention. Expired credentials are rejected. TURN authentication
reads these authentication settings at startup; changing them requires restarting miuturn.
The HTTP credential endpoint uses its own `[http].turn_rest_secret` setting. If
you use that endpoint to issue credentials for this server, configure both secrets
with the same value.

This replaces the previous hex output. Update credential issuers together with
miuturn and fetch fresh credentials; previously issued hex passwords no longer work.

For RustPBX, configure its browser `/iceservers` endpoint with:

```toml
[[ice_servers]]
urls = ["turn:turn.example.com:3478", "turn:turn.example.com:3478?transport=tcp"]
secrete = "your-secret-key" # same as miuturn's [auth].secret
username = "rustpbx"
lifetime = 3600
```

Only temporary credentials are returned to the browser. Keep the shared secret
on the servers and fetch fresh ICE configuration before the credentials expire.

`external_ip` is the relay address advertised back to clients.
`relay_bind_ip` is the local interface used to bind relay sockets. If omitted, it defaults to `0.0.0.0`. In NAT deployments, set `external_ip` to the public IP and keep `relay_bind_ip` as `0.0.0.0` (or a specific local interface IP if needed).

`auto_external_ip` optionally replaces `external_ip` at startup with the public
IPv4 returned by an HTTP(S) "what is my IP" service (only `http://` and
`https://` URLs are supported; the first IPv4 literal in the body is used, so
JSON endpoints work too). The value may also be an environment-variable
reference — `"$IP_URL"` or `"${IP_URL}"` — expanded once at startup; the
variable's value can be a URL or a literal IPv4. It is a startup-only setting:
changing it requires a restart (the admin reload endpoint reports it under
`restart_required`). If the request fails or times out (5 s), miuturn logs a
warning and keeps `external_ip` if configured. You can omit `external_ip` when
`auto_external_ip` supplies the relay address. If it cannot supply an address
and there is no static fallback, startup exits with an error.

## Agent-Issued TURN Tokens (shared secret)

Typical WebRTC deployment: a JS client asks your **agent server** for a TURN
credential; only the agent server can mint valid ones, but **any client IP may
use the relay** with a minted credential.

miuturn supports this with coturn-style ephemeral credentials, and — unlike
minting over HTTP — the credentials are validated on the TURN port itself:

```
JS ──request──> agent server ──HMAC(secret)──> {username, credential}
JS ──TURN Allocate (any IP)──> miuturn:3478 ──verify HMAC──> relay
```

Configuration on the miuturn side:

```toml
[auth]
shared_secret = "same-secret-as-agent-server"
expired_token_policy = "renew"   # renew | strict | cap
```

- `username = "<unix-expiry-secs>:<user-id>"`
- `credential = Base64(HMAC-SHA1(shared_secret, username))` (standard alphabet, with padding)

### Generating the shared secret

The secret must be **identical** on miuturn and the agent server, and long
enough to resist brute force (use ≥ 32 bytes of entropy; HMAC-SHA1 input can
be any length, but a short secret weakens the scheme). Generate it once and
distribute it out-of-band (config management / secret store — never commit it):

```bash
# OpenSSL (64 hex chars = 32 bytes of entropy)
openssl rand -hex 32

# Python
python3 -c "import secrets; print(secrets.token_hex(32))"

# Node.js
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

Put the result in `miuturn.toml` and in the agent server's environment:

```toml
# miuturn.toml
[auth]
shared_secret = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
```

```bash
# agent server
export MIUTURN_SHARED_SECRET="9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
```

Rotation: tokens are self-validating HMACs, so there is no server-side token
store to purge. To rotate, deploy the new secret to the agent server and
miuturn (order does not matter — tokens minted with the old secret simply
stop validating on Allocate; established sessions are governed by
`expired_token_policy`). For zero-downtime rotation, run a second miuturn
instance with the new secret, cut traffic over, then retire the old one.

### Minting credentials on the agent server

The agent server mints credentials locally (Node.js example):

```js
const crypto = require("crypto");

const SECRET = process.env.MIUTURN_SHARED_SECRET; // same secret as auth.shared_secret

function issueTurnCredential(userId, ttlSecs = 3600) {
  const expiry = Math.floor(Date.now() / 1000) + ttlSecs;
  const username = `${expiry}:${userId}`;
  const credential = crypto
    .createHmac("sha1", SECRET)
    .update(username)
    .digest("base64");
  return {
    iceServers: [
      {
        urls: [
          "turn:turn.example.com:3478?transport=udp",
          "turn:turn.example.com:3478?transport=tcp",
        ],
        username,
        credential,
      },
    ],
    expiry,
  };
}
```

Equivalent minter in Python (e.g. for a Flask/FastAPI agent):

```python
import base64, hashlib, hmac, os, time

SECRET = os.environ["MIUTURN_SHARED_SECRET"]

def issue_turn_credential(user_id: str, ttl_secs: int = 3600):
    expiry = int(time.time()) + ttl_secs
    username = f"{expiry}:{user_id}"
    credential = base64.b64encode(
        hmac.new(SECRET.encode(), username.encode(), hashlib.sha1).digest()
    ).decode("ascii")
    return {
        "username": username,
        "credential": credential,
        "expiry": expiry,
        "urls": [
            "turn:turn.example.com:3478?transport=udp",
            "turn:turn.example.com:3478?transport=tcp",
        ],
    }
```

Quick sanity check from a shell (server logs in the token username format):

```bash
SECRET="9f86d0..."; EXPIRY=$(( $(date +%s) + 600 )); USER="$EXPIRY:smoke-test"
echo "$USER -> $(printf '%s' "$USER" | openssl dgst -sha1 -hmac "$SECRET" -binary | openssl base64 -A)"
```

Guidelines for TTL: keep it short (5–60 min). The token only gates the
initial Allocate; how long a session may live after expiry is controlled by
`expired_token_policy`.

The JS client puts the result straight into
`new RTCPeerConnection({ iceServers })`.

Notes:

- The shared secret never leaves the agent server and miuturn. Keep miuturn's
  HTTP port (8080) firewalled off from the public internet in this mode — the
  admin console is not needed for token minting.
- `http.turn_rest_secret` is a deprecated alias for `auth.shared_secret`;
  the `[auth]` key wins when both are set.
- Static users in `[[auth.users]]` continue to work alongside ephemeral
  credentials (exact username match takes precedence).
- There is **no global password fallback**: a username that is neither a
  configured user nor a valid `expiry:user` HMAC credential is rejected.

### Expired-token policies

`expired_token_policy` controls what happens to an established session once
its token expires:

| Policy   | Allocate after expiry | Refresh after expiry                  |
| -------- | --------------------- | ------------------------------------- |
| `renew`  | 401                   | allowed — sessions live until closed  |
| `strict` | 401                   | 401 — sessions die on next Refresh    |
| `cap`    | 401                   | allowed — lifetime clamped to expiry  |

### Reliability notes (long-running calls)

- Stale/expired nonces are answered with **438 Stale Nonce** plus a fresh
  nonce so clients retry transparently instead of tearing down.
- Channel bindings are refreshed by traffic in both directions (like coturn),
  so active media flows do not lose their channels after 600s.
- NAT rebinding (client source port change) still breaks a TURN session by
  design (5-tuple semantics); clients handle it via ICE restart.
- Restarting miuturn drops all in-memory allocations and nonces by default;
  clients re-allocate automatically. Enable `[persist]` to survive restarts
  with sessions intact — see "Persistence & Zero-Downtime Restarts" below.

## Relay Pacing Diagnostics

Every 10 s miuturn logs one `[PACE]` summary line per server process:

```
[PACE] relay pacing summary (per-conn window 3.2s) conns=1200 rx_pps=59800
  tx_pps=59720 rx_mbps=61.30 gaps_over_300ms=3 worst_rx_gap_ms=412
  worst_tx_gap_ms=0 global_stall_slots_3s=0 max_conns_stalled_together=0
```

* `conns` — live allocations sampled.
* `rx_pps` / `tx_pps` / `rx_mbps` — aggregate peer→client and client→peer rates.
* `gaps_over_300ms` — connections whose worst inter-packet gap in this interval
  exceeded 300 ms. This is the number that explains client-side "audio arrives
  in batches" reports.
* `global_stall_slots_3s` / `max_conns_stalled_together` — how many 100 ms slots
  in the last 3.2 s had **two or more** connections stall at the same moment.
  Non-zero means a server-side stall (CPU throttling, runtime starvation), not
  per-link pacing.

When a connection's worst gap exceeds 300 ms, one `[PACE-STALL]` line is logged
per affected connection (capped at 10 per interval, worst first):

```
[PACE-STALL] relay gap on connection direction="rx" gap_ms=412
  relayed=203.0.113.5:50122 client=10.0.0.8:52114 user="agent-17" pps=48.9
  burst_ratio=4.2 slots_100ms=[5, 5, 5, 0, 0, 0, 0, 1, 38, 5, 5, 5, ...]
```

`slots_100ms` is the most recent 1.6 s of 100 ms packet buckets (oldest first).
An even 20 ms stream shows a flat `5, 5, 5, ...`; `0, 0, 0, 0, 38` is a hole
followed by a catch-up burst — exactly the shape a client jitter buffer reports
as batching.

Set `log_level = "debug"` (hot-reloadable via `POST /api/v1/reload`) to also get
one `[PACE] bursty relay connection` line per interval for connections that are
uneven but not stalled (`zero_run` / `burst_ratio`), capped at 10 per interval.
The per-connection accounting costs ~30 ns per relayed packet and no locks; the
counters live in the allocation and are freed with it.

## Admin Console

Access the web UI at `http://localhost:8080/console`

The admin console provides:
- **Real-time Metrics Dashboard**: Live chart showing throughput and active allocations
- **Statistics Cards**: Active/total allocations, bytes relayed, messages
- **User Management**: Add/edit/delete TURN users with bandwidth and duration limits
- **ACL Rules**: Manage IP-based access control with priority ordering

Configure admin credentials in `[http]` section:
```toml
[http]
admin_username = "admin"
admin_password = "changeme"
```

**Note**: Admin console credentials are separate from TURN service users in `[[auth.users]]`.

## API Endpoints

| Endpoint                   | Method | Description               |
| -------------------------- | ------ | ------------------------- |
| `/health`                  | GET    | Server health and stats   |
| `/metrics`                 | GET    | Prometheus metrics        |
| `/api/v1/stats`            | GET    | Detailed stats + users    |
| `/api/v1/users`            | POST   | Add user                  |
| `/api/v1/users`            | PUT    | Update user               |
| `/api/v1/users`            | DELETE | Delete user               |
| `/api/v1/acl`              | POST   | Add ACL rule              |
| `/api/v1/acl`              | PUT    | Update ACL rule           |
| `/api/v1/acl`              | DELETE | Delete ACL rule           |
| `/api/v1/turn-credentials` | POST   | Generate TURN credentials |

## Persistence & Zero-Downtime Restarts

miuturn can persist live session state (UDP allocations, channel bindings,
auth nonces, lifetime counters) so a restart resumes sessions instead of
dropping them. Clients keep sending to the **same relay addresses** — media
freezes for the restart window (typically 1–3s under Docker) and then
continues, without any re-Allocate or ICE restart on the client side.

> **⚠️ The state file MUST live on a mounted volume in container deployments.**
> Docker/K8s wipes everything outside volumes when a container/pod is
> recreated. If `[persist].path` points at a container-local path (e.g. the
> default `/var/lib/miuturn/state.json` **without** `-v miuturn-data:/var/lib/miuturn`),
> the state dies with the old container and **every restart silently behaves
> like the old drop-everything restart** — miuturn cannot detect this from
> inside the container. Verify the mount once after first launch:
>
> ```bash
> docker inspect -f '{{ range .Mounts }}{{ .Source }} -> {{ .Destination }}{{ "\n" }}{{ end }}' miuturn
> # must include a line ending in -> /var/lib/miuturn
> ```

### Configuration

```toml
[persist]
enabled = true
# MUST be on a persistent volume in container deployments (see warning above).
path = "/var/lib/miuturn/state.json"
# Checkpoint cadence. Unchanged state is not rewritten; a final unconditional
# save always happens on shutdown.
checkpoint_interval_secs = 30
```

Persistence is **disabled by default**; without it a restart drops all
in-memory sessions (pre-0.3 behavior).

### What triggers a state save

| Signal | Source | Behavior |
| ------ | ------ | -------- |
| SIGTERM | `docker stop`, `systemctl stop/restart`, `kill` | graceful save → exit |
| SIGINT  | Ctrl+C | graceful save → exit |
| SIGUSR2 | explicit restart trigger | graceful save → exit (restart policy brings it back) |
| kill -9 / OOM / crash | — | last periodic checkpoint is used (lose at most `checkpoint_interval_secs` of allocations) |

### Restore semantics

State format v2 stores the original UDP listener and excludes TCP
allocations. On upgrade, the server keeps the v1 snapshot aside because
the old format cannot reliably identify the listener or the transport.
Clients re-establish their allocations once at this upgrade boundary.

On startup, if the state file exists **and** the config fingerprint matches
(listeners, relay port range, external IP, realm, max allocation duration),
sessions are re-attached with their original relay ports before the UDP
receive loop starts. Otherwise the state file is rotated aside
(`state.json.corrupt-*` / `state.json.mismatch-*`) and the server starts
fresh — safe fallback, never a crash.

Only UDP allocations are persisted. TCP/TLS client connections cannot be
re-attached to a new process; those clients reconnect via ICE as before.

### Docker deployment

The state directory **must be a volume** — without it, state dies with the
container and restarts behave like the old drop-everything restart (see the
warning at the top of this section). Mount it explicitly:

```bash
docker run -d --name miuturn \
  --restart unless-stopped \
  -p 3478:3478 -p 3478:3478/udp -p 8080:8080 \
  -v miuturn-data:/var/lib/miuturn \
  docker.cnb.cool/miuda.ai/miuturn:latest
```

Failure modes at a glance:

| Situation | What happens |
| --------- | ------------ |
| Volume mounted | restarts restore sessions, relay ports unchanged |
| **No volume, container recreated** | state wiped with the container → **fresh start every time** |
| Config changed between restarts (fingerprint mismatch) | old state rotated aside (`*.mismatch-*`) → fresh start |
| State file corrupt | rotated aside (`*.corrupt-*`) → fresh start |
| `docker rm` without backing out the volume | named volume survives `docker rm` of the container (only `docker volume rm` deletes it) |

Upgrade flow (binary or image change):

```bash
# docker compose — `up -d` recreates the container; the SIGTERM during
# recreation saves state, and the new container restores from the volume.
docker compose pull && docker compose up -d

# plain docker
docker stop -t 15 miuturn     # SIGTERM → save state → exit
docker rm miuturn
docker run -d --name miuturn ... # same command/volume as before, new image
```

Verify the upgrade:

```bash
# The new container logs the restore summary on boot:
docker logs miuturn 2>&1 | grep "persist:"
# Compare active allocation counts before/after:
curl -s http://localhost:8080/health | jq '.active_allocations'
```

Rollback: run the previous image with the same volume. If the state schema
version changed in the newer release, the old binary starts fresh (documented
in its release notes); sessions are lost but the service is unaffected.

### Upgrade script (standalone docker run style)

```bash
#!/usr/bin/env bash
set -euo pipefail
NAME=miuturn
IMAGE=docker.cnb.cool/miuda.ai/miuturn:NEW_TAG
HEALTH=http://127.0.0.1:8080/health

BEFORE=$(curl -s "$HEALTH" | jq -r '.active_allocations // 0')
docker pull "$IMAGE"
docker stop -t 15 "$NAME"
docker rm "$NAME"
docker run -d --name "$NAME" \
  --restart unless-stopped \
  -p 3478:3478 -p 3478:3478/udp -p 8080:8080 \
  -v miuturn-data:/var/lib/miuturn \
  "$IMAGE"

for i in $(seq 1 30); do curl -sf "$HEALTH" >/dev/null && break; sleep 0.5; done
curl -sf "$HEALTH" >/dev/null || { echo "health check failed"; exit 1; }

AFTER=$(curl -s "$HEALTH" | jq -r '.active_allocations // 0')
echo "active allocations: before=$BEFORE after=$AFTER"
docker logs "$NAME" 2>&1 | grep "persist:"
```


## Environment Variables

- `CONFIG`: Path to config file (default: `miuturn.toml`)

## 兼容性测试与代码覆盖度

三层兼容性验证，全部可本地复现：

**1. 浏览器 WebRTC 回环**（内嵌于服务端，任何部署实例自带）

```
http://<server>:<http-port>/turn_test?u=<user>&p=<pass>&autostart=1
```

双 `RTCPeerConnection` 强制策略回环，覆盖场景矩阵：`host↔host` 直连、
`srflx↔srflx`（服务端 STUN 反射）、`relay↔relay`（UDP/TCP/TLS TURN）。
每个场景断言选中路径类型、统计候选池（host/srflx/relay 数量）、20 条
DataChannel echo 校验 + getStats RTT，输出 JSON 报告（`复制` 按钮可取）。
自动化钩子：`window.runTurnTest()` 返回 Promise，结果写入
`window.__turnTestResult`。

**2. rustrtc**（Rust 客户端，`cargo test` 内含）

`tests/rustrtc_turn_test.rs`：rustrtc PeerConnection 以 relay 策略经 miuturn
建联 + DataChannel 数据一致性。

**3. Go 客户端兼容性**（`tests/pion_e2e/`）

- **真 pion/webrtc 客户端**（`real_webrtc_test.go`，`go test -v`）：pion
  PeerConnection 以 relay 策略经 miuturn 中继，DataChannel 双向 echo +
  relay 候选断言，覆盖 UDP 与 TURN-over-TCP 两种传输：

  ```bash
  cd crates/miuturn/tests/pion_e2e && go test -v
  # 指向已运行实例：
  MIUTURN_UDP_ADDR=127.0.0.1:3478 MIUTURN_TCP_ADDR=127.0.0.1:3478 \
  MIUTURN_USER=admin MIUTURN_PASS=xxx go test -v
  ```

- **手写协议栈 e2e**（`e2e.go`，`go run e2e.go`）：UDP/TCP Allocate、
  Send/ChannelData 双通道、权限、Refresh、重连 ReAllocate、并发与长寿
  压测（`MIUTURN_STRESS=1`）的深层协议覆盖。

**代码覆盖度**（`cargo llvm-cov`，需 nightly llvm-tools）：

```bash
scripts/coverage.sh            # 全部：内部套件 + 外部驱动
scripts/coverage.sh internal   # cargo test 覆盖率（含 rustrtc 集成测试）
scripts/coverage.sh external   # 插桩服务端，跑 Go e2e + turn_cli + HTTP，量化场景覆盖
```

报告输出至 `target/coverage/`（html/index.html）。

## License

MIT License - Powered by [miuda.ai](https://miuda.ai)


### Minimum allocation lifetime

`server.min_allocation_duration_secs` optionally raises nonzero Allocate
and Refresh requests to a configured floor. Zero still releases the
allocation. The floor must fit under the configured maximum and does not
override the authentication token's `cap` policy. It is disabled by default.
A longer floor can help clients with unreliable renewal, at the cost of
holding relay ports longer after a client disappears.
