#!/usr/bin/env bash
# miuturn TURN 场景代码覆盖度
#
# 用法:
#   scripts/coverage.sh            # all: 内部套件 + 外部驱动（默认）
#   scripts/coverage.sh internal   # cargo test 覆盖率（单元 + 集成，含 rustrtc）
#   scripts/coverage.sh external   # 插桩服务端 + Go e2e / turn_cli / HTTP 驱动
#
# 输出: target/coverage/html/index.html (internal), target/coverage-external/html/ (external)
# 依赖: cargo-llvm-cov (cargo install cargo-llvm-cov), nightly llvm-tools, Go (external), python3
set -euo pipefail
cd "$(dirname "$0")/.."
MODE="${1:-all}"

run_internal() {
  echo "== [internal] cargo test 覆盖率（单元 + 集成，含 rustrtc）=="
  cargo llvm-cov --workspace --all-targets --html --output-dir target/coverage
  echo "-- 内部套件覆盖摘要 --"
  cargo llvm-cov --workspace --all-targets --summary-only --output-dir target/coverage | tail -25
}

run_external() {
  echo "== [external] 插桩服务端 + 外部驱动 =="
  local CFG="target/coverage-test.toml"
  cat > "$CFG" <<'EOF'
[server]
realm = "coverage-test"
external_ip = "127.0.0.1"
start_port = 46000
end_port = 46999

[[server.listening]]
protocol = "udp"
address = "127.0.0.1:3478"

[[server.listening]]
protocol = "tcp"
address = "127.0.0.1:3478"

[http]
address = "127.0.0.1:8080"

[[auth.users]]
username = "admin"
password = "covpass"
user_type = "fixed"
EOF

  # 插桩启动服务端（cargo llvm-cov 收集 profraw，进程优雅退出时落盘）。
  # 日志写文件而非管道：进程被信号杀死时不能堵住下游 tail/管道。
  CONFIG="$PWD/$CFG" RUST_LOG=info cargo llvm-cov --no-report run --bin miuturn \
    > target/coverage-server.log 2>&1 &
  local COV_PID=$!
  trap 'kill -TERM $COV_PID 2>/dev/null; pkill -TERM -f "llvm-cov-target/debug/miuturn" 2>/dev/null || true' EXIT

  for i in $(seq 1 60); do curl -sf http://127.0.0.1:8080/health >/dev/null && break; sleep 0.5; done
  curl -sf http://127.0.0.1:8080/health >/dev/null || { echo "server failed to start"; exit 1; }
  echo "-- server up, driving scenarios --"

  # 场景驱动 1: Go 协议栈 e2e（UDP/TCP Allocate、Send/ChannelData、权限、Refresh、ReAllocate、并发）
  (cd crates/miuturn/tests/pion_e2e && \
    MIUTURN_UDP_ADDR=127.0.0.1:3478 MIUTURN_TCP_ADDR=127.0.0.1:3478 \
    MIUTURN_REALM=coverage-test MIUTURN_USER=admin MIUTURN_PASS=covpass \
    go run e2e.go) && echo "-- [1/3] Go e2e OK --"

  # 场景驱动 2: STUN Binding + TURN Allocate（probe 自带客户端）
  python3 crates/miuturn-probe/validate/turn_cli.py -stun 127.0.0.1:3478 | grep -q OK \
    || { echo "STUN binding failed"; exit 1; }
  python3 crates/miuturn-probe/validate/turn_cli.py -turn 127.0.0.1:3478 -u admin -p covpass | grep -q OK \
    || { echo "TURN allocate failed"; exit 1; }
  echo "-- [2/3] turn_cli OK --"

  # 场景驱动 3: HTTP 面（健康 + 管理台 + 浏览器测试页）
  for path in /health /turn_test /console; do
    curl -sf -o /dev/null "http://127.0.0.1:8080$path"
  done
  echo "-- [3/3] HTTP OK, stopping server (graceful, profiles flush) --"

  # 直接终止真实服务进程（SIGTERM → 优雅退出 → profraw 落盘；cargo 随子进程退出）
  pkill -TERM -f "llvm-cov-target/debug/miuturn" || true
  wait $COV_PID || true
  trap - EXIT

  echo "-- 外部驱动覆盖报告 --"
  cargo llvm-cov report --text --summary-only --output-dir target/coverage-external
  cat target/coverage-external/text/index.txt
  cargo llvm-cov report --html --output-dir target/coverage-external >/dev/null
  echo "报告: target/coverage-external/html/index.html"
}

case "$MODE" in
  internal) run_internal ;;
  external) run_external ;;
  all)      run_internal; run_external ;;
  *) echo "usage: $0 [internal|external|all]"; exit 2 ;;
esac
