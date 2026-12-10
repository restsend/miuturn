#!/usr/bin/env python3
"""Test actual logging/reload behavior of an already-built miuturn binary."""
import argparse
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import time
import urllib.error
import urllib.request


def free_port(kind):
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def exercise(binary, directory):
    config = directory / "config.toml"
    log = directory / "server.log"
    udp = free_port(socket.SOCK_DGRAM)
    http = free_port(socket.SOCK_STREAM)
    relay = free_port(socket.SOCK_DGRAM)
    while relay == udp:
        relay = free_port(socket.SOCK_DGRAM)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def write_config(level):
        config.write_text(f'''[server]
realm = "log-reload-test"
external_ip = "127.0.0.1"
relay_bind_ip = "127.0.0.1"
start_port = {relay}
end_port = {relay}
stats_dump_interval_secs = 0
[[server.listening]]
protocol = "udp"
address = "127.0.0.1:{udp}"
[auth]
users = []
[http]
address = "127.0.0.1:{http}"
turn_rest_enabled = false
[log]
log_file = {json.dumps(str(log))}
log_level = {json.dumps(level)}
''')

    def request(path, post=False):
        req = urllib.request.Request(
            f"http://127.0.0.1:{http}{path}",
            data=b"" if post else None,
            method="POST" if post else "GET",
        )
        with opener.open(req, timeout=2) as response:
            return json.load(response)

    def reload(level):
        write_config(level)
        result = request("/api/v1/reload", post=True)
        assert result["success"], result
        return result

    def probe(expect_debug):
        transaction = os.urandom(12)
        before = log.stat().st_size if log.exists() else 0
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("127.0.0.1", 0))
            address = f"127.0.0.1:{sock.getsockname()[1]}".encode()
            sock.settimeout(2)
            sock.sendto(
                struct.pack("!HHI12s", 4, 0, 0x2112A442, transaction),
                ("127.0.0.1", udp),
            )
            response = sock.recv(2048)
        assert response[8:20] == transaction, "wrong STUN response transaction"
        delta = log.read_bytes()[before:]
        emitted = any(
            b"DEBUG" in line and address in line
            and b"Returning 401: missing nonce or username attribute" in line
            for line in delta.splitlines()
        )
        assert emitted == expect_debug, f"expected DEBUG={expect_debug}: {delta!r}"

    def reject_off(expect_warning):
        before = log.stat().st_size
        result = reload("off")
        assert "log_level" not in result["applied"], result
        assert "log_level" in result["skipped"], result
        delta = log.read_bytes()[before:]
        warned = any(
            b"WARN" in line and b"Log level reload failed" in line
            for line in delta.splitlines()
        )
        assert warned == expect_warning, f"expected WARN={expect_warning}: {delta!r}"

    write_config("info")
    environment = {
        key: value for key, value in os.environ.items()
        if key not in ("RUST_LOG", "MIUTURN_FILTER_DEBUG")
    }
    environment["CONFIG"] = str(config)
    with (directory / "process.log").open("wb") as output:
        child = subprocess.Popen(
            [str(binary)], cwd=directory, env=environment,
            stdout=output, stderr=subprocess.STDOUT,
        )
        try:
            deadline = time.monotonic() + 5
            while True:
                assert child.poll() is None, "miuturn exited before becoming ready"
                try:
                    request("/health")
                except (OSError, urllib.error.URLError):
                    pass
                else:
                    if log.exists() and b"TURN UDP server listening" in log.read_bytes():
                        break
                assert time.monotonic() < deadline, "HTTP and UDP listeners did not become ready"
                time.sleep(0.03)
            probe(expect_debug=False)
            reject_off(expect_warning=True)
            for level, debug in [("error", False), ("debug", True)]:
                result = reload(level)
                assert "log_level" in result["applied"], result
                assert "log_level" not in result["skipped"], result
                probe(expect_debug=debug)
                reject_off(expect_warning=debug)
            # Rejection must retain DEBUG logging and report the rejected field.
            probe(expect_debug=True)
        finally:
            child.terminate()
            try:
                child.wait(timeout=4)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--binary", type=Path,
        default=Path(__file__).resolve().parents[3] / "target/debug/miuturn",
    )
    args = parser.parse_args()
    binary = args.binary.resolve()
    if not binary.is_file():
        parser.error(f"binary does not exist: {binary}; build it or pass --binary")
    with tempfile.TemporaryDirectory(prefix="miuturn-log-reload-") as temp:
        exercise(binary, Path(temp))
    print("PASS: INFO -> ERROR -> DEBUG; unsupported off is skipped and retains DEBUG")


if __name__ == "__main__":
    main()
