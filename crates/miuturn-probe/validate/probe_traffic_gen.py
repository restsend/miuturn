#!/usr/bin/env python3
"""probe_traffic_gen.py — validation traffic generator for miuturn-probe.

Runs on the TURN server host itself; all traffic stays on loopback so the
probe (capturing on `any`) sees all four legs:
  client leg:  127.0.0.1:client -> 127.0.0.1:3478        (Send indication)
  relay egress: relay_port -> 127.0.0.1:PEER_PORT
  relay ingress: 127.0.0.1:PEER_PORT -> relay_port       (peer RTP stream)
  client egress: 127.0.0.1:3478 -> client                (Data indication)

Payloads are RTP-format (plaintext header: seq/ssrc/ts) so the probe's loss
tracker can be validated end-to-end (optionally under `tc netem loss X%` on lo).

Env:
  GEN_SECONDS  duration (default 150 — spans minute boundaries)
  GEN_PPS      packets per second from the client (default 50)
  PEER_PORT    loopback peer port (default 19999)
  GEN_CLIENT_LOSS   percent of client->peer seqs to SKIP (deterministic gaps)
  GEN_CLIENT_BURST  skip runs of this length (default 1)
  GEN_PEER_LOSS     percent of peer->client seqs to SKIP
  TURN_USER / TURN_PASS  or ~/.turn_pw
"""
import os
import random
import socket
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from turn_cli import StunTurnClient as TurnClient, parse_addr  # noqa: E402

SERVER = os.environ.get("GEN_SERVER", "127.0.0.1")
TURN_PORT = 3478
DURATION = float(os.environ.get("GEN_SECONDS", "150"))
PPS = int(os.environ.get("GEN_PPS", "50"))
PEER_PORT = int(os.environ.get("PEER_PORT", "19999"))
REMOTE = False

SSRC_CLIENT = 0xAAAA0001
SSRC_PEER = 0xBBBB0002


def rtp(ssrc: int, seq: int, payload_len: int = 200) -> bytes:
    b = bytearray()
    b.append(0x80)  # V=2
    b.append(96)    # PT=96 (dynamic, not in RTCP range)
    b += struct.pack("!H", seq & 0xFFFF)
    b += struct.pack("!I", 8000 + seq * 3000)  # ts @ 90kHz
    b += struct.pack("!I", ssrc)
    b += bytes([seq & 0xFF]) * payload_len
    return bytes(b)



def stun_bind_on(sock, server):
    """Send a raw STUN binding request on the given socket; return mapped addr."""
    import struct as _s
    tid = os.urandom(12)
    msg = bytes([0x00, 0x01]) + _s.pack("!H", 0) + _s.pack("!I", 0x2112A442) + tid
    sock.sendto(msg, server)
    sock.settimeout(5)
    data, _ = sock.recvfrom(2048)
    t = _s.unpack("!H", data[0:2])[0]
    assert t == 0x0101, f"not binding response: {t:#06x}"
    ln = _s.unpack("!H", data[2:4])[0]
    off = 20
    while off + 4 <= 20 + ln:
        at, alen = _s.unpack("!HH", data[off:off+4])
        v = data[off+4:off+4+alen]
        if at in (0x0020, 0x0001):  # XOR-MAPPED or MAPPED
            if at == 0x0020:
                port_b = bytes([v[2] ^ 0x21, v[3] ^ 0x12])
                port = _s.unpack("!H", port_b)[0]
                ip = _s.pack("!I", _s.unpack("!I", v[4:8])[0] ^ 0x2112A442)
            else:
                port = _s.unpack("!H", v[2:4])[0]
                ip = v[4:8]
            return (".".join(str(b) for b in ip), port)
        off += 4 + (alen + 3) // 4 * 4
    raise RuntimeError("no mapped address in binding response")

PEER_SOCK = None  # remote mode: main thread creates and shares the socket


def peer_proc(stop, stats):
    """UDP peer: echoes an independent RTP stream back.
    GEN_REMOTE=1: uses the pre-bound NAT-punched PEER_SOCK."""
    if REMOTE:
        s = PEER_SOCK
    else:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", PEER_PORT))
    s.settimeout(0.5)
    seq = 0
    loss_pct = float(os.environ.get("GEN_PEER_LOSS", "0"))
    t0 = time.time()
    while not stop.is_set():
        try:
            data, addr = s.recvfrom(2048)
            stats["peer_rx"] += 1
        except socket.timeout:
            continue
        if loss_pct > 0 and random.random() * 100 < loss_pct:
            seq += 1  # skip a seq: deterministic one-way "loss"
            stats["peer_skipped"] = stats.get("peer_skipped", 0) + 1
        s.sendto(rtp(SSRC_PEER, seq), addr)
        seq += 1
        stats["peer_tx"] += 1
    s.close()


def load_password():
    p = os.path.expanduser("~/.turn_pw")
    if os.path.exists(p):
        return open(p).read().strip()
    return os.environ.get("TURN_PASS", "")


def main():
    user = os.environ.get("TURN_USER", "miuturn.didi")
    pw = load_password()
    c = TurnClient(parse_addr(f"{SERVER}:{TURN_PORT}"))
    mapped = c.stun_bind()
    print(f"stun bind ok, mapped={mapped}", flush=True)
    relayed = c.turn_allocate(user, pw)
    print(f"allocated relay={relayed}", flush=True)

    global REMOTE, PEER_SOCK
    REMOTE = bool(os.environ.get("GEN_REMOTE"))
    peer_addr = (SERVER, PEER_PORT)  # loopback default
    if REMOTE:
        # the peer's own socket (local :19999) learns its NAT-mapped address,
        # then punches a pinhole toward the relayed address — same socket,
        # so the mapping matches exactly what the relay will send to.
        PEER_SOCK = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        PEER_SOCK.bind(("0.0.0.0", PEER_PORT))
        peer_addr = stun_bind_on(PEER_SOCK, parse_addr(f"{SERVER}:{TURN_PORT}"))
        print(f"peer mapped={peer_addr}", flush=True)
        relay_ip, relay_port = relayed
        PEER_SOCK.sendto(b"punch", (relay_ip, relay_port))
        time.sleep(0.3)
    c.turn_create_permission(peer_addr[0], peer_addr[1])
    print(f"permission for {peer_addr}", flush=True)

    stop = threading.Event()
    stats = {"peer_rx": 0, "peer_tx": 0}
    t = threading.Thread(target=peer_proc, args=(stop, stats), daemon=True)
    t.start()
    time.sleep(0.3)

    seq = 0
    sent = 0
    received = 0
    skipped = 0
    loss_pct = float(os.environ.get("GEN_CLIENT_LOSS", "0"))
    burst = max(1, int(os.environ.get("GEN_CLIENT_BURST", "1")))
    interval = 1.0 / PPS
    end = time.time() + DURATION
    while time.time() < end:
        if loss_pct > 0 and random.random() * 100 < loss_pct:
            run = burst if burst > 1 or random.random() >= 0.5 else random.choice([2, 3])
            seq += run  # skip a run of seqs without sending
            skipped += run
        c.turn_send(peer_addr[0], peer_addr[1], rtp(SSRC_CLIENT, seq))
        seq += 1
        sent += 1
        while True:
            data, peer = c.turn_recv(timeout=0.01)
            if data is None:
                break
            received += 1
        time.sleep(interval)

    stop.set()
    t.join(timeout=2)
    print(
        f"client_sent={sent} client_received={received} skipped={skipped} "
        f"peer_rx={stats['peer_rx']} peer_tx={stats['peer_tx']} "
        f"peer_skipped={stats.get('peer_skipped', 0)}",
        flush=True,
    )
    # keep the allocation open briefly so the probe sees continued traffic,
    # then close the socket; probe will emit the close record after idle.
    time.sleep(2)
    c.close()
    print("done", flush=True)


if __name__ == "__main__":
    main()
