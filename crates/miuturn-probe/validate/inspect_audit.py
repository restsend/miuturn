#!/usr/bin/env python3
"""inspect_audit.py — pretty-print miuturn-probe audit records.

Usage: inspect_audit.py [glob ...]
       default glob: /var/lib/miuprobe/audit/*/*/*/qos-*.jsonl.gz
"""
import glob
import gzip
import json
import sys
import zlib

patterns = sys.argv[1:] or ["/var/lib/miuprobe/audit/*/*/*/qos-*.jsonl.gz"]

lines = []
for pattern in patterns:
    for f in sorted(glob.glob(pattern)):
        try:
            with gzip.open(f, "rb") as fh:
                data = fh.read()
        except (OSError, EOFError):
            # truncated stream (probe killed mid-write) — read what we can
            try:
                data = zlib.decompressobj(31).decompress(open(f, "rb").read())
            except Exception as e:
                print(f"# {f}: unreadable ({e})")
                continue
        lines.extend(data.decode(errors="replace").splitlines())

for line in lines:
    if not line.strip():
        continue
    try:
        r = json.loads(line)
    except json.JSONDecodeError:
        continue
    ev = r.get("ev")
    if ev == "minute":
        print(
            f"MINUTE {r['min']} user={r['user']} leg={r['leg']:6} "
            f"pkts={r['pkts']} exp={r['expected']} lost={r['lost']} "
            f"ratio={r['ratio']} burst={r['burst']} max_run={r['max_run']} "
            f"p95_10ms={r['p95_pkts_10ms']} jit={r['jitter_ms']}ms "
            f"rtt={r['avg_rtt_ms']} unrel={r['unrelayed']}"
        )
    elif ev == "close":
        l = r["loss"]
        print(
            f"CLOSE user={r['user']} relay={r['relay']} dur={r['duration_s']}s "
            f"c2s={r['c2s_bytes']}B s2c={r['s2c_bytes']}B "
            f"cl={l['client_leg_ratio']} pl={l['peer_leg_ratio']} "
            f"srv={l['server_side_ratio']} grade={r['grade']} "
            f"verdict={r['verdict']}"
        )
    elif ev == "open":
        print(f"OPEN id={r['id']} user={r['user']} client={r['client']} relayed={r['relayed']}")
    elif ev == "bind":
        print(f"BIND id={r['id']} peer={r['peer']} ch={r['channel']}")
    elif ev == "user":
        print(f"USER id={r['id']} user={r['user']}")
    elif ev == "hour_summary":
        print(
            f"HOUR {r['hour']} minutes={r['minutes']} recs={r['minute_records']} "
            f"allocs={r['allocations_seen']} grades={r['by_grade']} "
            f"cap_drop={r['capture_dropped']} srv_ratio={r['server_side_ratio']}"
        )
