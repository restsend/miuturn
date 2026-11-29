# miuturn-probe

零依赖旁路探针：在任何 TURN 服务器（miuturn / coturn / eturnal / ...）旁边运行，
从网线上还原 allocation 状态机并测量接入网质量。**与被观测服务零代码依赖** ——
唯一耦合面是协议事实（RFC 5389/5766 STUN/TURN + SRTP 明文头）。

## 原理

| 测量 | 机制 |
|---|---|
| allocation 还原 | 被动解析 3478 上明文 STUN：Allocate 响应的 `XOR-RELAYED-ADDRESS` 绑定 client↔relay 端口；USERNAME 给出用户；ChannelBind/CreatePermission 给出 peer 集合 |
| 两侧丢包率 | SRTP 只加密 payload，RTP 头（seq/SSRC）明文；对每个 ingress 腿做 RFC 3550 序号窗口追踪，seq 空洞 = 该侧上行（接入网）丢包 |
| loss burst | 连续丢失长度直方图（1 / 2 / 3–5 / 6–10 / 11–20 / >20），带 2s 重排判定延迟 |
| burst 分布 | 每流 10ms 窗口包数直方图 → p95/max |
| 服务器侧丢包 | ingress seq 出现但 egress wire 上从未出现 → unrelayed（服务器侧丢或同机内部转发，无法被动区分，标签如实标注） |
| RTT | STUN request/response transaction id 配对 |
| NACK/PLI | SRTCP 前 8 字节明文（PT/FMT 可读）→ 接收端感知质量旁路信号 |
| capture 自证 | libpcap `ps_drop`；>0 时数据降级并告警 |

## 输出

1. **审计**：`audit_dir/YYYY/MM/DD/qos-YYYYMMDDTHH.jsonl.gz`，每小时一个文件、
   单一事件流（`minute` / `open` / `user` / `bind` / `close` / `hour_summary`），
   每行带 `user`，分钟粒度可查：

   ```bash
   duckdb -c "SELECT min, user, leg, ratio, max_run
              FROM read_json_auto('/var/lib/miuprobe/audit/**/*jsonl.gz')
              WHERE ev='minute' AND ratio > 0.05 ORDER BY min"
   ```

2. **Prometheus**：`GET /metrics`（`miuprobe_loss_ratio`、`miuprobe_jitter_ms`、
   `miuprobe_arrival_burst_p95`、`miuprobe_stun_rtt_ms`、`miuprobe_capture_dropped_total` ...）

## 运行

```bash
sudo apt-get install -y libpcap-dev pkg-config build-essential   # build deps
# Workspace: probe uses its own release profile (root Cargo.toml), so build
# with -p from the repository root:
cargo build --profile release-probe -p miuturn-probe
sudo ./target/release-probe/miuturn-probe --config probe.toml
```

需要 `CAP_NET_RAW`/root（抓包）。参见 `deploy/miuturn-probe.service`。

## 验证（validate/）

`probe_traffic_gen.py`：在 TURN 服务器本机运行，全程走 loopback（探针抓 `any`
能看到），产生 client 腿（Send indication）+ relay 腿（对端 RTP 回流）四个方向
的流量；payload 为 RTP 格式（明文 seq/SSRC），可配合 `tc netem loss X% dev lo`
做已知丢包率的 ground truth 验证。

```bash
sudo tc qdisc add dev lo root netem loss 5%     # 注入已知丢包
GEN_SECONDS=150 python3 validate/probe_traffic_gen.py
sudo tc qdisc del dev lo root                    # 移除
```

## 已知边界

* TURN-over-TLS（5349）客户端腿：信令在 TLS 里，`user=unknown`（relay 腿照测）
* 同机对端（hairpin）走服务器内存队列：中间跳 wire 上不存在；两侧外层腿照测，
  中间跳的丢弃落在 `unrelayed`（server_side 归因）
* SRTCP 加密体内读不到 fraction lost（PT/FMT/SSRC 可读 → NACK/PLI 可数）
* TCP 承载的媒体不支持（流重组不在范围内）
* 大规模并发时 per-allocation 指标基数随连接数增长（分钟级记录无此问题）
