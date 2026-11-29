# 健壮性 Review（2026-11-28）

围绕 panic 风险、内存增长、性能做了系统性审查，结论与处置如下。

## 已修复

### 内存炸弹
1. **per-allocation stream 表无上限**（严重）：任意 UDP 有 25% 概率首字节为
   `0x80`（RTP 样式），随机 SSRC 会无限创建 tracker（每个数百字节）。繁忙
   服务器 1000pps × 300s 即可膨胀数百 MB。
   → 每 allocation 封顶 `MAX_STREAMS_PER_ALLOC=64`，溢出计入
   `streams_overflow`（close 记录可见），字节计数不受影响。
2. **线程 panic 后的无界 channel**：聚合器若 panic，capture 继续向无界
   channel 推事件 → 无界内存增长 + 指标静默停更。
   → 聚合器/审计线程包 `catch_unwind`，panic 即 `process::exit(1)`，
   systemd 整体重启（fail-fast，而不是半死状态）。

### Panic 风险
3. **Mutex 中毒级联**：`metrics.lock().unwrap()` 两处 → 改为
   `into_inner()` 容忍中毒，指标线程不再连锁死亡。
4. **LossTracker 跨回绕大跳变**：wrapped 路径绕过 reset 阈值检查，一次最多
   ~3.2 万 pending 丢失（MAX_PENDING 反复淘汰 + 直方图污染）→ reset 判定
   改为不看是否跨回绕统一生效，回绕只该走几个序号。
5. **抓包持续报错**：无限 warn 循环烧 CPU → 连续 100 次读错误后进程退出
   （systemd 重启，避免 busy-loop）。
6. **奇异报文 panic**：逐包 `catch_unwind`，坏帧记日志跳过，学到的流表
   不丢。

### 数据丢失 / 性能
7. **审计文件打开失败即丢弃整小时**：`cur_hour` 已置位导致后续不再重试 →
   失败时复位 `cur_hour`，下一条记录自动重试。
8. **gzip 逐行 sync flush**：规模化后 CPU 代价高 → 改为"排空队列后一次
   flush"， durability 窗口 ~1s（SIGTERM 最多丢 1 秒记录，脚本化重启可
   接受；flush 策略集中在 `drain_and_flush`）。
9. **release 开 `overflow-checks`**：测量工具的算术意外必须显式失败
   （被 4/6 的防护捕获 → 重启），不允许静默回绕成错误丢包数。

## 审查确认安全（无需改动）

- `decode.rs` / `stun.rs` / `rtp.rs` 所有切片索引均有长度前置检查；
  STUN 属性遍历以 `min(声明长度, 实际字节)` 为界，65535 长度属性只造成
  一次 stride 跳出，无死循环。
- `corr_ring`（512 封顶）、`rtt_pending`（TTL 10s，5s 清扫）、
  `hour_top`（200 封顶）、`LossTracker.pending`（256 封顶）、
  `allocs`（idle 300s 回收）均有界。
- 中继端口外的未知 UDP 在 `dispatch` 直接忽略，不会创建 allocation。
- 除零：所有 ratio 计算都有 `expected > 0` 守卫；NaN 不可能产生
  （0/0 已守卫），排序 `partial_cmp` 带 `unwrap_or(Equal)`。
- 审计写失败（磁盘满等）只记日志不 panic；文件打开失败可重试（见 7）。
- 探针只读网卡，从不发包。

## 性能画像（生产 2 vCPU 实测）

- 热路径每包成本：~1µs 级（首字节分类 + 常量时间哈希 + O(1) 原子统计；
  HashMap 查表 ~50ns；`SystemTime` vDSO 调用）。百 Gbps 以下媒体面
  远未触及瓶颈。
- 内存：稳态 = 流表（封顶 64/alloc × ~300B）+ allocation 表（idle 回收）
  + 32MB pcap 环形缓冲。实测常驻 ~2MB（低负载）。
- 审计：每分钟每腿一行，千路并发 ≈ 2-5MB/小时 gzip。

## 遗留已知项（接受）

- 短暂关账窗口：SIGTERM 最多丢 ~1s 审计记录（flush 策略权衡，见 8）。
- 跨回绕 >300 的真实连丢会被保守视为 reset（宁可少报不可错报）。
- 重排到达把 run 从中间摘除时直方图合并计为一个较长 run（概率低，
  误差方向：burst 高估而非丢失低估）。
