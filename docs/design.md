# 动态 DNS 更新（轻量 GSLB）方案

> 状态：已实现并试运行 · 2026-12-18（细节以 README 与 `GSLB_部署记录_20261218.md` 为准）

## 一、背景

### 1.1 现有 InfoScale VCS 的 DNS 资源

集群 nms1~nms4 上，InfoScale VCS 通过 `DNS` 类型资源 `nms-dns` 维护一条 A 记录，现场实测配置（`hares -display nms-dns`）：

| 属性 | 值 | 含义 |
|---|---|---|
| `ResRecord` | `nms → 192.168.21.240` | 只维护一个域名、一个固定 IP |
| `Domain` | `harman.com` | 权威区 |
| `StealthMasters` | `10.0.0.72` | 隐藏主 DNS，nsupdate 的目标 |
| `TSIGKeyFile` | `/opt/VRTSvcs/bin/TSIG/vcs.key` | 动态更新的 TSIG 密钥 |
| `TTL` / `RefreshInterval` | `60` / `30` | 记录 TTL 60s，每 30s 刷新 |
| `OffDelRR` / `CreatePTR` | `1` / `0` | 离线时删记录，不建 PTR |
| `MonitorOnly` | `1` | 不启动进程，只做 DNS 维护 |
| `Group` | `NMS-LOCAL`(nms1,nms2) / `localclus`(nms3,nms4) | 跨站点 GCO 服务组 `nms-sg`（详见 1.4） |
| `State` | 四节点全 `OFFLINE` | 当前无节点在线维护该记录 |

`DNS_A.log` 里能直接看到它的工作方式：

- `DNS_A.log:2389-2392`：monitor 通过 `/bin/nsupdate -t 20 -k /opt/VRTSvcs/bin/TSIG/vcs.key` 向 `server 10.0.0.72` 发 `update add nms.harman.com. 60 IN A 192.168.21.240` + `send`
- `DNS_A.log:2384`：靠锁文件 `/var/VRTSvcs/lock/volatile/.nms-dns._online_lock` 判断归属
- `DNS_A.log:2395-2403`：写完用 `dig @10.0.0.72 +noauthority +norecurse` 回读校验，超时则删锁文件并报 OFFLINE

**这是一个租约模型**：TTL 60s，每 30s 重发 add 刷新，节点失活后记录自然过期。这个机制值得借鉴。

### 1.2 新需求来源

- 现有 VCS 的 `nms-dns` 只能做「一个服务组 ↔ 一个固定 IP」的绑定，由 `nms-sg` 的 on/offline 带动，表达不了「N 个候选里挑健康的」。
- 计划**另建 3 台 VM** 跑新 HA 架构，**不与 VCS 共存**；`nms.harman.com` 保持不动，仍由原 InfoScale 维护。
- 应用侧说明：**服务是常活状态**，节点上已有 `nginx + web`。因此没有主备切换，需求变成「健康门控的 DNS 轮询 + 后端数量动态适配」。
- 没有第 4 台机器可用；DNS server 共用 `10.0.0.72`。

### 1.3 为什么不直接用 LB

LB 只分发请求、不负责 DNS 更新。我们要解决的是「域名指向哪些 IP」，这一层 LB 不管，所以必须由 DNS update 来做。

### 1.4 双站点拓扑（关键，来源：现场配置佐证）

现场不是单机房，而是 **InfoScale GCO 跨站点容灾双集群**（证据：`project/k8s-os/InfoScale_K8s架构方案讨论纪要_20261210.md`，nms1 `main.cf` 与 lab SSH 只读取证）：

| 站点 | 集群 | cluster id | 节点 | 业务网卡网段 | 应用 VIP |
|---|---|---|---|---|---|
| A（local） | `NMS-LOCAL` | 27052 | nms1 / nms2 | `192.168.1.x` | **192.168.1.240** |
| B（remote） | `NMS-REMOTE`（vcs 内别名 `localclus`） | 54405 | nms3 / nms4 | `192.168.21.x` | **192.168.21.240** |

- `nms-sg` 的 `ClusterList = { NMS-LOCAL = 0, NMS-REMOTE = 1 }`，是跨站点服务组；`nms-dns` 随它在两站点间漂移，这就是用户所说「nms-sg on/offline 时最后带动 nms-dns online/offline」。
- `nms.harman.com` 当前 `ResRecord = 192.168.21.240`，即指向 **B 站点的应用 VIP**；A 站点的应用 VIP 是 `192.168.1.240`。
- VVR 负责两站点数据复制（4145/UDP、8199/TCP、8989/TCP），业务网段 \(enp1s0\) A 站 `192.168.1.110`（+VIP `.222/.233`）、B 站 `192.168.21.110`。

**对用户最初给的 3 个候选 IP 的影响**：

| 候选 | 所属站点 | 说明 |
|---|---|---|
| `192.168.1.88` | A（local） | 单节点在 A 站 |
| `192.168.21.88` | B（remote） | 与 `.240` 同网段 |
| `192.168.21.99` | B（remote） | 与 `.240` 同网段 |

即新 HA 的 3 个 VM **跨两个站点分布（A 站 1 个、B 站 2 个）**，所以这不是机房内轮询，而是**跨站点 GSLB**。由此产生两个必须在设计里处理的新问题：

1. **就近性**：多 A 记录 + RR 会把 A 站客户端随机导到 B 站节点，跨站点访问延迟高。要不要按站点分组、让客户端只解析本站点 IP，需要决策（见第九节待确认）。
2. **站点间链路故障**：若两站点间专线断了，探测会误判远端全 down。需要区分「服务真挂了」和「跨站链路断了」，否则会错误地把远端 IP 全部摘除。

## 二、需求与目标

| 编号 | 需求 |
|---|---|
| R1 | 新域名（与 `nms.harman.com` 隔离）的 A 记录随后端健康状态动态更新 |
| R2 | 后端数量 2 或 3 可动态适配，配置改一处、三节点自动生效 |
| R2b | 候选跨 A/B 两站点分布，需处理就近性与站点间链路故障误判（见 1.4） |
| R3 | 不健康的 IP 不写进 A 记录；全部不健康时删除 A 记录（客户端快速失败），恢复后重新写入 |
| R4 | 三个节点各跑一份程序，任一节点挂掉不影响 DNS 更新 |
| R5 | 不承担 nginx 功能，不做 `ip_hash` / `least_conn` 等需要连接状态的算法 |
| R6 | 与 InfoScale VCS 完全隔离，不碰 `nms.harman.com` |

## 三、关键决策与推演

| 决策点 | 结论 | 理由 |
|---|---|---|
| 与 VCS 关系 | 完全隔离，新 zone + 新 TSIG key | BIND 的 `allow-update` 是 zone 级 ACL；同区会授予改 `harman.com` 的权限，与「不动」冲突 |
| 部署实例数 | 3 个 VM 各一份 | 无第 4 台机器；单 writer 所在 VM 整机宕机就失去切换能力 |
| 是否组 cluster | **不组** | 无成员发现、状态复制、共识需求；唯一需求是「同时只有一个写者」，一条 TXT 租约即可 |
| 配置放哪 | 共享业务配置放 DNS TXT；本机参数放本地 yaml | 候选列表改一处三节点生效；本机站点/IP 等参数各自独立 |
| 部署形态 | **systemd 原生服务，不进 NMS compose**（像 ismad） | NMS 容器挂掉/重建时 DNS agent 必须独立存活执行摘除 |
| 算法归属 | RR 交给 DNS 解析器，调度算法交给 nginx | DNS 层只有「返回哪些 IP」，没有连接状态，做不了 `ip_hash` / `least_conn` |
| 写入模式 | 幂等：健康集合不变就不写 | 避免每轮产生无谓 UPDATE 和 SOA serial 递增 |
| 跨站点探测 | 探测源要标注站点，区分「服务 down」与「链路 down」 | A/B 专线断时远端全不可达，不能误判成服务挂了（见 1.4） |
| 就近性 | 待定：全局 RR 还是分站点解析 | 多 A + RR 会把 A 站客户端导到 B 站，延迟高（见第九节） |

## 四、架构设计

### 4.1 职责边界

| 事情 | 承担方 |
|---|---|
| 轮询 RR | DNS 多 A 记录，解析器天然实现 |
| `wrr` / `ip_hash` / `least_conn` / 会话保持 | 应用侧 nginx |
| 故障摘除（不健康 IP 不写 A） | 本程序，靠健康检查 |
| 后端 2 或 3 动态适配 | 本程序，配置列几个就探几个 |
| 域名解析指向 | 本程序，nsupdate 写 A |

**多 A 记录的实际行为（避免被误认为在做 LB）**：写多条 A 记录**不是「每个请求随机选一个 IP」**，而是「每个新 TCP 连接选一个 IP，选定后整个会话固定」。

| 层 | 行为 |
|---|---|
| 权威 DNS（10.0.0.72） | BIND 默认 `rrset-order cyclic`，每次查询返回顺序轮转——这是「看起来随机」的来源 |
| 递归解析器 / OS / 浏览器缓存 | 缓存整个答案（含顺序），TTL 30s 内同一批客户端拿到的顺序基本固定；Chrome 另有自身 DNS 缓存（最小约 60s） |
| 浏览器建连 | 通常连列表里**第一个可连通的 IP**，非随机挑；第一个连不通才尝试下一个 |

叠加 HTTP keep-alive / HTTP/2 连接复用，一个页面会话内所有请求走同一条 TCP 连接 → 同一 IP 不变。因此多 A 记录提供的是**粗粒度的客户端级分流 + 连接级容错**，不是请求级负载均衡：

- 不同用户 / 不同会话 → 大致分散到各节点；同一用户会话 → 固定一个节点（避免会话状态问题）
- 真正的请求级均衡由应用侧 nginx 承担
- 客户端在首个 IP 连不通时会尝试列表中下一个，所以切换窗口比 TTL 更友好；但坏 IP 排在前面会多一次连接超时——这正是要摘除不健康 IP 的原因，而非留给客户端碰运气

### 4.2 整体数据流

```
配置（DNS TXT，三节点共享）
   → 候选 IP 列表 + TTL / 探测参数
   → 健康检查（HTTP / TCP，探测全部候选）
   → 健康的 IP 集合
   → TXT 租约选主
   → leader 用 nsupdate 写 N 条 A（delete + add 同一事务）
   → dig @10.0.0.72 +norecurse 回读校验
   → 客户端解析得到多个 A，自己 RR；nginx 做实际分发
```

### 4.3 为什么不组 cluster

| | 传统 cluster（etcd / Raft） | 本方案 |
|---|---|---|
| 成员发现 | 需要 | 不需要，各跑各的 |
| 状态复制 | 需要 | 不需要，无共享状态 |
| Leader 选举 | 共识算法 | 抢一条 TXT 租约 |
| 故障检测 | 心跳 + 超时 | 租约 TTL 到期自然释放 |
| 新组件 | 要（etcd/consul） | 无 |

A 记录本来就是最终一致的，TTL 30s 的切换窗口对 DNS 场景足够，不需要强一致共识。

### 4.4 租约方案的缺点（诚实评估）

租约不是没有代价，但要区分两种「慢」——它们的原因完全不同：

| 场景 | 耗时 | 决定因素 | cluster 会更快吗 |
|---|---|---|---|
| 后端服务挂 → 摘除 IP | ~6s（3 次失败 × 2s） | 探测阈值，与租约无关 | **不会**，cluster 也要探测 |
| leader 的 agent 挂 → 换人写 | ≤30s（租约 TTL） | 租约机制 | **会**，Raft 约 1–3s |
| 客户端生效 | 30~60s+ | DNS 缓存 | **不会**，DNS 固有 |

**所以「剔除慢」不是租约的缺点，是探测参数决定的；租约真正的代价只有一条：leader 故障接管比 Raft 慢一个数量级。** 但该代价影响很小——agent 是控制面不是数据面，A 记录里写的是后端服务 IP，agent 挂掉时已写入的记录继续有效，只有「agent 挂 + 后端状态同时变化」才需要新 leader 接管，属低频事件。

完整缺点清单：

| 缺点 | 说明 | 缓解 |
|---|---|---|
| 接管慢 | 租约 TTL 30s，Raft 1–3s | 服务常活下影响小；TTL 可降到 10s，但增加 UPDATE 频率 |
| 协调点单点 | 全部依赖 10.0.0.72 可达 | 写 DNS 本就要它，cluster 也绕不开 |
| 无强一致确认 | 抢到租约 ≠ 写成功，nsupdate 可能失败 | 写后 dig 回读校验，失败重试 + 告警 |
| 多 leader 决策漂移 | 三节点探测时点不同，换 leader 后结果可能不同 | 换 leader 后立即全量重算并覆盖（见 5.4） |
| 租约被误改 | 任何持 key 者都能改 TXT，无权限分层 | 独立 key + 文件权限 0640 |
| 调试信息少 | 无 cluster 成员状态可查 | journal + TXT 代次字段可追溯 |

**什么情况下才该上 cluster**：要求接管 <5s 且 agent 故障与后端故障高频同时发生；有强一致配置分发需求且不能放 DNS；节点数 ≥5、跨 ≥3 站点、成员动态变化。当前场景一条都不占。

## 五、详细设计

### 5.1 配置（存于 DNS TXT）

域名规划：独立 zone `nms.ha.com`（不挂在 `harman.com` 下），服务域名 `nms.ha.com`，配置与租约同区。

```
_config.nms.ha.com  TXT  "backends=192.168.1.88@A,192.168.21.88@B,192.168.21.99@B"
                       TXT  "ttl=30 interval=2 fail=3 ok=2 probe=https:/nginxHealth:1443 managed=1"
```

每个候选带站点标记（`@A` / `@B`），供就近性分组和「链路 down 误判」判定使用；未标注时按 IP 网段自动推断（`192.168.1.x` → A，`192.168.21.x` → B）。

- 改配置 = 一次 nsupdate，`gslb set-config` 子命令完成，不用登录三台机器。该命令写入 `managed=1`：标记后 `backends=` 的 IP 列表归运维所有，运行中的节点**不会**把自己重新加回，摘节点直接改列表即可；但节点改本地 `site` 后会自动把自己那条的 `@site` 同步到 TXT（只改自己 token、不增删 IP，`event=site_synced`）。空 zone 首次启动时节点才自注册，自注册不写 `managed=1`。
- 每轮 `dig @10.0.0.72 +norecurse +short _config.nms.ha.com TXT` 读取，下一轮自动生效

### 5.2 健康检查

- 每 2s 探测全部候选（HTTP(S) 或 TCP）。默认使用 nginx 健康接口：`GET https://<ip>:1443/nginxHealth`（返回 `OK`）、`tls_insecure`（类似 `curl -k`）、**只有 2xx/3xx 算可达**（`accept_any_status: false`）；不跟随 redirect。
- 连续 3 次失败判 down，连续 2 次成功判 up（滞回，避免抖动）；`fail`/`ok`/`interval` 每轮解析后热更新 Checker 与主循环等待间隔，但**仅当 TXT 显式包含对应键时才覆盖**（`SharedConfig.Has*` 存在性标记），缺键时沿用并可恢复本地 YAML 值——解析器的 3/2/2s 只是缺记录时的合成默认。共享 interval 与本地 `probe.interval` 都受租约安全上限约束：`interval ≤ (lease.ttl - CycleTimeout)/2`（默认 `(30s-13s)/2=8s`），`Config.Validate` 另校验 `CycleTimeout < lease.ttl`；集群各节点 `lease.ttl` 不同时以最小值为准。`probe=` 同样是 presence 语义：TXT 有 `probe=` 时覆盖 mode/path/port（含 https path），缺省时回退本地 `probe.mode/http_path/port`。
- 得到「健康 IP 集合」，与配置顺序无关
- **跨站点误判防护**：若某站点全部候选同时失败，且本站点候选正常，则先判为「站点间链路故障」而非「服务全挂」——保留该站点 IP 在 A 记录里（并告警），避免因专线抖动把远端全部摘除。判定依据：同站点全 down + 跨站探测延迟突增/超时模式一致。
- 探测源本站点的候选优先级更高：本地探测结果作为该站点服务状态的权威信号，远端探测仅作辅助。

### 5.3 租约选主（防脑裂）

不能用「先读 TXT → 判断 → 再写」的 read-modify-write，两个 writer 同时读会都以为抢到。用 RFC 2136 prerequisite 做原子 CAS：

```
# 抢锁
prereq nxrrset _owner.nms.ha.com TXT
update add _owner.nms.ha.com 30 TXT "192.168.21.88 1765700000 42"
send

# 续约（prereq 匹配旧值）
prereq yxrrset _owner.nms.ha.com TXT "192.168.21.88 1765700000 42"
update delete _owner.nms.ha.com TXT
update add _owner.nms.ha.com 30 TXT "192.168.21.88 1765700100 43"
send
```

前置条件不满足时服务器拒绝整个 UPDATE，抢锁失败者知道自己没拿到。读租约同样用 `dig @10.0.0.72 +norecurse` 直连权威服务器，绕开缓存。

- 租约 TTL 30s，leader 每 `lease.renew_interval`（默认 10s）续约；每轮仍读 TXT 确认所有权，但续约 UPDATE 按周期节流
- leader 挂了内嵌时间戳过期后，其他节点靠 CAS 接管；DNS TTL 不会自动删除 TXT 记录，各节点需时钟同步（NTP/chrony）。旧措辞「TTL 到期自然释放」不准确。

### 5.4 DNS 写入

**必须带租约 prerequisite**——这是 5.3 抢锁 CAS 之外的第二道锁。没有它会有脑裂窗口：老 leader 租约过期后网络恢复，仍可能覆盖新 leader 刚写的 A 记录。带上之后，服务器原子校验「我仍是 owner」才允许写：

```
server 10.0.0.72
prereq yxrrset _owner.nms.ha.com TXT "192.168.21.88 1765700100 43"
update delete nms.ha.com. A
update add nms.ha.com. 30 IN A 192.168.21.88
update add nms.ha.com. 30 IN A 192.168.21.99
update add nms.ha.com. 30 IN A 192.168.1.88
send
```

`prereq yxrrset` 的值必须是**当前持有的那份租约文本**（ leader 每 10s 续约会更新代次/时间戳，写 A 时用最新的那份）。前置条件不满足时整个 UPDATE 被拒，说明本节点已不是 owner → 立即退出本轮写入、重新参与下一轮抢锁。

写完 `dig @10.0.0.72 +norecurse nms.ha.com A` 回读校验，集合不一致就重试并告警。换 leader 后新 leader 立即全量重算并覆盖，收敛掉多 leader 探测时点不同带来的决策漂移。

### 5.5 边界策略

| 场景 | 行为 |
|---|---|
| 全部健康 | 写入配置中的全部 IP；若当前 A 已一致则不写 |
| 部分 down | 只写健康的 IP |
| 全部 down | 删除整组 A 记录（客户端快速失败），恢复后重新写入 |
| 主节点恢复 | 按「粘性」策略，不自动回切，减少切换窗口 |
| 配置变更 | 下一轮探测后自动生效 |

### 5.6 程序模块

| 包 | 职责 |
|---|---|
| `cmd/gslb` | 单一二进制，子命令：`run` / `install` / `uninstall` / `check` / `config-show` / `--set-config` |
| `internal/config` | 本地 yaml + DNS TXT 配置解析与写入 |
| `internal/svc` | systemd 安装/卸载：unit 渲染、状态文件、回滚、systemctl 调用（照 ismad） |
| `internal/probe` | HTTP / TCP 健康检查，滞回状态机 |
| `internal/lease` | TXT 租约 CAS 抢锁与续约 |
| `internal/updater` | DNS UPDATE 封装、A 记录替换、回读校验 |
| `internal/dnscli` | `codeberg.org/miekg/dns` V2 封装：key 解析、UPDATE 构造、TSIG 签名、查询 |

单一二进制多子命令（ismad 同款），无 etcd / raft / memberlist 等依赖。核心是「探测循环 + 租约循环 + DNS UPDATE 封装」。

### 5.7 DNS 库选型：codeberg.org/miekg/dns V2（已实测验证，2026-12-16）

**结论：采用 V2 替代 exec `nsupdate`/`dig`**。已完成编译 + 报文往返验证（`v0.6.158`，Go 1.27.5），我们用到的能力全部覆盖：

| 需要的能力 | V2 API | 验证结果 |
|---|---|---|
| 构造 RFC 2136 UPDATE | `dns.NewMsg(zone, TypeSOA)` + `Opcode = OpcodeUpdate`；`Answer` 放 prerequisite、`Ns` 放 update | ✅ 215 bytes，prereq=1/update=3，Pack/Unpack 往返一致 |
| prerequisite CAS（`yxrrset`/`nxrrset`） | RR 进 `Answer`，`ClassANY`/`ClassNONE` + `TTL=0`；响应看 `Msg.Rcode` | ✅ `RcodeYXRrset=7` / `RcodeNXRrset=8` / `RcodeYXDomain=6` |
| delete + add A / add TXT | `dns.New("name ttl IN A ip")` → `Ns`；delete 用 `ClassNONE`+`TTL=0` | ✅ 多条 RR 同一报文，原子发送 |
| 查询配置/租约/A（`+norecurse`） | `dns.NewMsg(name, type)` + `RecursionDesired=false` | ✅ TXT/A 查询均正常 Pack |
| TSIG HMAC 签名 | 预置 `m.Pseudo = []RR{dns.NewTSIG(key, algorithm, 0)}` → `dns.TSIGSign(m, HmacTSIG{Secret}, &opt)`；算法取自 key 文件（默认 hmac-sha256） | ✅ 五种 HMAC 均做过签名/校验回环测试；响应用 `TSIGVerify(m, signer, &TSIGOption{RequestMAC})` 校验 |
| BIND key 文件读取 | **无 `ReadKeyFile` 便捷方法**，需自行解析 name/algorithm/base64 secret 构造 `HmacTSIG` | ✅ 支持标准 BIND key 文件、仅 secret 文件、`nsupdate -y` 内联三种形态；`hmac-md5` 库不支持，明确拒绝 |

**V2 与 v1 的关键差异（写码时注意）**：

- `Client.Exchange(ctx, m, network, address)` 多了 `context`；**不自动 TSIG**，必须显式 `TSIGSign`/`TSIGVerify`
- TSIG RR 必须预置到 `Msg.Pseudo`，否则 `TSIGSign` 报 `no TSIG signature: sign`
- 没有 v1 的 `dns.Update` / `KeyRing` / `ReadKeyFile` 便捷封装，UPDATE 用 `Msg` 手工拼（见 `update_test.go` 官方示例）
- RR 模型是 `Header` + `RDATA`，`dns.New("...")` 解析文本构造仍可用

**收益**：去掉对 `nsupdate`/`dig` 外部命令的依赖（虽现场已装 bind-utils），错误判断从解析命令行输出变成直接的 `Msg.Rcode`，CAS 失败判定更可靠；单二进制部署更干净。

**传输与重试**：默认 UDP（与 nsupdate 一致）。`internal/dnscli` 的 `roundTrip` 把一次查询/UPDATE 的总超时等分成最多 3 次尝试（每次重建并重新签名消息，类似 nsupdate 的 `-r`/`-u` UDP 重试）；仅传输错误重试，服务器返回任何 RCODE 或 TSIG 校验失败立即返回、不重试。

## 六、DNS 侧配置（独立 zone `nms.ha.com`，10.0.0.72 的 BIND9 容器）

现场 BIND9 跑在 `/opt/jingc/bind9` 的 Docker Compose：`config/` → `/etc/bind`，`zones/` → `/var/lib/bind`，容器名 `bind9`，`named -u bind -g`。直接在该机以 root 跑 `scripts/bind-setup.sh`（默认 zone=`nms.ha.com`、key=`ha-dns-key.`，可传 `ZONE KEY_NAME`）：备份 `config/`、`zones/` → 生成 key → 写 include → 容器内 `named-checkconf`/`named-checkzone` 校验 → 仅在变更时 `docker restart bind9`。

新增文件（`/opt/jingc/bind9/` 下）：

- `config/ha-dns-key.key`：独立 TSIG key（HMAC-SHA256，`ha-dns-key.`）
- `config/nms.ha.com.conf`：`include` key + zone 块，`allow-update { key "ha-dns-key."; };`
- `config/named.conf.local` 末尾追加 `include "/etc/bind/nms.ha.com.conf";`
- `zones/db.nms.ha.com`：SOA / NS / `ns1.nms.ha.com. A 10.0.0.72`（owner `bind:bind`）

`nms.ha.com` 是独立 zone（不挂在 `harman.com` 下），不需要也不应在 `harman.com` 区加委派；`harman.com` 的 `allow-update` 仍只授权给 `vcs-key`（InfoScale VCS）。客户端直连 10.0.0.72 即可解析；若经其他递归服务器解析，需要在那边为 `nms.ha.com` 加委派或 forward：

```conf
nms.ha.com.          IN NS ns1.nms.ha.com.
ns1.nms.ha.com.      IN A  10.0.0.72
```

`nsupdate -k` / gslb agent 用的 key 文件即 `config/ha-dns-key.key`（拷到每台 VM 的 `/etc/gslb/ha-dns-key.key`，0640 `root:gslb`）。

## 七、部署（systemd 原生服务，不进 NMS compose）

**决策变更**：本程序**不加入 NMS 的 docker-compose**，而是像 ismad 一样作为 systemd 原生服务直接跑在 VM 上。理由：NMS 容器挂掉/重启/被 compose 重建时，DNS agent 必须独立存活并执行摘除；放进 compose 会把两者生命周期绑死。形态对齐工作区现有 `wireless/ismad`（`internal/svc/install.go`、`internal/svc/unit.go`）。

### 7.1 安装方式（照 ismad 的自安装模型）

程序自带 `install` / `uninstall` 子命令，幂等安装、带回滚：

```bash
sudo ./gslb install --config ./gslb.yaml --source-dir ./dist
sudo systemctl status gslb
sudo ./gslb uninstall [--purge]
```

`install` 做的事（与 ismad 一致）：

1. `CheckRoot()` 检查 `os.Geteuid()==0`，提示用绝对路径 `sudo /usr/local/bin/gslb install`
2. 校验 systemd 可用（`/run/systemd/system` 或 `systemctl`）
3. 校验/创建专用系统用户（默认 `gslb`，`useradd --system --home-dir /var/lib/gslb --shell /sbin/nologin`）
4. 复制二进制到 `/usr/local/bin/gslb`（0755）；检查 source == dest 时跳过，避免自复制截断
5. 安装配置到 `/etc/gslb/gslb.yaml`（0640，服务用户属主）；**已存在则不覆盖**，把本次传入的新源配置另存为 `.new`（0640，服务用户属主），不是旧配置的副本
6. 创建运行目录 `/var/lib/gslb`、`/var/log/gslb`（0750）
7. 备份旧 unit → 写 `/etc/systemd/system/gslb.service`
8. 写状态文件 `/etc/gslb/installed.json`（0600），记录 user/paths/unit，供 uninstall 精确还原
9. `systemctl daemon-reload` → `enable` → `start`
10. 任一步失败按 rollbackPlan 逆序回滚并再次 daemon-reload

### 7.2 systemd unit（照 ismad 模板裁剪）

```ini
[Unit]
Description=DNS Failover Agent for nms.ha.com
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=gslb
ExecStart=/usr/local/bin/gslb run --config /etc/gslb/gslb.yaml
Restart=always
RestartSec=5s
TimeoutStopSec=15s
WatchdogSec=15s
NotifyAccess=main
MemoryMax=128M
TasksMax=64
StandardOutput=journal
StandardError=journal
SyslogIdentifier=gslb

# 与 ismad 不同：本程序不用 sudo、不读 /opt/VRTS，可安全加固
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadOnlyPaths=/etc/gslb/ha-dns-key.key

[Install]
WantedBy=multi-user.target
```

- `WatchdogSec` 默认 15s（`watchdog.seconds` 可配，0 = `max(15s, probe.interval × 5)`）。不再用 ismad 的「探测周期 ×3」：默认 2s DNS 超时下单轮最坏可达 ~11s，6s 阈值会误杀健康进程。心跳在 Cycle 的每个有界步骤后发（配置/探测/租约/写 A），单轮另有 `CycleTimeout = WatchdogSec - 2s` 上限，防止多次 2s 超时叠加
- `ProtectSystem=strict` 下如需写状态，须加 `ReadWritePaths=/var/lib/gslb /var/log/gslb`
- TSIG key 文件用 volume 的说法作废——本机文件路径 `/etc/gslb/ha-dns-key.key`，0640 `root:gslb`，agent 只读

### 7.3 本地配置（`gslb.yaml`）

字段命名对齐 ismad 的 `service:` 段，另加 DNS/探测配置：

```yaml
service:
  user: gslb
  binary_path: /usr/local/bin/gslb
  config_path: /etc/gslb/gslb.yaml
  work_dir: /var/lib/gslb
  log_dir: /var/log/gslb
  unit_name: gslb.service

dns:
  server: 10.0.0.72
  zone: nms.ha.com
  service_name: nms.ha.com
  key_file: /etc/gslb/ha-dns-key.key
  config_txt: _config.nms.ha.com
  owner_txt: _owner.nms.ha.com

probe:
  interval: 2s
  timeout: 1s
  fail_threshold: 3
  ok_threshold: 2
  mode: https              # http | https | tcp
  http_path: /nginxHealth
  http_method: GET         # GET | HEAD
  port: 1443
  tls_insecure: true       # skip TLS verify (curl -k)
  accept_any_status: false # require success status from health API

site: A               # 本节点所属站点；用于本地探测优先与链路故障判定
node_ip: 192.168.1.88
```

注意：**候选列表不放本地配置**，仍从 DNS TXT 读（改一处三节点生效）。本地 yaml 只放本机参数（站点、IP、keypath、探测节奏）。

### 7.4 运维命令

```bash
systemctl enable --now gslb
systemctl status gslb
journalctl -u gslb -f
sudo /usr/local/bin/gslb check      # 自检：DNS 可达、key 可读、配置 TXT 格式
sudo /usr/local/bin/gslb config-show  # 读当前 TXT 配置和 A 记录
sudo /usr/local/bin/gslb once --json  # 单周期结构化结果：leader/action/changed/target/skip_reason/events
sudo /usr/local/bin/gslb health-purge [--all] [--max-age 1h]  # 清理超期/全部 _health 残留 RR
```

日志默认写文件 `/var/log/gslb/gslb.log`（lumberjack 轮转 30MB×10/30 天/gzip）；unit 的 `StandardOutput=journal` 仍保留，但程序默认 `log.console: false`，journal 里只有 systemd 自身消息。需要同时输出 stderr 时设 `log.console: true`。

## 八、风险与边界

| 风险 | 说明 / 缓解 |
|---|---|
| 客户端缓存 | TTL 30s 只是理论上限，部分 resolver 可能无视低 TTL；长连接业务需客户端重试 |
| DNS 更新延迟 | 非强一致，切换窗口 = TTL + 探测周期 |
| 租约脑裂 | 必须用 prerequisite CAS + `@master +norecurse` 读，已在上文约束 |
| 单点 writer 失效 | 三节点均有 systemd agent，租约到期自动接管 |
| agent 依赖 NMS 生命周期 | 已排除：不进 compose，systemd 独立服务；NMS 容器重启不影响 DNS 摘除 |
| `ip_hash` / `least_conn` | DNS 层做不到，明确由应用侧 nginx 承担 |
| **跨站点链路故障误判** | 同站点候选全 down 时保留其 IP 并告警，不按服务全挂摘除（见 5.2） |
| **跨站点就近性** | 多 A + RR 会把 A 站客户端导到 B 站；是否分站点解析见第九节 |
| **跨站点写 DNS** | 三台 agent 分布两站点，均需能访问 `10.0.0.72:53`；DNS server 所在站点单故障时另一站点能否接管需确认。已支持 `dns.fallback_servers` 配置有序备用 `host:port`：仅当主/前序服务器发生网络错误或超时时才 failover；收到任意 RCODE 应答（含 SERVFAIL）或 TSIG 校验失败不切换，避免已应答/被拒 UPDATE 被重复发往另一台；`dns.timeout`（默认 2s）统一 daemon 与 CLI 的单服务器预算 |
| **leader 本机探测面全盲** | leader 到各 backend:1443 的路由/防火墙/TLS 全断但到 DNS 正常时，会按设计在 `fail×interval` 后摘除整组 A。已设第二观测点 `_health.<zone>`：各节点每轮发布一条 `node=<ip> <unixMs> healthy=... down=...`（每节点仅一条，同 UPDATE 内按 RDATA 删旧加新，首轮清理历史残留）；leader 本机见 0 健康后端时，若其他节点的新鲜 `_health` 记录仍报告健康 IP，则判为探测盲区并保留 A（`event=probe_blind`）；读 `_health` 得到非 NXDOMAIN 错误时也 fail-safe 保留 A（`event=health_read_error`）。退役节点的残留 `_health` RR 由 leader 按 `dns.health_gc_retention`（对称时间窗，默认 1h，0 关闭）节流清理（`event=health_gc`，至少 10 分钟一次，只删可解析的 peer 超龄记录，不碰本节点 RR），也可用 `gslb health-purge [--all] [--max-age 1h]` 手动精确删除（ClassNONE 按完整 RDATA 删单条，兄弟 RR 不受影响）。残余风险：所有节点的 1443 探测面同时全盲、或 `_health` 整体不可读而 A 本应为空时，摘除会被推迟；部署仍建议对 1443 端点做独立外部监控 |

## 九、待确认项

1. 新 zone `nms.ha.com` + 独立 TSIG key 在 10.0.0.72 上配置（`scripts/bind-setup.sh`，待现场执行）；客户端解析可达性（直连 / 委派 / forward）按现场确认。
2. 健康检查端点：已使用 nginx 健康接口 `GET https://<ip>:1443/nginxHealth`（返回 `OK`、HTTP 200，仅 2xx/3xx 算可达），不再依赖临时 `reportHAStatus`。
3. 配置入口用 `gslb --set-config`，还是对接你们现有配置中心？
4. 后端 IP 固定吗？固定就写 TXT；若会动态变化，需补充发现机制。
5. **就近性策略**：三个候选跨 A/B 两站点，是全局 RR（更简单、可能跨站访问）还是分站点解析（A 站客户端只拿 A 站 IP，需 view/ACL 或拆分域名）？
6. **DNS server 10.0.0.72 在哪站点**：若与某站点同机房，另一站点专线断时是否还能写 DNS？需要明确容灾口径。
7. **站点间链路故障口径**：专线断时保留远端 IP（避免误摘）还是按服务故障处理？当前方案默认保留 + 告警。

## 十、实施状态（2026-12-16）

第一版代码已落地在仓库根目录，未 commit（等确认）。结构：

```
cmd/gslb/main.go          单一二进制多子命令（run/once/check/config-show/
                            set-config/install/uninstall/validate-config/version）
internal/config             本地 yaml 解析/校验/模板
internal/dnscli             miekg/dns v2 封装：key 解析、TSIG、UPDATE、查询、RCODE
internal/updater            共享 TXT 配置解析、健康集合→A、幂等、带租约 prerequisite 写入
internal/probe              HTTP/TCP 并发探测、滞回状态机、跨站点链路故障防护
internal/lease              TXT 租约抢占/续约 CAS、优雅释放
internal/agent              主循环（读配置→探测→抢租约→写 A→回读）
internal/svc                systemd 自安装/卸载（照 ismad）、unit 加固、回滚
```

**验收（全部通过）**：`gofmt -l` 干净、`go vet ./...`、`go mod tidy` 无变更、
`go test -race ./...`（Windows 带 CGO 参数）、`go build`。

关键集成测试（用进程内最小权威 DNS server，无需 Docker/BIND）：

- `TestCycleEndToEnd`：完整走通 TXT 配置→探测→租约→写 A→回读，并验证第二轮幂等
- `TestSingleWriterAcrossNodes`：两节点争抢同一租约，只有一个 owner
- `TestStaleLeaderCannotOverwrite`：老 leader 用过期租约写 A 被 CAS 拒绝，记录不被覆盖（对应 5.4 第二道锁）

DNS server 侧准备脚本：`scripts/bind-setup.sh`（在 10.0.0.72 上以 root 执行）。
部署与运维命令见 `README.md`。

**环境说明**：本机无 Docker，端到端验证改用进程内最小权威 DNS server（实现
TXT/A 查询 + RFC 2136 prerequisite CAS + TSIG 签验），覆盖真实 DNS 全链路；
上线前仍建议在 10.0.0.72 上用真实 BIND 跑一遍 `gslb check` 与一次故障注入。

## 十一、后续演进

- 就近性若要求高，可引入 DNS view（按客户端源 IP 分段返回不同 A 记录），agent 逻辑不变、只增加视图配置
- 需要强一致配置时，再把 TXT 配置迁移到 etcd，agent 侧改动仅限 `internal/config`
