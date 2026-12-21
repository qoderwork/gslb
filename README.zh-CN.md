# gslb

**gslb** 即 **Global Server Load Balancing**（全局服务器负载均衡）：面向跨 A
（`192.168.1.x`）、B（`192.168.21.x`）两个站点的三台 NMS/nginx 节点，基于 DNS
的健康门控全局负载均衡（DNS 调度层）。

它让 `nms.ha.com` 始终指向健康的后端。**不**碰 `nms.harman.com`
（归 InfoScale VCS 管），不做请求级负载均衡（那是 nginx 的事），也不依赖 Ceph。

名字有意取得比 `dns-update` 更宽：同一套控制循环后续可以扩展为多域名、权重、
就近解析 / DNS view 等 GSLB 能力，而不需要再改程序名。

完整设计、取舍以及与 Raft/etcd 的对比（包括为什么这里不需要集群）见
[docs/design.md](docs/design.md)。

[English](README.md)

## 工作方式（单个周期）

1. 从 DNS TXT `_config.nms.ha.com` 读共享后端配置
   （`backends=IP@SITE,...`、TTL、探测阈值）。改一处，三节点生效。
2. 并发探测**全部**候选（HTTP(S) 或 TCP），带滞回与跨站点链路故障防护
   （远端站点整体不可达、而本站点健康时，按链路断处理而非服务全挂）。默认
   探法使用 nginx 健康接口：`GET https://<ip>:1443/nginxHealth`，跳过证书校验
   （类似 `curl -k`），只把 2xx/3xx 当作可达，返回 `OK`。
   新 zone 首次运行时自动 bootstrap `_config.<zone>`（本机探针/TTL 设置 + 本节点的
   `backends=<ip>@<site>`），其他节点各自追加自己的条目后合并。配置只需 `dns.server`、
   `dns.zone`、`dns.key_file`、`site`、`node_ip`；`service_name`、`config_txt`、
   `owner_txt`、`health_txt`、`key_name` 均可留空并按 zone/key 文件自动推导。
   每轮还把本节点健康视图发布为 `_health.<zone>` 中**唯一一条** TXT
   （`node=<ip> <unixMs> healthy=<ip,...> down=<ip,...>`）：同一 UPDATE 内按完整
   RDATA 精确删除上一轮旧记录再 ADD，进程首轮先清理本 node 的历史残留，因此 RRset
   不会随轮次增长，也不会误删其他节点的记录。
3. 用 RFC 2136 prerequisite CAS 抢占 / 续约 DNS TXT 租约 `_owner.nms.ha.com`。
   只有租约持有者继续后续步骤。
4. 把 `nms.ha.com` 的 A RRset 对齐到健康 IP：一个 UPDATE 内 `delete + add`，
   并附带租约文本的 prerequisite。幂等：集合不变不写。写完回读校验。本节点探测到
   0 个健康后端时，删除 A 前会先读 `_health.<zone>`：若其他节点的新鲜记录仍报告
   健康 IP，判定为本节点探测路径盲区（`event=probe_blind`），保留 A；若
   `_health` 读取失败（NXDOMAIN 视为空，其他 RCODE 为错误），为避免在未知状态下
   盲删，同样保留 A（`event=health_read_error`）。

## 构建

```bash
make build          # 产物 -> bin/gslb
make ci             # fmt + vet + tidy + lint + race 测试 + build
```

Windows 上 `go test -race` 需要 CGO 参数（Makefile 已自动处理）：
`CGO_CFLAGS="-O2 -g" CGO_LDFLAGS="-lsynchronization"`。

> 排查提示：若反复并发跑测试时报 `An operation on a socket could not be
> performed because the system lacked sufficient buffer space...`，是 Windows
> 临时端口 / TIME_WAIT 的短暂耗尽（不是程序漏洞），等 1~2 分钟或用
> `go test -p 1 ./...` 串行跑即可；探测用 `http.Client` 已使用独立 Transport，
> 测试结束会主动关闭空闲连接。

## DNS 服务器准备

`10.0.0.72` 上 BIND9 以 Docker Compose 运行在 `/opt/jingc/bind9`：
`config/` 挂载到 `/etc/bind`，`zones/` 挂载到 `/var/lib/bind`，容器名
`bind9`。在该机以 root 执行 `scripts/bind-setup.sh`（默认 zone=`nms.ha.com`、
key=`ha-dns-key.`，可传 `ZONE KEY_NAME` 覆盖）。脚本会先备份 config/zones，
创建专用 TSIG key 与 `nms.ha.com` zone（`allow-update` 只授权给该 key），
在容器内用 `named-checkconf` / `named-checkzone` 校验，仅在确有改动时重启
`bind9`。全程不碰 `harman.com` / `nms.harman.com`（归 InfoScale VCS 管）。

`nms.ha.com` 是独立 zone：直连 10.0.0.72 的客户端无需其他配置；若经其他递归
服务器解析，需要在那边为 `nms.ha.com` 加委派或 forward。

把生成的 key 文件拷到每台 VM：

```bash
scp root@10.0.0.72:/opt/jingc/bind9/config/ha-dns-key.key /tmp/
sudo install -o root -g gslb -m 0640 /tmp/ha-dns-key.key /etc/gslb/ha-dns-key.key
```

### TSIG 算法与 key 格式

签名算法从 key 文件里的 `algorithm` 行读取；底层 `codeberg.org/miekg/dns` v2
只支持 `hmac-sha1`、`hmac-sha224`、`hmac-sha256`、`hmac-sha384`、`hmac-sha512`
五种（主流是 sha256/384/512），`hmac-md5` 已废弃且库不再支持——配了会明确报错，
**不会静默回退到 sha256**。算法必须与 DNS 服务端一致，否则签名会被判 `BADSIG`。

key 文件的三种给法：

| 形态 | 配置 |
|---|---|
| 标准 BIND key 文件（推荐） | `dns.key_file: /etc/gslb/ha-dns-key.key`，内含 `key "x." { algorithm hmac-sha512; secret "…"; };` |
| 只有 secret 的 key 文件 | `dns.key_file` + `dns.key_name`（必填）+ `dns.algorithm`（不填默认 hmac-sha256） |
| `nsupdate -y` 风格内联 | `dns.key: "hmac-sha512:ha-dns-key.:BASE64=="`，此时不要设 `dns.key_file`；也接受 `ha-dns-key.:BASE64==` 或裸 base64（后两者需配 `dns.key_name`） |

`dns.algorithm` 只在 secret-only 场景下用于补齐算法；若 key 文件已带 `algorithm`
且两处不一致，启动会直接报 mismatch。算法名大小写、末尾点都容忍（BIND 的
`hmac-sha512` 与库常量 `hmac-sha512.` 等价）。`gslb validate-config` 会打印解析出的
key name / algorithm，可用于上线前核对。内联 key 是明文写在配置里的，生产优先用
key 文件。

## DNS 超时与服务器 failover

`dns.timeout`（默认 `2s`）限定**整次逻辑操作**（UDP 重试 + TCP 回退 + fallback
共享）的总预算，守护进程与所有 CLI 子命令共用这一配置。`dns.fallback_servers` 是可选的附加 `host:port`
服务器有序列表：

- 仅当对主服务器（或前一个 fallback）发生传输级故障（超时/网络错误）时才切换；
- 收到带任意 RCODE 的 DNS 应答（包括 `SERVFAIL`/`REFUSED`）或 TSIG 校验失败时
  立即返回，**不**向其他服务器重发，避免已应答/被拒绝的 UPDATE 在另一台上被
  语义不明地重复执行；
- `dns.timeout` 是**整次逻辑操作**的总预算（不是单台服务器）：有多台服务器时按剩余时间/剩余服务器数均分，避免主服务器黑洞把最坏耗时放大 N 倍、拖过 CycleTimeout；
- 默认 `2s` 是按默认 `watchdog.seconds=15`（`CycleTimeout=13s`）推出来的：一次 Cycle 最坏有 5 次 DNS 调用（`timeout × 5 ≤ CycleTimeout`），`validate-config` 会在启动时校验这个组合；调大 `dns.timeout` 需同步调大 `watchdog.seconds`；
- `fallback_servers` 留空时行为与之前完全一致（单服务器）。

## 每台 VM 安装

```bash
# --source-dir 需指向含名为 gslb 的二进制的目录：make build 产物在 bin/；
# 若用 scripts/package.sh 的 dist/gslb-<ver>/bin/gslb-linux-amd64，先重命名到该目录。
sudo ./gslb install --config ./gslb.yaml --source-dir ./bin --create-user
sudo systemctl status gslb
journalctl -u gslb -f
```

全新环境从零到一的完整步骤（前置条件、DNS 侧建 zone、key 分发、逐台安装、验收、
故障切换演练）见 `docs/DEPLOY.md`。

守护进程以 `gslb` 用户由 systemd 运行（不在 NMS compose 栈内），因此 NMS
容器重启不会停掉 DNS 故障切换。`install` 会保留已有的 `/etc/gslb/gslb.yaml`
（另写 `.new` 模板），任一步失败自动回滚。当源 `--config` 文件存在时，
install 会先做一次离线 TSIG 预检（密钥可解码且与 `key_name`/算法匹配），
避免坏密钥装完后服务 crash-loop；可用 `--skip-key-check` 跳过。全新机器
模板安装（尚无源配置文件）会跳过预检并提示在写入正式配置后执行
`gslb validate-config`。

在 `gslb.yaml` 中按节点设置 `site` / `node_ip`（A：`192.168.1.88`，
B：`192.168.21.88`、`192.168.21.99`）。

**时钟同步是前置条件**：租约到期时间是绝对 Unix 时间戳、`_health` 记录跨节点比较，各节点
必须运行 NTP/chrony（偏差保持远小于 1s）。`gslb check` 与 `gslb status` 会对 `_health`
时间戳与本机时间相差超过 30s 的对端输出提示（`WARN: clock skew with ...`；
`status --json` 的 `health.clock_skew` 字段）。

### TSIG 密钥轮换（维护窗口）

gslb 同一时刻只支持一个 TSIG key，因此轮换需要一个短维护窗口（窗口内 zone 暂停可写，
A 记录保持最后一次值）：

1. **DNS 侧准备**：生成新 key（`dnssec-keygen` 或 gslb 的 key 文件格式），在 BIND 中与旧 key
   并列添加 `key "<new-name>" { ... };`；`allow-update` 暂时同时允许新旧两个 key
   （两条 `allow-update { key "<old>"; };` / `allow-update { key "<new>"; };`），
   `rndc reload` 并确认两个 key 均加载。
2. **分发**：把新 key 文件放到三个 agent 的 `/etc/gslb/ha-dns-key.key.new`
   （`root:<service-user>` 0640）。
3. **逐台切换 agent**，先 standby：把 `.new` 覆盖 `ha-dns-key.key`，
   `gslb validate-config` → `systemctl restart gslb` → `gslb check` 通过。
   混用密钥时未切换节点的写入会被拒（NOTAUTH），所以窗口要短，且先切 standby 再切
   当前 leader。
4. **收口 BIND**：`allow-update` 只留新 key，`rndc reload`，三台 `gslb check` 全部通过。
5. **删除旧 key**（BIND 配置与 key 目录备份），记录轮换日期。

窗口内如有节点来不及切换，不要收口：恢复旧 `allow-update`（两个 key 都保留）改期再轮换。
目前没有零停机双密钥重叠，后续 `fallback_keys` 支持后再做。

## 发布与升级

```bash
VERSION=v1.0.0 scripts/package.sh    # 输出 dist/gslb-v1.0.0/（bin/ + SHA256SUMS + 升级文档）
```

发布物包含 `bin/gslb-linux-amd64`、`bin/gslb-linux-arm64`、`SHA256SUMS` 和
`gslb-<version>-upgrade.md`（单节点升级/回滚步骤）。升级前先 `sha256sum -c SHA256SUMS`，
再停服 → 备份 `/usr/local/bin/gslb` → 替换 → `validate-config` → 启动；回滚即换回备份。

## 运维命令

```bash
gslb validate-config --config /etc/gslb/gslb.yaml
gslb check                        # DNS / key / 共享配置自检
gslb config-show                  # 查看当前共享配置 + A 集合
gslb status [--json]              # 值班视图：owner / 租约剩余 / A 集合 / backends / _health
gslb set-config --backends '192.168.1.88@A,192.168.21.88@B,192.168.21.99@B' \
                  --ttl 30 --interval 2 --fail 3 --ok 2 --probe https:/nginxHealth:1443
# 写入 managed=1：此后 backends 的 IP 列表归运维所有，运行中的节点不会把自己加回来。
# 摘节点直接改 --backends 列表即可，无需先停服务。
# 节点改本地 site 后会自动把自己那条的 @site 同步到 TXT（不增删 IP），无需重跑 set-config。
gslb once --json                  # 跑一个决策周期，输出结构化 JSON 结果
# 注意：once 仅用于排障。若它是租约持有者会抢占/续约（generation 递增）并写 A，
# daemon 在跑时手工执行可能造成一次无意义的主备抖动；CAS 双锁仍保证不会脑裂。
gslb health-purge [--all] [--max-age 1h]
                                  # 清理超期（默认 >1h）或全部 _health 记录
gslb uninstall [--purge]
```

### 可观测性（可选）

- **Prometheus 指标**：在本地 YAML 配置 `metrics.listen: "127.0.0.1:9298"`（空=关闭），进程启动后在
  `GET /metrics` 暴露 Prometheus 文本格式（标准库实现，无新依赖）：`gslb_is_owner`、`gslb_lease_remaining_seconds`、
  `gslb_healthy_backends`、`gslb_down_backends`、`gslb_link_failure_sites`、`gslb_backends_configured`、
  `gslb_target_a_size`、`gslb_last_success_cycle_timestamp_seconds`、`gslb_process_start_timestamp_seconds`、
  `gslb_cycles_total`、`gslb_cycles_failed_total`、`gslb_events_total{event="..."}`。`listen` 只能填
  loopback 地址（`127.0.0.1:PORT` / `[::1]:PORT` / `localhost`）：`/metrics` 没有鉴权，非 loopback 会被配置校验
  直接拒绝；需要跨机抓取时在前面加反代/防火墙。
- **告警 webhook**：配置 `alert.url: "https://..."` 后，关键事件会以 JSON（`event`/`node`/`message`/`time`/`attrs`）
  POST 到该地址；默认只发 `leader_lost`、`all_down`、`all_down_delete`、`readback_mismatch`、`cycle_failing`、
  `cycle_recovered`、`probe_blind`、`link_failure`、`health_read_error`，可用 `alert.events` 覆盖。发送走有界内存队列
  （128 条）异步进行：每次 POST 独立 3s 超时、不重试、使用脱离 Cycle 的 context，因此慢/不可达端点不会阻塞控制循环或
  饿死 watchdog；队列满时只丢弃 webhook 副本（结构化日志与 `gslb_events_total` 计数不受影响）。`run`/`once` 退出前会以
  最多 3s 等待队列刷空。发送失败只记 `event=alert_failed` 的 Warn。

`gslb once --json` 每轮输出一个结构化结果：`leader`、`action`
（`applied` / `unchanged` / `kept` / `skipped` / `failed`）、`changed`、`target`、
`reason`、`skip_reason`（如 `probe_blind`、`health_read_error` 或租约状态原因）、
本轮 `event=` 记录组成的 `events` 数组（含 `time`/`level`/`event`/属性），以及
周期失败时的 `error` 字段（进程仍以非零码退出）。

leader 还会按对称的 `dns.health_gc_retention` 时间窗（默认 `1h`，设 `0` 关闭）
节流清理超龄 peer `_health` 记录（最多每 10 分钟扫描一次），并输出
`event=health_gc`。退役节点可用 `gslb health-purge` 立即清理；两条清理路径都
不会删除无法解析的行。

日志写入 `/var/log/gslb/gslb.log`，按大小自动轮转（30 MB × 10 份、保留 30 天、
gzip）；需要同时输出到 stderr/journald 时设 `log.console: true`。

需要告警的关键事件统一带 `event=` 字段，可直接按它过滤/转发：`leader_acquired`、
`leader_lost`、`a_set_changed`、`all_down`、`all_down_delete`、`probe_blind`、
`health_read_error`、`health_gc`、`link_failure`、
`link_failure_cleared`、`cycle_failing`（连续 3 轮失败时一次）、`cycle_recovered`、
`readback_mismatch`、`a_apply_failed`。其中 `leader_lost`、`all_down`、`all_down_delete`、
`probe_blind`、`health_read_error`、`link_failure`、`cycle_failing` 为 WARN 级。
`readback_mismatch` 表示 UPDATE 已被确认、但写入后回读的 A 集合仍不一致；
`a_apply_failed` 覆盖其他 apply 错误（读取/UPDATE/查询的传输或 TSIG 失败），
二者均为 ERROR 级。

本地 YAML **不热加载**：程序启动时读一次，运行中每轮只检查文件的 mtime/size，
发现变化会打一条 `local config changed on disk; restart gslb to apply` 告警
（只打一次）。改完配置请先 `gslb validate-config`，再 `systemctl restart gslb`；
重启会先释放租约，其他节点无需等租约 TTL。需要热调整的是共享策略——写在
`_config.<zone>` TXT 里（`gslb set-config`），下一轮探测即生效。

## 设计要点

- **不组集群**：租约选主，无 etcd / Raft / memberlist。租约的代价与 1+2
  跨站点集群的 quorum 陷阱见 docs/design.md §4.3–4.4。
- **DNS 库**：`codeberg.org/miekg/dns` v2（已验证 UPDATE + TSIG + prerequisite
  CAS）。与 v1 的 API 差异见 docs/design.md §5.7。
- **共享配置热生效**：`fail`/`ok`/`interval` 每轮从 TXT 读取，但**只有 TXT 中实际存在的键才覆盖本地 YAML**；缺省键继续沿用本地值（解析器内置的 3/2/2s 只是缺记录时合成的默认值，不会强制覆盖）。`probe=` 也是同样口径：TXT 有 `probe=` 时按共享的 mode/path/port 三元组生效（https 的 path 不再被忽略），缺省时回退本地 `probe.mode/http_path/port`。`set-config` 写 `managed=1` 后 backends 的 IP 列表归运维所有，摘节点不会被自注册推翻；但节点改本地 `site` 后仍会把自己那条的 `@site` 同步到 TXT（只改自己 token、不增删 IP，`event=site_synced`），无需重跑 `set-config`。`interval` 同时决定租约续约检查节奏，共享 interval 与本地 `probe.interval` 的安全上限均为 `(lease.ttl - 单轮超时 CycleTimeout)/2`（默认 `(30s-13s)/2=8s`）；`set-config` 超限拒绝写入，`Config.Validate` 启动时校验该组合，绕过命令直接改 TXT 时 Agent 会钳制，且每个不同的超限值只告警一次。各节点 `lease.ttl` 不一致时，以集群中**最小的 lease.ttl** 为准；故障判定时间约为 `fail × interval`。`backends=` 的候选可以带 `@SITE`（如 `172.16.5.10@SITE1`）以启用跨站点链路防护；**缺 `@SITE` 也能正常工作**（探测、租约、写 A、全挂删 A 都不受影响），只是这些候选不参与链路防护，且每节点对该 IP 集合记一条 Info 提示（`event=backends_untagged`）；**不会按 IP 网段猜站点**（lab 是 192.168.x、客户现场多为 172.x，不能用同一套网段规则）。
- **防脑裂**：两道锁——租约抢占 CAS（§5.3）+ 每次写 A 的租约 prerequisite
  （§5.4）。`TestStaleLeaderCannotOverwrite` 证明老 leader 无法覆盖继任者写入的记录。
- **崩溃恢复**：`Restart=always` + `RestartSec=5s`；`watchdog.seconds` 默认 15s（单轮 `CycleTimeout=13s`），心跳在每个有界步骤后发。租约 TTL 30s，硬崩溃后备节点最多 30s 接管，期间 A 记录保持最后健康集合。
- **全后端 down**：删除整组 A 记录（客户端快速失败，不留旧 IP）；恢复后重新写入。
- **TSIG**：所有请求签名，响应强制校验签名；无签名响应直接失败，不再放行。
- **传输**：经典 DNS over UDP，请求携带 EDNS0（`UDPSize=1232`）避免 512 字节截断；
  响应若仍带 `TC` 位则自动改用 TCP 重发同一请求（重建并重签）。单次查询 / UPDATE
  在超时预算内最多尝试 3 次（对齐 `nsupdate` 默认 UDP 重试思路），丢一个包不会让本轮
  失败。服务器返回的 RCODE 或 TSIG 校验错误不重试，立即返回。
