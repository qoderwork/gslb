# Changelog

## Unreleased

### Fixed
- 去掉 `SiteOf` 按 IP 网段猜站点；`_config.backends` 未带 `@SITE` 的候选仍正常工作
  （探测/租约/写 A/全挂删 A），仅不参与跨站点链路防护，并记一条 Info 提示
  （`event=backends_untagged`，按 IP 集合去重一次）。
- `status --json` / `config-show` 的 `backends` 契约固定为 `{"ip","site"}` 小写字段。
- `metrics.listen` 强制 loopback（`/metrics` 无鉴权，非 loopback 由 `Validate` 拒绝）；
  metrics HTTP 服务器补齐 Read/Write/Idle 超时与 `MaxHeaderBytes`。
- `site` 标签增加 `^[A-Za-z0-9_.-]{1,16}$` 校验。

### Changed
- systemd unit 重启策略改为永不放弃：`StartLimitIntervalSec=0`（原先 60s 内 5 次即熔断）。
  瞬时环境故障（磁盘满/DNS 抖动/网络未就绪）恢复后可自愈；重试频率仍由 `RestartSec=5s` 限制。

### Added
- `gslb check` / `gslb status` 对 `_health` 时间戳偏差 >30s 的对端输出时钟偏差 WARN；
  `status --json` 增加 `health.clock_skew`。
- 告警事件总线（异步、有界 128 队列、独立超时），`cycle_failing`/`cycle_recovered`
  经总线外发并计入 `gslb_events_total`。
- `run`/`once` 退出前 `CloseEvents(3s)` 限时 flush。
- `gslb install` 离线 TSIG 预检与 service 用户 key 可读性检查（`--skip-key-check` 逃生门）。
- systemd 沙箱收紧：`SystemCallFilter=@system-service`、`RestrictAddressFamilies`、
  `CapabilityBoundingSet=`、`PrivateDevices`、`ProtectKernel*`、`GOMEMLIMIT=96MiB` 等。
- `scripts/bind-setup.sh` 将已存在/新建的 TSIG key 统一为容器 bind 用户 `0640`。
- 真实 BIND 集成 CI（`bind-integration` job）、`scripts/package.sh` 发布物。
- README：NTP/chrony 前置条件、`gslb once` 并发提示、TSIG 密钥轮换（维护窗口）runbook。

### Security
- `golang.org/x/net` v0.63.0 → v0.64.0、`golang.org/x/crypto` v0.59.0 → v0.60.0
  （修复 GO-2026-7051/7052）；dependabot 增加 gomod 周更。
