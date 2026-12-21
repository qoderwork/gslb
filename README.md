# gslb

[English](README.md) | [简体中文](README.zh-CN.md)

**gslb** stands for **Global Server Load Balancing** — health-gated, DNS-based
global server load balancing (the DNS scheduling layer) for the three
NMS/nginx nodes across sites A (`192.168.1.x`) and B (`192.168.21.x`).

It keeps `nms.ha.com` pointing at the healthy backends. It does **not**
touch `nms.harman.com` (owned by InfoScale VCS), does not do request-level
load balancing (that is nginx's job), and does not depend on Ceph.

The name is intentionally broader than "dns-update": the same control loop can
grow into multi-domain, weighted, site-aware/view-based and other GSLB features
without renaming the program.

See [docs/design.md](docs/design.md) for the full design, rationale and the
comparison with Raft/etcd (including why no cluster is needed here).

## How it works (one cycle)

1. Read shared backend config from DNS TXT `_config.nms.ha.com`
   (`backends=IP@SITE,...`, TTL, probe thresholds). One edit reaches all nodes.
2. Probe **all** candidates concurrently (HTTP(S) or TCP), with hysteresis
   and a cross-site link-failure guard (a whole remote site being unreachable
   while the local site is healthy is treated as a link cut, not a service
   outage). The default probe uses the nginx health API:
   `GET https://<ip>:1443/nginxHealth` with TLS verification skipped (like
   `curl -k`); only a 2xx/3xx response (body `OK`) counts as reachable.
   On a fresh zone the first run bootstraps `_config.<zone>` itself (local probe/TTL
   settings + this node's `backends=<ip>@<site>` entry); other nodes add their own
   entries and the config is merged. Only `dns.server`, `dns.zone`, `dns.key_file`,
   `site`, `node_ip` are mandatory — `service_name`, `config_txt`, `owner_txt`,
   `health_txt` and `key_name` derive from the zone / key file. Each round also
   publishes this node's health view as exactly one TXT RR at `_health.<zone>`
   (`node=<ip> <unixMs> healthy=<ip,...> down=<ip,...>`): the previous RR is deleted
   by exact RDATA and the new one added in the same UPDATE, and the first round after
   start reconciles leftovers from earlier runs, so the RRset never grows per cycle
   and peer records are never touched.
3. Try to acquire/renew a DNS TXT lease `_owner.nms.ha.com` using an RFC 2136
   prerequisite CAS. Only the lease holder proceeds.
4. Reconcile `nms.ha.com` A RRset to the healthy IPs: `delete + add` in
   one UPDATE, itself guarded by a prerequisite on the lease text. Idempotent:
   no write when the set is unchanged. Read-back verifies the result. When the local
   probe sees zero healthy backends, `_health.<zone>` is read before deleting A: if a
   fresh peer record still reports healthy IPs the local probe path is judged blind
   (`event=probe_blind`) and the A set is kept; a failed `_health` read (NXDOMAIN means
   empty; other RCODEs are errors) also keeps the A set fail-safe
   (`event=health_read_error`).

## Build

```bash
make build          # -> bin/gslb
make ci             # fmt + vet + tidy + lint + race tests + build
```

On Windows, `go test -race` needs the CGO workaround (the Makefile applies it):
`CGO_CFLAGS="-O2 -g" CGO_LDFLAGS="-lsynchronization"`.

## DNS server preparation

On `10.0.0.72` BIND9 runs in Docker Compose at `/opt/jingc/bind9`:
`config/` is mounted at `/etc/bind`, `zones/` at `/var/lib/bind`, container
name `bind9`. Run `scripts/bind-setup.sh` as root there (defaults: zone
`nms.ha.com`, key `ha-dns-key.`; override with `ZONE KEY_NAME` args). It
backs up config/zones, creates a dedicated TSIG key and the `nms.ha.com` zone
with `allow-update` limited to that key, validates with `named-checkconf` /
`named-checkzone` inside the container, and restarts `bind9` only when
something changed. It never touches `harman.com` / `nms.harman.com`
(InfoScale VCS owns them).

`nms.ha.com` is an independent zone: clients querying 10.0.0.72 directly need
nothing else; other resolvers need a delegation or forward for `nms.ha.com`.

Copy the generated key file to each VM:

```bash
scp root@10.0.0.72:/opt/jingc/bind9/config/ha-dns-key.key /tmp/
sudo install -o root -g gslb -m 0640 /tmp/ha-dns-key.key /etc/gslb/ha-dns-key.key
```

### TSIG algorithms and key formats

The signing algorithm is read from the `algorithm` line of the key file. The
underlying `codeberg.org/miekg/dns` v2 can only sign with `hmac-sha1`,
`hmac-sha224`, `hmac-sha256`, `hmac-sha384` and `hmac-sha512` (sha256/384/512
are the mainstream choices). `hmac-md5` is deprecated and unsupported by the
library: it is rejected with an explicit error, never silently downgraded to
sha256. The algorithm must match the server's key or the update gets `BADSIG`.

| Key form | Configuration |
|---|---|
| Standard BIND key file (recommended) | `dns.key_file: /etc/gslb/ha-dns-key.key` containing `key "x." { algorithm hmac-sha512; secret "…"; };` |
| Secret-only file | `dns.key_file` + `dns.key_name` (required) + `dns.algorithm` (optional, defaults to hmac-sha256) |
| `nsupdate -y` style inline | `dns.key: "hmac-sha512:ha-dns-key.:BASE64=="`, with no `dns.key_file`; `ha-dns-key.:BASE64==` and bare base64 also work (the latter two need `dns.key_name`) |

`dns.algorithm` is only a fallback for secret-only keys. If the key file also
states an algorithm and the two disagree, startup fails with a mismatch error.
Case and a trailing dot are ignored (`hmac-sha512` == `hmac-sha512.`). Run
`gslb validate-config` to see the resolved key name and algorithm before
rollout. Inline keys are stored in clear text in the config file, so prefer a
key file in production.

## DNS timeout and server failover

`dns.timeout` (default `2s`) bounds the WHOLE logical operation (UDP retry +
TCP fallback + failover, shared across servers); the daemon and every CLI
command share this single setting.
`dns.fallback_servers` is an optional ordered list of additional
`host:port` servers:

- Failover happens only after a transport-level failure (timeout or network
  error) against the primary or an earlier fallback.
- A received DNS answer with any RCODE (including `SERVFAIL`/`REFUSED`) or a
  TSIG verification failure is returned immediately and is **not** re-sent to
  another server, so an answered/rejected UPDATE is never applied twice
  ambiguously.
- `dns.timeout` bounds the WHOLE logical operation, not each server: with
  several servers the remaining budget is shared (`remaining / servers left`),
  so a black-holed primary cannot multiply worst-case latency by N and blow
  past CycleTimeout.
- The `2s` default follows from the default `watchdog.seconds=15`
  (`CycleTimeout=13s`): a Cycle has up to 5 DNS calls in the worst case
  (`timeout x 5 <= CycleTimeout`). `validate-config` checks this combination;
  raising `dns.timeout` means raising `watchdog.seconds` too.
- With `fallback_servers` empty/unset, behavior is unchanged (single server).

## Install on each VM

```bash
# --source-dir must be the directory containing a binary named `gslb`:
# `make build` writes bin/gslb; if you use scripts/package.sh output
# (dist/gslb-<ver>/bin/gslb-linux-amd64), copy/rename it into such a dir first.
sudo ./gslb install --config ./gslb.yaml --source-dir ./bin --create-user
sudo systemctl status gslb
journalctl -u gslb -f
```

For a full from-scratch walkthrough (prerequisites, DNS zone setup, key
distribution, per-node install, acceptance checks, failover drill), see
`docs/DEPLOY.md`.

The daemon runs as `gslb` via systemd (not in the NMS compose stack), so an
NMS container restart cannot stop DNS failover. `install` keeps an existing
`/etc/gslb/gslb.yaml` (writes a `.new` template instead) and rolls back on
any failure. When the source `--config` file exists, install first runs an
offline TSIG preflight (key decodes and matches `key_name`/algorithm) so a bad
key fails the install instead of crash-looping the service; pass
`--skip-key-check` to bypass it. A fresh-host template install (no source
config yet) skips the preflight with a hint to run `gslb validate-config`
after writing the real config.

Set `site` / `node_ip` in `gslb.yaml` per node (A: `192.168.1.88`,
B: `192.168.21.88`, `192.168.21.99`).

**Clock sync is a prerequisite**: lease expiry is an absolute Unix timestamp
and `_health` records are compared across nodes, so every node must run
NTP/chrony (keep skew well under ~1s). `gslb check` and `gslb status` report
peers whose `_health` timestamp differs from local time by more than 30s
(`WARN: clock skew with ...`; `status --json` exposes `health.clock_skew`).

## Release and upgrade

```bash
VERSION=v1.0.0 scripts/package.sh    # writes dist/gslb-v1.0.0/ (bin/ + SHA256SUMS + upgrade doc)
```

The release contains `bin/gslb-linux-amd64`, `bin/gslb-linux-arm64`, `SHA256SUMS` and
`gslb-<version>-upgrade.md` (per-node upgrade/rollback steps). Verify with `sha256sum -c SHA256SUMS`,
then: stop, back up `/usr/local/bin/gslb`, install the new binary, `validate-config`, start; rollback is
restoring the backup.

### TSIG key rotation (maintenance window)

gslb supports one TSIG key at a time, so rotation is a short, planned window
(the zone is briefly not writable by anyone; the A record keeps its last value):

1. **Prepare** on the DNS server: generate the new key (e.g. `dnssec-keygen`
   or `gslb` key file format) and add a SECOND `key "<new-name>" { ... };` block
   next to the old one; keep the old key's `allow-update { key "<old>"; };`
   and temporarily add a second `allow-update` for the new key. Reload BIND
   (`rndc reload`) and confirm both keys load.
2. **Distribute** the new key file to all three agents as
   `/etc/gslb/ha-dns-key.key.new` (`root:<service-user>` 0640).
3. **Switch agents one at a time**, starting with standbys: move `.new` over
   `ha-dns-key.key`, run `gslb validate-config`, `systemctl restart gslb`,
   confirm `gslb check` passes. With mixed keys one node's writes are
   rejected (NOTAUTH) until it switches, so keep the window short and do
   standbys before the current leader.
4. **Cut over the zone**: replace `allow-update { key "<old>"; };` with the
   new key only, `rndc reload`, verify every node still passes `gslb check`.
5. **Remove the old key** block from BIND and from any backups of the key
   directory; record the rotation date.

If a node cannot be updated in the window, do not cut over — restore the old
`allow-update` (both keys stay valid) and retry later. There is no
zero-downtime overlap yet; a future `fallback_keys` option would allow two
credentials per agent.

## Operations

```bash
gslb validate-config --config /etc/gslb/gslb.yaml
gslb check                        # DNS/key/shared-config health
gslb config-show                  # current shared config + A set
gslb status [--json]              # on-call view: owner / lease left / A set / backends / _health
gslb set-config --backends '192.168.1.88@A,192.168.21.88@B,192.168.21.99@B' \
                  --ttl 30 --interval 2 --fail 3 --ok 2 --probe https:/nginxHealth:1443
# Writes managed=1: the backends IP list becomes operator-owned. Running nodes
# will not re-add themselves, so removing a node is just a list edit (no service
# stop). A node still syncs its own @site to the TXT after changing local site
# (event=site_synced; never adds/removes IPs), so no set-config rerun is needed.
gslb once --json                  # one decision cycle; emits structured JSON result
# NOTE: `once` is for troubleshooting only. If it is the lease owner it
# claims/renews the lease (bumps the generation) and writes the A set, so
# running it while the daemon is up can cause a needless failover blip;
# the CAS locks still prevent split-brain.
gslb health-purge [--all] [--max-age 1h]
                                  # purge stale (default older than 1h) or all _health RRs
gslb uninstall [--purge]
```

### Observability (optional)

- **Prometheus metrics**: set `metrics.listen: "127.0.0.1:9298"` in the local YAML (empty = disabled).
  The process serves Prometheus text format at `GET /metrics` (stdlib only, no new dependency):
  `gslb_is_owner`, `gslb_lease_remaining_seconds`, `gslb_healthy_backends`, `gslb_down_backends`,
  `gslb_link_failure_sites`, `gslb_backends_configured`, `gslb_target_a_size`,
  `gslb_last_success_cycle_timestamp_seconds`, `gslb_process_start_timestamp_seconds`,
  `gslb_cycles_total`, `gslb_cycles_failed_total`, `gslb_events_total{event="..."}`. `listen`
  must be a loopback address (`127.0.0.1:PORT` / `[::1]:PORT` / `localhost`): `/metrics` has no
  authentication, so a non-loopback value is rejected by config validation. Scrape it locally or
  put a reverse proxy/firewall in front.
- **Alert webhook**: set `alert.url: "https://..."` to POST critical events as JSON
  (`event`/`node`/`message`/`time`/`attrs`). Default allow-list: `leader_lost`, `all_down`,
  `all_down_delete`, `readback_mismatch`, `cycle_failing`, `cycle_recovered`, `probe_blind`,
  `link_failure`, `health_read_error` (override with `alert.events`). Delivery is asynchronous
  through a bounded in-memory queue (128 events): each POST gets its own 3s timeout with no retry
  and a detached context, so a slow/dead endpoint never blocks a cycle or starves the watchdog;
  if the queue fills, only the webhook copy is dropped (the structured log line and
  `gslb_events_total` counter remain). `run`/`once` flush queued events for up to 3s on exit.
  Delivery failures log a Warn with `event=alert_failed`.

`gslb once --json` emits one structured result for the round: `leader`,
`action` (`applied` / `unchanged` / `kept` / `skipped` / `failed`), `changed`,
`target`, `reason`, `skip_reason` (e.g. `probe_blind`, `health_read_error`,
or the lease state reason), an `events` array of the round's `event=` records
(`time`/`level`/`event`/attributes), and `error` when the cycle failed (the
process still exits non-zero).

The leader also garbage-collects peer `_health` RRs outside the symmetric
`dns.health_gc_retention` window (default `1h`; `0` disables) at most once
per 10 minutes, logging `event=health_gc`. Retired nodes can be removed
immediately with `gslb health-purge`; malformed/unparseable lines are never
deleted by either path.

Logs go to `/var/log/gslb/gslb.log` with size-based rotation (30 MB x 10
backups, 30 days, gzip). Set `log.console: true` to also mirror records to
stderr/journald.

Alertable events carry an `event=` field for filtering/forwarding:
`leader_acquired`, `leader_lost`, `a_set_changed`, `all_down`, `all_down_delete`,
`probe_blind`, `health_read_error`, `health_gc`,
`link_failure`, `link_failure_cleared`, `cycle_failing` (once at 3 consecutive
failures), `cycle_recovered`, `readback_mismatch`, `a_apply_failed`. `leader_lost`, `all_down`,
`all_down_delete`, `probe_blind`, `health_read_error`, `link_failure` and
`cycle_failing` are WARN level. `readback_mismatch` means the UPDATE was
acknowledged but the post-write A read-back set still differs; `a_apply_failed`
covers other apply errors (read/UPDATE/query transport or TSIG failures). Both
are ERROR level.

The local YAML is **not hot-reloaded**: it is read once at startup. Each cycle
only stats the file and logs a one-time
`local config changed on disk; restart gslb to apply` warning when its mtime
or size changes. After editing, run `gslb validate-config` and then
`systemctl restart gslb`; the restart releases the lease first so peers do not
wait out the lease TTL. Settings that need frequent changes belong in the
shared TXT (`gslb set-config`) and take effect on the next cycle.

## Design notes

- **No cluster**: single writer selected by a lease; no etcd/Raft/memberlist.
  Trade-offs and the quorum trap of a 1+2 cross-site cluster are in docs/design.md §4.3–4.4.
- **DNS library**: `codeberg.org/miekg/dns` v2 (validated: UPDATE + TSIG +
  prerequisite CAS). API differences from v1 are documented in docs/design.md §5.7.
- **Shared config is live**: `fail`/`ok`/`interval` are applied from TXT every
  cycle, but only the keys actually present override the local YAML; absent
  keys keep the local values (the parser's built-in 3/2/2s are synthesized
  defaults for missing records, not forced overrides). A `probe=` triple in
  TXT overrides mode/path/port (the https path is no longer ignored); when
  absent, local `probe.mode/http_path/port` are used. `set-config` writes `managed=1`, making
  `backends=` operator-owned; running nodes never re-add a removed node.
  `interval` also paces lease renewal checks, so both the shared and the local
  interval are capped at `(lease.ttl - cycle timeout)/2` (default
  `(30s-13s)/2 = 8s`); `set-config` rejects larger values, `Config.Validate`
  checks the combination at startup, and the agent clamps raw TXT edits and
  warns only once per distinct bad value. In a cluster whose nodes use
  different `lease.ttl` values, size it for the **smallest** TTL. Detection
  time is roughly `fail x interval`. A `backends=` candidate may carry an
  `@SITE` tag (e.g. `172.16.5.10@SITE1`) to enable the cross-site link-failure
  guard; **untagged candidates still work normally** (probe, lease, A update,
  all-down delete) — they are simply not covered by the link guard, and each
  node logs one Info hint per untagged IP set (`event=backends_untagged`). The
  site is **never** guessed from the IP network (lab runs 192.168.x, customer
  sites differ).
- **Split-brain**: two locks — lease claim CAS (§5.3) and lease prerequisite on
  every A write (§5.4). `TestStaleLeaderCannotOverwrite` proves a stale leader
  cannot overwrite the successor's record.
- **Crash recovery**: `Restart=always` with `RestartSec=5s`. `watchdog.seconds`
  defaults to 15s (cycle budget 13s) and is pinged after each bounded step;
  a hard crash leaves the A set untouched until the 30s lease expires and a
  peer takes over via CAS.
- **All-backends-down**: the A RRset is deleted so clients fail fast (no stale IPs); it is re-created once backends recover.
- **TSIG**: every request is signed and responses must be signed too; unsigned
  responses are rejected instead of silently accepted.
- **Transport**: classic DNS over UDP with EDNS0 (`UDPSize=1232`) so answers are
  not cut at 512 bytes; a response with `TC` set is retried once over TCP
  (rebuilt and re-signed). Each query/UPDATE makes up to 3 attempts inside its
  timeout budget (same idea as `nsupdate`'s default UDP retry), so one lost
  datagram does not fail a cycle. Server RCODEs and TSIG failures are returned
  immediately, never retried.
