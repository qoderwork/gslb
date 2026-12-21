# gslb 全新环境部署手册（从零到一）

> 面向首次部署。按本文顺序执行即可；所有路径、命令、参数均已对齐当前代码与脚本。
> 设计背景见 `docs/design.md`，日常运维见 `README.md` / `README.zh-CN.md`。
> 文中的 IP、zone、key 名、站点数、健康接口都是**示例**，可按现场替换（见各节的"可替换"说明）。

## 0. 拓扑与前置条件

```
                  ┌─────────────────────────────┐
                  │ DNS server（隐藏主）         │
                  │ 10.0.0.72:53                │
                  │ BIND9 docker-compose         │
                  │ /opt/jingc/bind9             │
                  │ zone: nms.ha.com             │
                  └──────────┬──────────────────┘
                             │ RFC2136 UPDATE (TSIG)
        ┌────────────────────┼────────────────────┐
        │                    │                    │
   cn1 192.168.1.88     cn2 192.168.21.88   cn3 192.168.21.99
        site=local           site=remote          site=remote
        └────────────────────┴────────────────────┘
                  健康探测：:<port><path>（示例 1443/nginxHealth）
```

前置条件：

1. **节点**：**至少 1 台**，N 台均可（1/2/3/4+ 都能工作，无需 quorum）。租约选主保证单写入者；
   副本越多冗余越好，但最少一台也能跑。上图是 3 台示例（cn1/cn2/cn3）。
   安装阶段需要 root 权限。
2. **网络**：所有节点都能到达 DNS server（示例 `10.0.0.72:53`，UDP+TCP）；
   leader 到各候选的**健康探测端点**可达。探测方式可配：默认 `https://<ip>:1443/nginxHealth`
   是**现场 NMS 安装后的 nginx 健康接口**，并非硬性要求——换成 `http`、其他 path/port，
   或 `tcp` 端口探测都可以（见 `probe.mode/http_path/port`）。
3. **DNS server**：10.0.0.72 上 BIND9 以 docker-compose 运行，目录 `/opt/jingc/bind9`，其中 `config/` → 容器 `/etc/bind`、`zones/` → 容器 `/var/lib/bind`，容器名 `bind9`。**不要动**现有的 `harman.com` / `nms.harman.com`（由 InfoScale VCS 维护）。
4. **时钟**：所有节点运行 NTP/chrony，节点间偏差远小于 1s（租约到期是绝对 Unix 时间戳，`_health` 跨节点比较）。
5. **构建机**：Go 1.27.5（见 `go.mod`）；Linux amd64/arm64 目标。
6. **服务用户**：本文用 `nms`（现场口径）；模板默认是 `gslb`，如用默认则把所有 `nms` 替换为 `gslb`。

## 1. 构建发布物（构建机）

```bash
cd gslb
make ci                          # 可选：fmt/vet/tidy/lint/race/build 全量门禁
make build                       # 产物：bin/gslb（本机架构）
# 或生成带校验和与升级文档的正式发布物：
VERSION=v1.0.0 scripts/package.sh
#   产物：dist/gslb-v1.0.0/bin/gslb-linux-amd64
#         dist/gslb-v1.0.0/bin/gslb-linux-arm64
#         dist/gslb-v1.0.0/SHA256SUMS / VERSION / gslb-v1.0.0-upgrade.md
```

> 注意 `install --source-dir` 指向的是**包含名为 `gslb` 的二进制的目录**：
> `make build` 用 `bin/`（`bin/gslb`）；若用 `package.sh` 的发布物，要先重命名：
> `install -m 0755 dist/gslb-v1.0.0/bin/gslb-linux-amd64 /tmp/gslb-dist/gslb`，
> 然后 `--source-dir /tmp/gslb-dist`。详见第 4 步。

## 2. DNS server 侧：建 zone 与 TSIG key（10.0.0.72）

```bash
# 在 10.0.0.72 以 root 执行
cd /opt/jingc/bind9
bash /path/to/gslb/scripts/bind-setup.sh [ZONE] [KEY_NAME]
# 示例（不传参数就用默认值）：
bash /path/to/gslb/scripts/bind-setup.sh nms.ha.com ha-dns-key.
```

**TSIG key 的生成与命名**：

- 脚本第一个参数是 zone（示例 `nms.ha.com`），第二个是 **TSIG key 名字**（示例 `ha-dns-key.`，
  不带点会自动补）。两者都是**可自定义的**，不是固定值。
- 脚本生成的是标准 BIND key 文件（HMAC-SHA256），形如：
  ```
  key "ha-dns-key." { algorithm hmac-sha256; secret "BASE64=="; };
  ```
  每次运行复用已存在的 secret（幂等）；算法可在文件里改成 hmac-sha1/224/256/384/512。
- **key 名字的灵活规则**：agent 侧 `dns.key_name` **留空（推荐）** 时，自动采用 key 文件里
  的 `key "..."` 名字；若显式填了 `dns.key_name`，必须与 key 文件里的名字一致，否则
  `validate-config` / 启动会报 `key name mismatch`。所以"yaml 里的 key_name"和"key 文件里的
  source name"只要一致即可，叫什么都可以。

**手工生成 TSIG key（不用 bind-setup.sh 时）**：

`bind-setup.sh` 内部用 `openssl rand -base64 32` 生成 secret 并拼成 BIND key 文件；
等价的标准工具是 `tsig-keygen`（BIND 自带，容器内也有）。以下任一种方式都行，
产物都是同一个 BIND key 文件格式：

```bash
# 方式 A：tsig-keygen（宿主直接生成，需先装 bind9-utils：apt install bind9-utils）
tsig-keygen -a hmac-sha256 ha-dns-key. \
  > /opt/jingc/bind9/config/ha-dns-key.key
# 宿主没装 bind9-utils 时，用容器内的同一工具亦可：
# docker exec bind9 tsig-keygen -a hmac-sha256 ha-dns-key. > /opt/jingc/bind9/config/ha-dns-key.key

# 方式 B：本机 openssl（与 bind-setup.sh 内部等价）
SECRET=$(openssl rand -base64 32)
cat > /opt/jingc/bind9/config/ha-dns-key.key <<EOF
key "ha-dns-key." {
    algorithm hmac-sha256;
    secret "${SECRET}";
};
EOF

# 方式 C：直接调用脚本（推荐，幂等且会一起建 zone），见本节开头
```

生成后按需设权并校验：

```bash
# 容器内 bind 用户拥有（脚本会自动做；手工生成时需自己做）
chown "$(docker exec bind9 id -u bind):$(docker exec bind9 id -g bind)" \
  /opt/jingc/bind9/config/ha-dns-key.key
chmod 0640 /opt/jingc/bind9/config/ha-dns-key.key
docker exec bind9 named-checkconf /etc/bind/named.conf
```

> key 名字（`ha-dns-key.`）与算法（`hmac-sha256`）都可换；agent 侧 `key_name` 留空时
> 自动读取文件里的名字。支持的算法：hmac-sha1/224/256/384/512（hmac-md5 明确拒绝）。

脚本行为（幂等，可重复跑）：备份 `config/` 与 `zones/` → 生成/复用 TSIG key → 写
`config/<zone>.conf`（`include` key + zone 块，`allow-update` 授权给该 key，
`allow-query { any; }`）→ 容器内 `named-checkconf` / `named-checkzone` 校验 →
仅在有变更时重启 `bind9`。key 文件权限被归一化为容器内 bind 用户 `0640`。
脚本**不碰** `harman.com` / `vcs-key`。

产物（`/opt/jingc/bind9/` 下，文件名随参数变化）：

- `config/<key-name 去点>.key` —— TSIG key（拷给各 agent；示例 `ha-dns-key.key`）
- `config/nms.ha.com.conf` —— zone include
- `config/named.conf.local` 末尾追加 `include "/etc/bind/nms.ha.com.conf";`
- `zones/db.nms.ha.com` —— SOA / NS / `ns1.nms.ha.com. A 10.0.0.72`

校验：

```bash
docker exec bind9 named-checkconf /etc/bind/named.conf
docker exec bind9 dig @127.0.0.1 nms.ha.com SOA +short
```

**客户端解析**：直连 10.0.0.72 的客户端无需其他配置。若经其他递归服务器解析，
需在那台递归上加委派或 forward：

```conf
nms.ha.com.          IN NS ns1.nms.ha.com.
ns1.nms.ha.com.      IN A  10.0.0.72
```

## 3. 准备每台节点的配置与 key

以 cn1（`192.168.1.88`, site=local）为例。从仓库取模板：

```bash
# 构建机 → 每台 VM
scp configs/gslb.yaml root@192.168.1.88:/tmp/gslb.yaml
scp root@10.0.0.72:/opt/jingc/bind9/config/ha-dns-key.key /tmp/ha-dns-key.key
scp /tmp/ha-dns-key.key /tmp/gslb 二进制包 root@192.168.1.88:/tmp/
```

在每台 VM 上改两处（`/tmp/gslb.yaml`）：

```yaml
site: local          # cn1=local；cn2/cn3=remote
node_ip: 192.168.1.88   # 本节点 IP，必须出现在共享 backends 列表里
```

> `service.user: gslb` 是模板默认值，用现场口径 `nms` 时**不用改 yaml**——
> 第 4 步 `install --user nms` 会覆盖运行用户；但 key 属主要与之一致（见下）。
> 其他字段（zone `nms.ha.com.`、server `10.0.0.72:53`）按现场改。
> 若第 2 步自定义了 key 名/文件名（如 `mykey.key`），把 yaml 的 `dns.key_file` 改成
> `/etc/gslb/mykey.key`；`dns.key_name` 留空即可自动匹配文件里的名字。
> 健康探测接口同样是模板默认（NMS 的 `https://<ip>:1443/nginxHealth`），若现场没有 NMS
> 或想用别的端口/协议，改 `probe.mode/http_path/port`（见第 0 节与 `configs/gslb.yaml` 注释）。

## 4. 每台 VM 安装（systemd 自安装，root）

```bash
# 在每台 VM 上，以 root 执行
cd /tmp
chmod 755 ./gslb
chmod 600 ./ha-dns-key.key

# 1) 离线校验：key 可解码、算法匹配、配置自洽
./gslb validate-config --config /tmp/gslb.yaml

# 2) 安装（--source-dir 指向放有名为 gslb 的二进制的目录）
./gslb install \
    --config /tmp/gslb.yaml \
    --source-dir /tmp \
    --user nms --create-user

# 3) 把 key 放到服务用户可读的位置（install 只管配置/unit，不管 key）
install -o root -g nms -m 0640 /tmp/ha-dns-key.key /etc/gslb/ha-dns-key.key

# 4) 启动并确认
systemctl daemon-reload
systemctl enable --now gslb
systemctl status gslb
```

`install` 会：校验 systemd 可用、检查/创建服务用户、安装二进制到
`/usr/local/bin/gslb`、安装/保留配置到 `/etc/gslb/gslb.yaml`（已存在则保留并另写 `.new`）、
写 unit `/etc/systemd/system/gslb.service`（含 watchdog 与沙箱加固）、写状态文件
`/etc/gslb/installed.json`，任一步失败自动回滚。源配置存在时还会做离线 TSIG 预检
（含 key 对服务用户的可读性检查），坏密钥直接失败而不是 crash-loop。

对 cn2 / cn3 重复第 3、4 步，只改 `site` 与 `node_ip`。

## 5. 首次启动与共享配置

空 zone 首次运行时，每个节点会自动向 `_config.nms.ha.com` TXT 注册自己
（`backends=<ip>@<site>` + 默认 `ttl/interval/fail/ok/probe`），**无需手工建 TXT，
也无需执行 `set-config` 就能正常 failover**。

`set-config` 是**可选**的进阶操作，仅在需要以下能力时才做：

- 把 `backends` 列表变成运维所有（写入 `managed=1`），此后运行中的节点**不会**再把自己
  加回来——摘节点只需改列表；
- 想显式统一 `ttl/interval/fail/ok/probe` 等共享参数（不写就用各节点本地 YAML / 首启默认）。

```bash
# 可选：任意一台上执行（写的是共享 TXT，全集群生效）
gslb set-config --config /etc/gslb/gslb.yaml \
    --backends '192.168.1.88@local,192.168.21.88@remote,192.168.21.99@remote' \
    --ttl 30 --interval 2 --fail 3 --ok 2 \
    --probe https:/nginxHealth:1443
# 注意：--probe / --backends 都是示例；健康接口非 NMS 时按实际 mode/path/port 改写。
```

> 节点改本地 `site` 后会自动把自己那条的 `@site` 同步到 TXT（`event=site_synced`），
> 无需重跑 `set-config`。缺 `@SITE` 的候选也能工作（探测/写 A/全挂删 A 不受影响），
> 只是不参与跨站点链路防护，并有一条例外 Info 提示。

## 6. 验收清单

```bash
# 所有节点均执行
gslb check                       # DNS/key/共享配置自检 + 时钟偏差提示
gslb status                      # owner / 租约剩余 / A 集合 / backends / _health
gslb status --json               # 机器可读（backends 为 {"ip","site"}）
gslb config-show                 # 共享 TXT 原文 + A 集合
gslb once --json                 # 跑一个决策周期（排障用，勿与 daemon 并发高频执行）
systemctl is-active gslb         # active
systemctl show gslb -p NRestarts -p WatchdogUSec
tail -f /var/log/gslb/gslb.log   # 结构化 JSON 日志（lumberjack 轮转）
```

在 DNS server 上核对权威数据：

```bash
docker exec bind9 dig @127.0.0.1 nms.ha.com A +short          # 健康 IP 集合
docker exec bind9 dig @127.0.0.1 _owner.nms.ha.com TXT +short # 租约持有者
docker exec bind9 dig @127.0.0.1 _config.nms.ha.com TXT +short
docker exec bind9 dig @127.0.0.1 _health.nms.ha.com TXT +short
```

**预期**：所有节点 active、`NRestarts=0`；`_owner` 只有一台；A 集合等于健康 IP 集合
（本例 21.88 的探测不通则被摘，A 为 `192.168.1.88` + `192.168.21.99`）；
`_config` 含各节点自注册的 `backends=`（若执行了第 5 步 `set-config` 则还含 `managed=1`）；
`_health` 每节点一条。

**故障切换演练**（可选但推荐）：停掉当前 owner 的 `systemctl stop gslb`，
观察另一个节点在租约到期（≤30s）后接管，`status` 的 `is_owner` 翻转、A 集合不变。

## 7. 可观测性（可选）

```yaml
# 在每台 /etc/gslb/gslb.yaml 中（改后 systemctl restart gslb）
metrics:
  listen: "127.0.0.1:9298"   # 只能 loopback；/metrics 无鉴权
alert:
  url: "https://<内网 webhook>"  # 留空则告警只写日志
```

```bash
curl -s http://127.0.0.1:9298/metrics | grep gslb_
gslb metrics --config /etc/gslb/gslb.yaml   # 等价于抓上面的端点
```

## 8. 升级与回滚

```bash
# 升级（单节点）：停服 → 备份 → 换二进制 → 校验 → 启动
systemctl stop gslb
cp -a /usr/local/bin/gslb /usr/local/bin/gslb.bak.<date>
install -m 0755 <new-binary> /usr/local/bin/gslb
gslb validate-config --config /etc/gslb/gslb.yaml
systemctl start gslb && systemctl is-active gslb

# 回滚：换回备份并启动
systemctl stop gslb
cp -a /usr/local/bin/gslb.bak.<date> /usr/local/bin/gslb
systemctl start gslb
```

配置变更需 `validate-config` + `systemctl restart gslb`（不热加载，改盘上文件会给一次告警）。

## 9. 常见坑

- `--source-dir` 必须是**含 `gslb` 文件的目录**；`make build` 是 `bin/`，`package.sh` 是
  `dist/gslb-<ver>/bin/gslb-linux-amd64`（需先重命名）。
- key 属主必须让服务用户（`nms`）可读：`0640 root:nms`；否则 install 预检或启动失败。
- 节点时钟不同步 → 租约提前过期、`_health` 被判 stale；`gslb check` 会打 `WARN: clock skew`。
- 客户端解析不到：若非直连 10.0.0.72，检查递归上的委派/forward。
- `gslb once` 会推进租约 generation，排障用，不要在 daemon 运行时高频执行。
- 无 `@SITE` 也能跑，但无跨站点链路防护；生产建议按第 5 步写全 `ip@site`。
