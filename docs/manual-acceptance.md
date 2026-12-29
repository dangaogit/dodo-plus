# 手工验收 — Stub S1–S5 + **配置 profile** + App 真路径 + LaunchDaemon + P9–P12

## 配置 profile stub（类 OpenVPN：先验配置，不起隧道）

```bash
./scripts/verify-config-stub.sh          # 无 sudo
./scripts/verify-stub-suite-2-8.sh       # 规则热加载 / DNS fake-ip / peercred / session / linux hello / camouflage
```

说明：[`docs/profiles.md`](profiles.md)。**GeoIP 数据库加载为可选增量。**

真机验收项（需宿主特权或物理网络）：活 QUIC ping/connect、helper utun、`apply_netcfg`、生产证书。

## PROXY 慢流隔离

真实网络路径下的慢流隔离可在物理网络下手动验证；自动化验证仅使用回环 QUIC、Unix socket 模拟 TUN 和隔离容器，不替换当前运行的 App/client/helper。

1. 使用原规则和节点，先记录空载时几个确认走 PROXY 的域名的未缓存 DNS 耗时、capture/probe 路径和第二站点打开耗时。避免只测缓存命中，不必清空系统 DNS。
2. 同时运行慢上传/下载、AI 长任务，再重复这些访问。期望无关请求仍能前进，不因单流持续出现约 2.6 秒的 capture 超时后 probe 回退；短时丢包可观察到 `PROXY packet dropped` 日志。
3. PROXY 出现卡顿时，同步新建确定走 DIRECT 的请求作对照，记录同一时间点结果；本补丁未修 DIRECT 等待点。
4. 对照运行数小时，记录 DNS 失败、`PROXY flow cap`、`PROXY flow closed`、重连次数。慢流结束后新连接应恢复；流槽满时应拖慢新建连接而不是切断已有连接。
5. 在测试版本上手动断开/重连，确认旧连接任务/TUN 被回收；恢复原版本应恢复原有连接行为。不要用 `DODO_PER_FLOW_STREAM=0` 作回退，它现在禁用 PROXY TCP。

UI 绿色、ping 成功、短连接 Docker 验收均不能单独证明慢流隔离通过。连接级 QUIC 拥塞仍可能影响所有流量；记录上述数据后再决定是否需要进一步处理。

---

## LaunchDaemon helper + DNS stub（接近 OpenVPN：装一次，常驻）

**用户主路径（推荐）：**

```bash
./scripts/package-macos-dmg.sh    # Apple Silicon（arm64）Release App + DMG
# 打开 target/dmg/DodoPlus-macos.dmg → 拖到 Applications → Connect 一次（管理员密码）
# 钉钉/浏览器若提示「已损坏」：xattr -cr /Applications/DodoPlus.app
```

首次 Connect 时 App 从 `Contents/Helpers/` 自动安装 helper + `:53` dns-stub。之后 Connect / 退出 **不应再弹管理员授权**。

**Dev / CI：**

```bash
./scripts/rebuild-macos-app.sh --embed-helpers --open   # Debug + 内嵌 bins
./scripts/install-helper-launchdaemon.sh                 # 无 GUI 时手动装（需 sudo）
./scripts/verify-launchdaemon.sh                         # connect + 断言 daemon 在 client 退出后仍在
```

卸载：`./scripts/uninstall-helper-launchdaemon.sh`  
说明：[`docs/macos-launchdaemon.md`](macos-launchdaemon.md)

---

## App 真路径（默认真 utun + 泵，不改 DNS）

```bash
./scripts/verify-app-real-path.sh   # 需 sudo
```

期望：`tun_name=utunN`、`TUN pump spawned`、icmp probe OK。无 `--apply-netcfg` 时 **不应** 劫持系统 DNS；连上且 mode ≠ off 时 helper 会装 Capture（`0.0.0.0/1` + `128.0.0.0/1`）。Disconnect / `set_mode off` 清 Capture。

未装 LaunchDaemon 时：带 `Contents/Helpers` 的 App 会在首次 Connect 弹一次管理员授权并自动安装；否则可能弹授权拉起 ephemeral helper，或复用已有 sock。

| 环境变量 | 含义 |
|----------|------|
| `DODO_MOCK_TUN=1` | 回退 mock helper + Netcfg 记账 |
| `DODO_APPLY_NETCFG=1` | 真路径也劫持 DNS/铺路由（慎用） |
| `DODO_EXTERNAL_SERVER=1` | 不自启本地 server（用 Docker） |
| `DODO_HELPER_SOCK=…` | 强制 helper sock 路径 |

---

## 一键 Stub（无 sudo）

```bash
./scripts/verify-s1-s5-stub.sh
```

App stub 验收：`DODO_MOCK_TUN=1 open …/DodoPlus.app`

CI：`.github/workflows/stub-verify.yml`（不含 App 真路径 / P12）。

---

## P9 / P10 / P11 / P12

见各 `scripts/verify-p*.sh`。P12 含 DNS `:53` + apply-netcfg，需完整回滚清单。

### P12 手动回滚

```bash
sudo networksetup -setdnsservers "Wi-Fi" Empty
sudo route -n delete -host 198.51.100.99
dscacheutil -flushcache
sudo killall -HUP mDNSResponder
sudo pkill -f dodo-dns-stub || true
sudo pkill -f dodo-helper || true
```

## Userspace Delivery（U1–U3）

```bash
./scripts/verify-u1-classify-mock.sh   # 无 sudo：rule Capture + 默认不 pave
./scripts/verify-u2-direct-tcp.sh      # TcpRelay / bind 单测；现场 curl 需 DODO_U2_LIVE=1
./scripts/verify-global-routes.sh      # rule+global 都装 0/1；off 清除
```

- 分类：保留地址 → 域名（DNS 身份 / SNI）→ CIDR / GeoIP → Mode 默认（rule=`default_outbound`，global=TUNNEL）
- GeoIP 库：`DODO_GEOIP_DB` 或 `~/.config/dodo-plus/GeoLite2-Country.mmdb`
- Fake-IP：仅 `DODO_FAKE_IP=1`（默认关，避免工具箱显示 198.18.x）
- 回滚：`DODO_DNS_PAVE=1`、`DODO_CAPTURE_GLOBAL_ONLY=1`
