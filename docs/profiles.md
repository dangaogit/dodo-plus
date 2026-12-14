# Server / client profiles (OpenVPN-like)

Client profiles also accept `ipv6: {capture: true, lan_bypass: true, filter_aaaa: true}`;
all three fields default to true, including when the block is absent. During
rule/global capture, global IPv6 is locally rejected rather than forwarded.
`lan_bypass` permits ULA via the physical interface, and `filter_aaaa` suppresses
AAAA while connected. `capture: false` opts out of raw IPv6 leak protection.

`kill_switch` defaults to `true`. After a successful connection, unexpected
transport failure keeps capture while reconnecting and pauses proxy traffic.
Disconnect restores direct networking. `kill_switch: false` opts back into
teardown on transport loss. See [ADR 0007](adr/0007-kill-switch.md).

YAML profiles validate **and** drive runtime TLS/auth/camouflage.

**GeoIP mmdb loading is deferred.**

## Files

| Role | Fixture |
|------|---------|
| Server stub | [`fixtures/profiles/server.stub.yaml`](../fixtures/profiles/server.stub.yaml) |
| Client stub | [`fixtures/profiles/client.stub.yaml`](../fixtures/profiles/client.stub.yaml) |
| Prod TLS pair | `fixtures/tls/server.prod.yaml` / `fixtures/tls/client.prod.yaml` (generated locally by `./scripts/gen-prod-tls-fixtures.sh`) |

## TLS modes

| `tls.mode` | Meaning |
|------------|---------|
| `dev` | Ephemeral cert / skip-verify (local stub only) |
| `files` | PEM paths: server `cert`+`key`, client `ca` |
| `inline` | PEM embedded: `cert_pem`/`key_pem`/`ca_pem` (portable, ovpn-like) |

## Auth (client)

```yaml
auth:
  username: alice          # optional in file; UI set_credentials preferred
  password: ""             # avoid storing; use UI / DODO_PASSWORD
  session_token: ""        # machine path
```

Server:

```yaml
auth:
  require_session: true
  users_file: /etc/dodo-plus/users.yaml
```

`users.yaml` holds the accounts. The running server reloads it; add, delete, and on/off do not restart the process.

```yaml
users:
  - name: alice
    password_hash: "$argon2id$..."
    enabled: true
tokens: ["machine-token-1"]
```

## CLI

```bash
./scripts/gen-prod-tls-fixtures.sh
./target/debug/dodo-server --verify-config fixtures/tls/server.prod.yaml
./target/debug/dodo-client --verify-config fixtures/tls/client.prod.yaml
./target/debug/dodo-client --ping --profile fixtures/tls/client.prod.yaml
./scripts/verify-prod-tls.sh
```

## Issue client profile (ovpn-like)

```bash
./scripts/issue-client-profile.sh \
  --profile /etc/dodo-plus/server.yaml \
  --remote vpn.example.com:443 \
  --username alice --password 'secret' --add-user \
  --ca /etc/dodo-plus/certs/ca.crt \
  -o alice.dodo.yaml
```

See [`prod-tls.md`](prod-tls.md).

## Datapath capacity

Server profiles accept an optional `capacity` section for per-connection bidi streams, process-wide TCP connections, reply queue depth and QUIC windows. Client capacity preferences live in `prefs.json` and can be set per field in Settings. See [ranges, resource sizing and examples](datapath-capacity.md).

### 服务器来源（F4）

启动优先级为显式 `--server` > 显式 `--profile` 或已保存 profile。没有 profile/CLI endpoint 时 daemon 仍提供导入和状态接口，连接返回 `no_profile`，不会默认连接 127.0.0.1:4433。损坏的已保存 profile 不阻止启动导入界面；显式 `--profile` 文件错误仍让命令失败，便于脚本发现错误。App 仅在显式设置 `DODO_SERVER` 时传 `--server`；DEBUG 开发服务器自动启动也以该变量为前提，Release 不自动启动。运行时主动导入 profile 会采用新配置的 endpoint。

### QUIC protocol migration (Phase 1 B3)

`transport.quic_protocol` accepts `auto` (default), `h3`, or `dodo0`.
Auto offers only H3, retries legacy only after TLS no_application_protocol
(QUIC 0x178), and remembers a successful legacy retry per address/SNI for 24 h.
Certificate errors, timeouts and authentication errors never cause downgrade.
Explicit `h3` does not fall back. This is independent of `transport.mode`;
UDP/TCP selection remains manual.

Servers accept H3 plus legacy dodo/0 by default. `quic.legacy_dodo0: false`
disables legacy; deploy that separately only after legacy usage reaches zero.
Status preserves `transport.active` as quic/tls_tcp for bridge compatibility;
`transport.protocol` reports h3/dodo/0/h2 and drives the UI protocol label.

`delivery.sni_peek` defaults to `true`. With negotiated CONNECT, rule-mode TLS
TCP on 443/80 can choose an exit from a bounded ClientHello peek when DNS
identity is missing. Set it to `false` for immediate IP/DNS-based routing.
The peek is capped at 2 KiB / 300 ms; port 22 and reserved destinations are not
delayed. Packet mode and legacy peers retain first-packet routing.
