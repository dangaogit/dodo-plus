# Production server deploy

Targets: **AlmaLinux 9** and **Debian-series** (bookworm), plus Docker images already under `deploy/docker/`.

For **production TLS + AUTH + portable client profiles**, see [`prod-tls.md`](prod-tls.md) and local test fixtures generated via `./scripts/gen-prod-tls-fixtures.sh`.

## Docker (Production / Lab)

`deploy/docker/docker-compose.prod.yml` runs `dodo-server` as an unprivileged container user (`UID/GID 10001`, `cap_drop: [ALL]`, `no-new-privileges:true`, `read_only: true`) with `--profile /etc/dodo-plus/server.yaml --strict-files --require-session --admin-sock /run/dodo-plus/server-admin.sock`.

Set `DODO_SERVER_CONFIG_DIR` (defaults to `/etc/dodo-plus`) to an absolute directory containing `server.yaml` (with `listen: "0.0.0.0:4433"`) and `certs/` (`server.crt`, `server.key`, `ca.crt`) readable by UID/GID `10001` (keep `ca.key` outside `DODO_SERVER_CONFIG_DIR/certs`):

```bash
# Debian (default)
DODO_SERVER_CONFIG_DIR=/etc/dodo-plus \
  docker compose -f deploy/docker/docker-compose.prod.yml up -d --build

# AlmaLinux 9
DODO_SERVER_CONFIG_DIR=/etc/dodo-plus \
DODO_DOCKERFILE=deploy/docker/Dockerfile.almalinux9 \
DODO_SERVER_IMAGE=dodo-server:alma9 \
  docker compose -f deploy/docker/docker-compose.prod.yml up -d --build
```

Map host port `443` to container `4433` via `DODO_QUIC_PORT=443` if desired. Prod compose enables `--strict-files`, `--require-session`, and an admin Unix sock on `/run/dodo-plus/server-admin.sock` (`tmpfs`).

## Bare metal / VM (systemd)

**Preferred (x86_64 package from Mac/CI):**

```bash
./scripts/package-linux-amd64.sh   # → dist/dodo-server-linux-x86_64-*.tar.gz
# copy tar to server, then:
tar xzf dodo-server-linux-x86_64-*.tar.gz && cd dodo-server-linux-x86_64-*
sudo ./install.sh
```

**Or build on the server:**

```bash
cargo build --release -p dodo-server
sudo ./deploy/linux/install-server.sh
```

Then place TLS files (keeping `ca.key` at `/etc/dodo-plus/ca.key` with `0600 root:root`, never inside `/etc/dodo-plus/certs/`) and start:

```bash
#   /etc/dodo-plus/certs/server.crt  (0640 root:dodo)
#   /etc/dodo-plus/certs/server.key  (0640 root:dodo)
#   /etc/dodo-plus/certs/ca.crt      (0640 root:dodo)
sudo systemctl start dodo-server
```

Unit: [`deploy/linux/dodo-server.service`](../deploy/linux/dodo-server.service) (`--require-session --max-clients 8`)
Profile: [`deploy/linux/server.example.yaml`](../deploy/linux/server.example.yaml)  
Packager: [`scripts/package-linux-amd64.sh`](../scripts/package-linux-amd64.sh)

New installations default to eight concurrent authenticated sessions. Automatic
H2 clients can share additional TCP members at low occupancy. See the
[allocation table](datapath-capacity.md#four-active-clients-eight-authenticated-sessions).
Existing systemd units and drop-ins retain explicit `--max-clients` arguments
when upgrading the binary. An explicit value other than eight keeps the static policy.

## Observability

With `--require-session`, admin sock supports:

| cmd | output |
|-----|--------|
| `health` | `ok` |
| `metrics` | Prometheus text (`dodo_sessions_active`, fd / UDP NAT counters) |
| `list` / `count` / `kick <token>` | session registry |

```bash
echo metrics | socat - UNIX-CONNECT:/run/dodo-plus/server-admin.sock
```

Logs: `RUST_LOG=dodo_server=info` → journald / container stdout.

## TLS

Prefer `tls.mode: files` in the server profile (see `docs/profiles.md`). Dev certs remain for local Docker only.

## Verify

```bash
./scripts/verify-production-deploy.sh
```
