# Production server deploy

Targets: **AlmaLinux 9** and **Debian-series** (bookworm), plus Docker images already under `deploy/docker/`.

For **production TLS + AUTH + portable client profiles**, see [`prod-tls.md`](prod-tls.md) and local test fixtures generated via `./scripts/gen-prod-tls-fixtures.sh`.

## Docker (CI / lab)

```bash
# Debian (default)
docker compose -f deploy/docker/docker-compose.prod.yml up -d --build

# AlmaLinux 9
DODO_DOCKERFILE=deploy/docker/Dockerfile.almalinux9 \
DODO_SERVER_IMAGE=dodo-server:alma9 \
  docker compose -f deploy/docker/docker-compose.prod.yml up -d --build
```

Prod compose enables `--require-session` and an admin Unix sock for ops.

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

Then place TLS files and start:

```bash
#   /etc/dodo-plus/certs/server.crt
#   /etc/dodo-plus/certs/server.key
sudo systemctl start dodo-server
```

Unit: [`deploy/linux/dodo-server.service`](../deploy/linux/dodo-server.service) (`--require-session --max-clients 32`)  
Profile: [`deploy/linux/server.example.yaml`](../deploy/linux/server.example.yaml)  
Packager: [`scripts/package-linux-amd64.sh`](../scripts/package-linux-amd64.sh)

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
