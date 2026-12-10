# Deploying `dodo-server`

## Production targets

| Distro | Arch | Notes |
|--------|------|--------|
| **AlmaLinux 9** | `x86_64` | Primary production OS |
| **Debian** (bookworm+) | `amd64` / host arch | Secondary production OS |

Binary listens on UDP (QUIC). Default CLI bind is `127.0.0.1:4433` for local safety; containers and host-facing deploys must pass `--listen 0.0.0.0:4433`.

## Local Docker (Compose)

Compose builds the **Debian** image only (faster iteration; Alma is optional — see below).

```bash
# from repo root
docker compose -f deploy/docker/docker-compose.yml up -d --build

# host client smoke (dev cert / ALPN as usual)
cargo run -p dodo-client -- --ping --server 127.0.0.1:4433

docker compose -f deploy/docker/docker-compose.yml down
```

Port mapping: host `4433/udp` → container `4433/udp`.

## Build images manually

### Debian (default local / Compose)

```bash
docker build -f deploy/docker/Dockerfile.debian -t dodo-server:debian .
docker run --rm -p 4433:4433/udp dodo-server:debian
```

### AlmaLinux 9

```bash
docker build -f deploy/docker/Dockerfile.almalinux9 -t dodo-server:alma9 .
docker run --rm -p 4433:4433/udp dodo-server:alma9
```

## Apple Silicon note (`linux/amd64`)

AlmaLinux 9 production images are **`x86_64`**. On Apple Silicon, build with buildx and an explicit platform (QEMU emulation; slower):

```bash
docker buildx build --platform linux/amd64 \
  -f deploy/docker/Dockerfile.almalinux9 \
  -t dodo-server:alma9 \
  --load \
  .
```

Debian Compose builds use the native `linux/arm64` engine on Apple Silicon and are preferred for day-to-day local verify. Cross-check AlmaLinux amd64 images on CI or an x86_64 host before production.

## linux/amd64 release tarball

From any host with Docker buildx (including Apple Silicon):

```bash
./scripts/package-linux-amd64.sh                 # AlmaLinux 9 glibc (default)
DODO_PACKAGE_DISTRO=debian ./scripts/package-linux-amd64.sh
```

Produces `dist/dodo-server-linux-x86_64-<git-short-hash>.tar.gz` containing:

- `bin/dodo-server` (ELF x86_64)
- `install.sh` → systemd install
- `deploy/linux/{install-server.sh,dodo-server.service,server.example.yaml}`

On the server:

```bash
tar xzf dodo-server-linux-x86_64-*.tar.gz
cd dodo-server-linux-x86_64-*
sudo ./install.sh
# place /etc/dodo-plus/certs/{server.crt,server.key}; edit server.yaml
sudo systemctl start dodo-server
```

## Bare metal / VM

1. Prefer the amd64 tarball above, **or** build on the host: `cargo build --release -p dodo-server`
2. `sudo ./deploy/linux/install-server.sh` (or `sudo ./install.sh` from the package)
3. Open firewall UDP/443 (or 4433)
4. Place TLS certs; start: `systemctl start dodo-server`

See [`production-server.md`](production-server.md) and [`prod-tls.md`](prod-tls.md).

## 可选 TCP 通道（M1）

Linux 服务端在新建 H2 连接上优先采用内核 BBR。下列两个内核列表分别给出已注册的算法和普通进程可选的算法。

```sh
cat /proc/sys/net/ipv4/tcp_available_congestion_control
cat /proc/sys/net/ipv4/tcp_allowed_congestion_control
```

如果系统以模块提供 BBR，管理员可执行 `sudo modprobe tcp_bbr`，再确认两个列表中都包含 `bbr`。服务进程按套接字设置算法，系统默认设置继续用于其他连接。模块加载后，运行中的新版服务会在后续 H2 连接上重新检查。需要跨重启保留模块时，可按运维策略配置 `modules-load.d`。容器部署使用宿主内核的模块和策略。

服务日志 `H2 server TCP congestion controller` 记录实际选用的算法。给进程设置 `DODO_H2_TCP_CONGESTION=system` 可显式沿用系统设置。无法启用 BBR 时，连接继续使用系统选定的算法。[Linux TCP 套接字控制器选择](https://github.com/torvalds/linux/blob/v6.12/net/ipv4/tcp_cong.c#L394-L413)

UDP 不稳定时可并行启用 TCP/8443，客户端手动选择 TCP。生产证书、认证、Compose 配置、签发端口映射和回滚步骤见[双传输使用说明](transport-protocol.md)。保留既有 HTTPS 服务与 QUIC listener。
