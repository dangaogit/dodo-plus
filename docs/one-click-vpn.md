# One-click VPN

Product path for a short-lived “usable VPN” window on macOS:

1. Privileged helper (real utun)
2. Local DNS stub on **`127.0.0.1:53`** (fake-ip + fixtures)
3. Client **`--apply-netcfg`** → hijack iface DNS → `127.0.0.1` + host route
4. Connect + TUN pump
5. Disconnect restores DNS / routes (helper `reset` + script trap)

## App

```bash
DODO_ONE_CLICK_VPN=1 open target/debug/DodoPlus.app
```

Implies apply-netcfg and prefers DNS stub listen `127.0.0.1:53` (sudo/osascript). Override with `DODO_DNS_STUB`.

Still safer default without the env: **no** system DNS hijack (`15353` stub only).

## CLI

```bash
./scripts/one-click-vpn.sh           # interactive
./scripts/one-click-vpn.sh --verify  # CI / acceptance
./scripts/verify-one-click-vpn.sh
```

Rollback if killed hard:

```bash
sudo networksetup -setdnsservers 'Wi-Fi' Empty
sudo pkill -f dodo-dns-stub || true
```
