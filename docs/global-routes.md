# Capture routes (split-default)

**ADR 0003:** these routes are **Capture** for both **`global` and `rule`** while connected (not “global-only”). Delivery (DIRECT vs TUNNEL) is classified in `dodo-client`. Design: [`userspace-delivery.md`](userspace-delivery.md).

When a TUN is up and mode ≠ `off`, the helper installs OpenVPN-style split defaults and excludes the server peer:

1. Assign point-to-point IPv4 on the utun (`10.8.0.2` → `10.8.0.1`, overridable via `DODO_TUN_LOCAL` / `DODO_TUN_PEER`) — **required** on macOS or `-interface` routes never take effect
2. `route add -host <tun-local-ip> -interface lo0` — keep traffic to the TUN's own address local, booked as `tun-local:<ip>` when added by this helper. Point-to-point address configuration alone does not guarantee this route.
3. `route add -host <server> <physical-gateway>` — keep QUIC to the server off-tunnel
4. **DIRECT `ip-cidr` bypass** via the physical gateway, booked as `bypass:<cidr>` (example / new install: `10/8`, `172.16/12`, `192.168/16`, `169.254/16`)
5. **TUNNEL/REJECT CIDRs that overlap a bypass** stay on utun, booked as `tun-cidr:<cidr>`
6. `0.0.0.0/1` + `128.0.0.0/1` via `utunN` / `mock0` — catch-all default without replacing the table entry in place
7. Verify `route get 8.8.8.8` uses the tun iface (fail loud if bookkeeping lied)

Bypass is **config-driven**, not a hardcoded RFC1918 helper. GeoIP / domain rules stay on Capture (userspace classify). Deleting a DIRECT CIDR means that prefix is captured again and delivered in userspace — it is not silently turned into PROXY.

### Route bookkeeping (do not mis-delete)

- Only keys we recorded (`bypass:…`, `tun-cidr:…`, `tun-local:…`, `ifscope:…`, `/1`, server host) are deleted on clear / `reset_all` / leftover recover.
- Connected prefixes (e.g. `192.168.1.0/24`) and foreign bypass nexthops are never booked as bypass routes. If a bypass already exists, we take ownership **only** when the nexthop is already our gateway.
- TUN local host routes have separate ownership: an existing route via `lo0` is usable but is not newly claimed; an existing route elsewhere fails configuration without being overwritten. Reload retries installation to repair a deleted owned route, and a changed TUN local address drops the old owned route.
- Snapshot: `/var/run/dodo-plus/netcfg-snapshot.json` (or `DODO_NETCFG_SNAPSHOT`). Helper start + client SIGKILL replay the booked list then `reset_all`.
- **No snapshot** (crash before first persist / old helper): restore stub DNS + the well-known `/1` leftovers only. Do **not** delete `10/8` / `192.168/16` / `169.254/16`.
- `reload_config` / `set_mode` re-runs `ensure_global_routes` so DIRECT CIDRs are diffed (add new, drop stale keys only).

Old `rules.yaml` is not rewritten on load. Add `169.254.0.0/16` DIRECT yourself if you still use a pre-link-local template.

## Helper ops

| op | Fields |
|----|--------|
| `ensure_global_routes` | `tun`, `server`, `gateway`, optional `direct_cidrs[]`, `tunnel_cidrs[]` |
| `clear_global_routes` | optional `server` (also drops booked `bypass:` / `tun-cidr:` / `tun-local:` / `ifscope:`) |

## Client behaviour

- `set_mode rule|global` while connected → apply Capture
- `set_mode off` or disconnect → clear Capture
- Gateway from `DODO_ROUTE_GATEWAY` or `route -n get default`
- Server exclude from `DODO_ROUTE_DEST` or server IPv4
- QUIC transport uses keep-alive (~15s) so idle tunnels do not die at Quinn’s default 30s
- Userspace TCP relay idle for **established** flows is 30 minutes (`DODO_TCP_IDLE_SECS`; `0` disables). Sweep sends RST+ACK toward utun before dropping the egress socket. SYN-wait is still the 3s connect timeout.

## Verify

```bash
./scripts/verify-global-routes.sh          # mock helper
./scripts/verify-global-live-routes.sh     # real utun + keepalive (needs live client)
python3 scripts/verify-tun-self-delivery.py # read-only local UDP check (needs connected client)
```

The UDP check binds two sockets to the TUN local address and checks exact payload
delivery over `lo0`. It catches the same-host ICE failure that a working public
DNS/ICMP probe or QUIC session does not cover.
