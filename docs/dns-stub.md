# DNS stub (`dodo-dns-stub`)

Local UDP resolver for UI/`route_*` acceptance and, after system DNS hijack, anti-pollution. **Does not** change system DNS by itself (helper `hijack_dns` does).

**ADR 0003:** stub may notify the client of A answers for **domain identity** (cache / Fake-IP). Host-route pave runs only if `DODO_DNS_PAVE=1`. See [`userspace-delivery.md`](userspace-delivery.md).

## Defaults

| Item | Value |
|------|--------|
| Listen | `127.0.0.1:15353` |
| Built-in A | `tunnel.fixture.test`, `direct.fixture.test`, `example.com` |
| Built-in AAAA | `ipv6.fixture.test` → `2001:db8::66` |
| Built-in TXT | `txt.fixture.test` → `dodo-plus-dns-stub` |

## Flags

```bash
dodo-dns-stub \
  --listen 127.0.0.1:15353 \
  --records-file fixtures/dns-records.txt \
  --fake-ip                 # base 198.18.0.0
  # or: --fake-ip-base 198.18.0.0
  --record extra.test=10.0.0.1
```

Records file lines: `name A ipv4`, `name AAAA ipv6`, `name TXT text`, or legacy `name=ipv4`.

## App & LaunchDaemon wiring

On macOS, `app.dodoplus.dns-stub` runs as a LaunchDaemon listening on `127.0.0.1:53` (installed automatically on first Connect by `dodo-ui`). In unprivileged/mock mode without a LaunchDaemon, `dodo-dns-stub` listens on `127.0.0.1:15353` (with `fixtures/dns-records.txt`, and `--fake-ip` only when `DODO_FAKE_IP=1`) unless `DODO_EXTERNAL_DNS_STUB=1` is set.

`dodo-client` connects to the configured `--dns-stub` endpoint (or `DODO_DNS_STUB`).

## Connection changes on macOS

With system DNS management and the kill switch enabled, the client first
resolves its own VPN endpoint, then points the configured services at the
loopback stub before dialing. The helper preserves that DNS-only snapshot
when the same client creates the TUN. A failed first connection restores the
previous network settings. During connection setup, teardown, or Holding,
the stub returns SERVFAIL. The client never retries a failed tunnel DNS
lookup against the same resolver over a physical socket.

Disconnect stops the transport immediately. For a healthy managed macOS
capture in Rule or Global mode, the client keeps the TUN and paused DNS for
two seconds. Connect during that interval reuses capture. When the timer
expires, the helper starts restoring the normal system resolvers and routes.
A second Disconnect, shutdown, or changing the profile skips the wait.
Dedicated Reconnect keeps protection through the redial.

The stub passes the optional `dns_epoch` from `get_dns_policy` to
`dns_query`. A stale request or reply fails closed, including an idle
response that arrives after a new Connect. Older peers can omit the field.
Update the client, helper and stub together to cover all transitions.

This protects queries handled by Dodo and the configured system services.
It does not cover bootstrap of a hostname-based VPN endpoint, queries
already sent, independent application resolvers, or ordinary traffic after
the user has fully disconnected.

## Verify

```bash
./scripts/verify-dns-stub-product.sh
./scripts/verify-p10-dns-stub.sh
```
