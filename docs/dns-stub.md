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

## Verify

```bash
./scripts/verify-dns-stub-product.sh
./scripts/verify-p10-dns-stub.sh
```
