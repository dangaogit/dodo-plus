# QUIC camouflage

Pluggable dial-side strategies (`dodo_core::camouflage`).

## Strategies

| Spec (`DODO_CAMOUFLAGE` / profile `camouflage`) | Effect |
|--------------------------|--------|
| `noop` (default) | No SNI/ALPN camouflage |
| `sni_hint` / `sni_hint:name` | Set TLS SNI (default `www.example.com`) |
| `http_lookalike` / `http_lookalike:name` | SNI + advertise `h3`/`h3-29` **before** `dodo/0` |
| `chrome_quic_v1` / `chrome_quic_v1:name` | Chrome-like ALPN order + ECH GREASE **preference** (golden vector) |

Server still negotiates `dodo/0`. Extra ALPNs are ClientHello camouflage only.

Production profiles should set SNI / camouflage hostname to match the **server certificate SAN**.

## ECH

rustls ECH GREASE/Enable is built in `dodo_core::quic_tls::build_client_config` (unit-tested).
**Quinn 0.11 cannot dial with ECH enabled** (`start_session` panics); live QUIC dials currently keep ECH off-wire while still advertising `prefer_ech_grease` in the fingerprint summary.

## Verify

```bash
./scripts/verify-camouflage.sh
./scripts/verify-utls-ech.sh
```

## Out of scope (later)

Byte-identical Chrome JA4; ECH on-wire once quinn supports rustls ECH; domain fronting infra.
