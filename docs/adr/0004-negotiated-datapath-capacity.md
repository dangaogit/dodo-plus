# Negotiate admission capacity without evicting live flows

The server advertises its resource-bounded stream allowance as an optional extension to the existing PONG; clients intersect it with local memory sizing and saved manual bounds, falling back to 240 PROXY flows for old servers. This preserves the existing PING → AUTH → tunnel sequence and token-based old clients while enabling 1008 PROXY flows; changing transport credit or shrinking flow tables mid-session would risk active connections, so new preferences apply on reconnect. Shared server TCP permits cover pending connects and socket lifetime, while client GC remains limited to finished workers and silent FIN-bearing flows: idle established connections are not a capacity-recovery mechanism.

```mermaid
flowchart LR
  S[Server profile + FD and memory capacity] --> T[QUIC transport limits]
  T --> P[PONG capacity declaration]
  P --> C[Client effective admission limit]
  M[Client memory + saved preferences] --> C
  C --> Q[Bounded per-flow queues and shared byte budget]
  Q --> G[Server process-wide TCP permits]
```

The server declaration is an allowance, not a per-client reservation: shared budget exhaustion may reject a new TCP attempt before an individual client reaches its cap. See [capacity policy and compatibility](../datapath-capacity.md).
