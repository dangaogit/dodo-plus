# Keep capture across transport reconnection

Status: implemented in Phase 1 F2; real-host packet-capture acceptance pending.

Capture belongs to the user's connection intent. After the first successful
connection, an unexpected transport close moves the client into Holding while
`want_connected` remains true. The same TUN, reader, DIRECT relays, routes and DNS
configuration survive. `SessionSlot` becomes empty; proxy TCP SYN gets RST and
other proxy traffic is dropped. A new transport installs fresh queues and
FlowMux in that slot; existing proxy connections do not migrate or replay.

Before redial, refresh the physical gateway/server exclusion and capture routes.
Owned server routes and scoped defaults are changed to the current gateway;
foreign routes are not replaced. The persistent reader's progress counters stay
shared with newly negotiated transport health. DIRECT socket limits remain those
of the persistent capture, and existing DIRECT sockets keep their interface
binding; this is not a general live-network-migration feature.

Disconnect from Holding, process shutdown, server kick (2) and session
replacement (3) reset capture. A normal Disconnect from a healthy managed
macOS connection stops the transport immediately and preserves capture for
a [two-second DNS grace period](../dns-stub.md#connection-changes-on-macos)
to protect a quick off/on sequence. The helper's existing owner-watch restores networking
after client death. First connection failure returns Idle without keeping capture.
Pump failure is distinct from transport failure: a capture monitor resets the
broken TUN and schedules a fresh connection. The guarantee does not cover process
death or a broken capture device. `kill_switch: false` restores transport-loss
teardown behavior; default is true for old and new profiles.

The stub checks client DNS policy before local answers or upstream forwarding.
Holding returns SERVFAIL for all names, including DIRECT names (roadmap D2).
An A query crossing a transport transition is cancelled through a generation
watch; cancellation releases the coalesced DNS leader and wakes waiters. An
explicit `hold` error prevents the stub's normal fallback even if its earlier
policy query raced with the transition. A policy timeout or malformed reply also
fails closed; only a missing/refused client control socket permits standalone
forwarding. Packets sent before the transition cannot be recalled.

Status exposes `state: holding`, `connected: false`, `want_connected: true` and
the retained TUN name. The UI shows paused proxy traffic and keeps the normal
Disconnect action available to restore direct networking.

This supersedes ADR 0005's transient direct-network window for healthy capture
with kill switch enabled. It does not add an always-on system firewall, IPv6
forwarding, application-flow migration, or replay across sessions. F1 route
capture remains necessary for raw IPv6 protection; a missing/old helper still
has the explicitly documented degraded behavior.
