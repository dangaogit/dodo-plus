# ADR 0001: Privilege split (helper milestone)

**Status:** Implemented (LaunchDaemon + Unix helper socket)  
**Date:** 2026-07-14 (updated for native `oxiview` UI)  
**LaunchDaemon:** [`docs/macos-launchdaemon.md`](../macos-launchdaemon.md)

## Context

Dodo Plus keeps the desktop UI (`dodo-ui`) completely unprivileged. Privileged host networking (utun, routes, DNS) must live outside the UI and outside the client control socket. This ADR freezes the process boundaries and IPC shape between the unprivileged UI, the unprivileged tunnel client, and the privileged root helper.

## Decision

### 1. Process topology

Three processes on macOS for the data path, plus a privileged DNS listener (and the same logical split on Linux):

| Process | Privilege | Responsibility |
|---------|-----------|----------------|
| **dodo-plus** (`dodo-ui`) | User | Native `oxiview` desktop window; speaks `dodo_bridge::control` JSON lines to `dodo-client` |
| **dodo-client** | User | QUIC/H3 & TLS/TCP tunnel, rule engine, datapath over the received TUN fd; talks to helper for privileged ops |
| **dodo-helper** | Root (LaunchDaemon) | Create utun, pass fd via `SCM_RIGHTS`; hijack/restore DNS; install/remove capture routes |
| **dodo-dns-stub** | Root (LaunchDaemon; binds `:53`) | Answer system DNS after hijack to `127.0.0.1` |

```
┌─────────────┐  Control JSON (Unix) ┌─────────────┐   Helper IPC (Unix + SCM_RIGHTS)   ┌─────────────┐
│  dodo-plus  │ ◄──────────────────► │ dodo-client │ ◄────────────────────────────────► │ dodo-helper │
│  (dodo-ui)  │                      │ (userspace) │                                    │   (root)    │
└─────────────┘                      └─────────────┘                                    └─────────────┘
```

The UI never talks to the helper. The UI never holds the TUN fd for packet I/O.

### 2. IPC: Helper protocol (separate from client control socket)

- **Transport:** Unix domain socket (`/var/run/dodo-plus/helper.sock` or `/tmp/dodo-plus-helper.sock`).
- **Framing:** JSON lines (request/response), schema distinct from client control ops (`dodo_bridge::helper` vs `dodo_bridge::control`).
- **TUN fd handoff:** After a successful `create_tun` JSON response, helper sends the open utun fd with `SCM_RIGHTS`. Client `recvmsg`s the fd and owns packet I/O.
- **Auth / socket mode:** Peer credential checks enforce owning user / allowed UIDs.

### 3. Control-socket `connect` boundary

`connect` / `disconnect` only mean: **UI → dodo-client** ("start/stop tunnel lifecycle").

- **Client** asks **helper** for utun / DNS / routes.
- UI never calls helper directly.
- Helper failures surface to the UI as structured control responses / `last_error`, never raw helper IPC leaks.

### 4. macOS distribution ladder

1. **LaunchDaemon** serving the Unix socket — packaged via `./scripts/package-macos-dmg.sh` and `./scripts/install-helper-launchdaemon.sh`.
2. **Later:** Network Extension (packet tunnel / system extension) when App Store policy requires it.

## Consequences

- Helper schema is versioned independently in [`docs/helper-protocol.md`](../helper-protocol.md) (`helper: 0`).
- Testing: `--mock-tun` + `./scripts/verify-p2-mock.sh` without root; real utun needs `sudo` / privileged helper.

## References

- Helper protocol v0: [`docs/helper-protocol.md`](../helper-protocol.md)
- Domain language: [`CONTEXT.md`](../../CONTEXT.md)
