# ADR 0002: Residual cleanup & single-instance helper/client

## Status
Accepted

## Context
Verify/App runs left orphan `dodo-client` (holding utun) and root `dodo-helper`
processes. Deleting the Unix sock path then rebinding does **not** stop the old
listener. Legacy dodo then hits empty utun / failed DNS pave.

## Decision
1. Helper and client take an exclusive `flock` on `<sock>.lock` and write `<sock>.pid`.
2. Startup without `--replace`: if lock held → exit with clear error.
3. Startup with `--replace` (App / verify default): SIGTERM old pid from pidfile
   (helper: `sudo kill` when needed), wait ≤2s, then SIGKILL, then bind.
4. SIGTERM/SIGINT on client ≡ disconnect (clear netcfg + drop TUN fd) then exit.
5. SIGTERM/SIGINT on helper ≡ `reset_all` netcfg + remove sock/lock/pid then exit.
6. `destroy_tun` clears helper session bookkeeping; TUN FD lifetime is client's
   (already transferred via SCM_RIGHTS). Closing client FD destroys the utun.
7. Operator escape hatch: `./scripts/cleanup-dodo-plus.sh` only matches
   `dodo-plus-*-*.sock` / cargo `target/*/dodo-{client,helper}` argv patterns —
   never legacy dodo.app / OpenVPN.

## Consequences
App quit and verify EXIT must call replace/cleanup. Two concurrent App instances
on the same sock paths require `--replace` (default in shell).
