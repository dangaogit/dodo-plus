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
3. Explicit startup with `--replace`: SIGTERM old pid from pidfile
   (client grace 8s, helper grace 3s), then SIGKILL if needed before binding.
4. SIGTERM/SIGINT on client ≡ disconnect (clear netcfg + drop TUN fd) then exit.
5. SIGTERM/SIGINT on helper ≡ `reset_all` netcfg + remove sock/lock/pid then exit.
6. `destroy_tun` clears helper session bookkeeping; TUN FD lifetime is client's
   (already transferred via SCM_RIGHTS). Closing client FD destroys the utun.
7. By default, `scripts/cleanup-dodo-plus.sh` scans `/tmp/dodo-plus-client*.sock`
   and `/tmp/dodo-plus-helper*.sock`. `DODO_CLIENT_SOCK` and `DODO_HELPER_SOCK`
   override the corresponding patterns.
8. Setting either cleanup socket override disables the cargo process-name fallback.
   Each socket pattern also covers orphan lock and pid files. Cleanup preserves
   artifacts with a surviving owner or an active listener. Preserving an owner
   also suppresses the unscoped process fallback for that run.
9. Every two seconds the client checks its socket device and inode. If the name
   disappears, it restores the flock and pidfile and binds a new listener on the
   existing session. Recovery leaves every replacement entry alone, even a stale
   socket. Explicit startup with `--replace` retains the takeover policy above.
   Exit only unlinks artifacts whose identities still match.
10. The UI waits up to six seconds for its child to repair the socket, then sends
    SIGTERM to that child, waits for teardown, and reaps it before starting a
    replacement. UI launches omit `--replace` so they cannot signal external
    owners. Background restart attempts are spaced at least ten seconds apart.
    Three failed status polls mark the displayed state and throughput stale until
    another status reply arrives.
11. The DNS stub reports an unreachable control socket and answer-notification
    failures at most once per minute during each outage. A valid policy reply
    signals recovery. Existing routed queries still fail closed on lost replies.

## Consequences
App quit reaps the UI-owned child. Verification traps clean up the processes
and paths created by that run. Concurrent UIs share a reachable listener.
