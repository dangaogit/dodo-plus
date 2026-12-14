# Session / AUTH

PING/PONG also carries an optional server capacity declaration. See [wire compatibility](datapath-capacity.md#wire-compatibility); old PONG replies remain supported.

After QUIC PING, when the server requires a session:

1. **`AUTH <user> <pass>`** → `AUTH_OK` (argon2id against `auth.users`)
2. **`SESSION <token>`** → `SESSION_OK` (whitelist `auth.tokens`, or allow-any for CLI stub `--require-session` without profile)

`kick` removes the session **and closes the peer QUIC connection**.

Accounts live in the file named by `auth.users_file`, not in `server.yaml`. The process re-reads that file about once a second and on `reload-users`. `user-off` and `user-del` close an existing session for that username. `enabled: false` rejects the next `AUTH`. Admin socket lines: `users`, `user-add <name> <password>`, `user-del <name>`, `user-on <name>`, `user-off <name>`, `reload-users`.

## Client

| Knob | Effect |
|------|--------|
| `--username` / `DODO_USERNAME` | AUTH user |
| `--password` / `DODO_PASSWORD` | AUTH password |
| Control socket `set_credentials` | Same, from `dodo-ui` login settings |
| `--session-token` / `DODO_SESSION_TOKEN` | SESSION path |

## Verify

```bash
./scripts/verify-session-auth.sh
./scripts/verify-prod-tls.sh
```
