# Production TLS, profiles & AUTH

## Status

- Real TLS: server PEM (files/inline); client verifies private CA.
- Auth A: `AUTH user/pass` (argon2id) + optional `SESSION` tokens.
- **Issue client profile** (`.ovpn` analogue): `dodo-server --issue-client-profile` / `scripts/issue-client-profile.sh`.
- App: import profile + login UI (`import_profile` / `set_credentials`).
- ECH: config builds in unit tests; QUIC dial defers ECH (quinn 0.11).

## Closed loop (server → client)

```bash
# 1) On server: register user into server.yaml + emit portable client YAML
#    Keep the Root CA signing key at /etc/dodo-plus/ca.key (0600 root:root), never inside /etc/dodo-plus/certs/.
DODO_PASSWORD='change-me-strong-password' ./scripts/issue-client-profile.sh \
  --profile /etc/dodo-plus/server.yaml \
  --remote vpn.example.com:443 \
  --username alice \
  --add-user \
  --ca /etc/dodo-plus/certs/ca.crt \   # if not already tls.ca in server.yaml
  -o alice.dodo.yaml
chmod 0600 alice.dodo.yaml

# 2) Restart / reload server if it was already running (picks up new user)
sudo systemctl restart dodo-server

# 3) On client: import alice.dodo.yaml in App → login alice → Connect
#    or: DODO_PASSWORD='change-me-strong-password' dodo-client --profile alice.dodo.yaml --username alice
```

Server profile should expose the CA clients trust via `tls.ca` / `tls.ca_pem` (distribution material; leaf `cert`/`key` still used to terminate TLS).

## Verify

```bash
./scripts/verify-prod-tls.sh
./scripts/verify-utls-ech.sh
./scripts/verify-issue-client.sh
```
