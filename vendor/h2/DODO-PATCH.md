# Local h2 patch

Source: crates.io h2 0.4.19, upstream checksum
`ef8e5e5a340588f4452631496976cf8636d4a7ecf600239fdc27615d2530bc16`.
MIT license retained in LICENSE.

Upstream has no public GOAWAY debug-data send/get API. This patch adds
`server::Connection::abrupt_shutdown_with_debug_data` and `Error::debug_data`,
threads bytes through the existing GOAWAY encoder, and surfaces remote NO_ERROR
with nonempty debug data to the driver rather than discarding those bytes.
Empty NO_ERROR shutdown behavior remains unchanged. No HTTP framing changes.

Dodo sends standard NO_ERROR with fixed `dodo:kick` / `dodo:replace` only after
the peer advertises `x-dodo-close: reason-v1`. Older peers retain legacy private
GOAWAY codes; new clients accept both. Transport tests cover terminal reason
propagation and inspect the standard reason/debug bytes. Remove the patch once
upstream exposes equivalent APIs. Keep changes confined to error.rs, server.rs
and proto/connection.rs when updating this vendored release.
