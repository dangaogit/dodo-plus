# Local h2 patch

Source: crates.io h2 0.4.19, upstream checksum
`ef8e5e5a340588f4452631496976cf8636d4a7ecf600239fdc27615d2530bc16`.
MIT license retained in LICENSE.

1. `server::Connection::abrupt_shutdown_with_debug_data` and `Error::debug_data`:
   Upstream has no public GOAWAY debug-data send/get API. This patch adds both,
   clamps outbound debug data in `abrupt_shutdown_with_debug_data` to 256 bytes
   (so a caller can never build an oversized control frame), threads bytes through
   the existing GOAWAY encoder, and surfaces remote NO_ERROR with nonempty debug
   data to the driver rather than discarding those bytes. Empty NO_ERROR shutdown
   behavior remains unchanged.

2. Refused-stream flood protection (`proto/streams/recv.rs`):
   When `max_concurrent_streams` is saturated and `Recv::open` refuses a stream,
   charge the connection's `max_local_error_reset_streams` counter and emit
   `GOAWAY(ENHANCE_YOUR_CALM)` (`"too_many_refused_streams"`) once exceeded, so a
   peer flooding excess `HEADERS` frames cannot cause unbounded `RST_STREAM` churn.

No HTTP framing changes. Dodo sends standard NO_ERROR with fixed `dodo:kick` /
`dodo:replace` only after the peer advertises `x-dodo-close: reason-v1`. Older
peers retain legacy private GOAWAY codes; new clients accept both. Transport
tests cover terminal reason propagation, debug-data truncation, refused-stream
flood protection, and inspect the standard reason/debug bytes. Remove the patch
once upstream exposes equivalent APIs. Keep changes confined to `error.rs`,
`server.rs`, `proto/connection.rs`, and `proto/streams/recv.rs` when updating
this vendored release.
