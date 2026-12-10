# HTTP semantics shared by QUIC and TCP

Status: B3 implementation; remote interoperability and performance acceptance in progress.

HTTP/3 is a real transport adapter, not an ALPN rename. h3 0.0.8,
h3-quinn 0.0.10 and h3-datagram 0.0.2 are pinned; direct crate APIs stay inside
transport/h3.rs. The existing SessionSlot/pump and FlowMux consume the common
Connection and stream interfaces. No IP wire format changes occur in B3.

PING, AUTH and IP use the same streaming POST paths in H2 and H3. A session
accepts the stage before 200. Request parsing is bounded independently of the
H3 connection driver, which continuously polls control/QPACK streams. Unknown
requests and stages default to 404 through the unmatched-request seam. Static
QPACK avoids dynamic table state. HTTP Datagram is negotiated for B4.

The server supports h3 and dodo/0 on one UDP port. Auto clients offer only h3,
retry dodo/0 only on no_application_protocol (0x178), and cache successful
fallback per address/SNI for 24 hours. Both Quinn's local TransportError and
remote ConnectionClosed representations are recognized; certificate failure,
timeout or authentication failure is not a fallback trigger. Explicit h3 is
strict. Server-first rollout and separate legacy disablement remain required.

Three compatibility corrections are based on source/tests rather than the
original plan's assumptions:

- Old CAPACITY readers check version == 1. Legacy QUIC/H2 therefore retain a v1
  envelope with features; H3 uses v2. New readers accept both versions.
- Existing control-socket consumers type active as quic/tls_tcp. Preserve that field
  and add protocol (h3/dodo/0/h2) for the actual protocol shown in the UI.
- Old H2 clients understand only private GOAWAY codes. A request header opts new
  peers into NO_ERROR/debug-data shutdown; legacy peers retain terminal codes.
  The h2 public API lacks debug-data access, so a documented vendored patch adds
  the send/get seam and preserves nonempty NO_ERROR debug data on driver close.

Memory policy reserves the larger of H2 framing allowance and QUIC datagram
buffers, not their sum: a physical connection uses one transport. At small
cgroup limits both metadata stream ceilings and byte windows shrink to fit the
owner count. Capacity tests retain the 1 GiB / 32-client admission requirement.

Future work: CONNECT byte streams and IP-associated Datagram/Capsule (B4),
move authentication/capability negotiation into headers or after authentication,
and replace unmatched-request handling with a real website proxy. UDP/TCP
quality fallback, browser fingerprint equivalence and legacy protocol removal
are separate work. Observe negotiated ALPN before disabling dodo/0 in a later
release. Real-host acceptance and performance limits remain explicit in the
B3 testing record.
