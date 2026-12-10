# Phase 1 benchmark harness

Run on a Linux Docker host (supporting `tc netem`) from the repository root:

```sh
python3 scripts/bench/run.py --matrix scripts/bench/matrix.yaml --transport quic,h3,h2
# Short smoke run (not a baseline):
python3 scripts/bench/run.py --only tcp1-clean,udp-lat --seconds 3
python3 scripts/bench/compare.py <baseline.json> <new.json>
```

The runner builds its image, pins client and server containers to CPU sets, applies
netem on both container egress interfaces, and removes its Compose project in
`finally`. It never changes host routes, DNS, helper installation or firewall.
An OS file lock keeps the fixed Compose project exclusive through teardown; a
second runner fails immediately instead of modifying an active run.
No ports are published. `NET_ADMIN` is limited to these containers.

Results go to `~/.tmp/dodo-bench/<git-sha>/matrix-<unique>/`. Each JSON includes
scenario parameters, requested/established TCP flows, UDP offered/received rate,
UDP loss and nearest-rank RTT percentiles, CPU measurements, `get_status` and its
health counters, and per-second TCP goodput. Missing percentile samples are null.
For sustained TCP downloads, `tcp_download_first_payload_ms` measures the
time to the first application byte. `tcp_download_max_silence_ms` includes
the gaps before the first byte, between deliveries and up to the end of
measurement. `tcp_download_max_silence_le_2s` checks the P9 limit directly.
With multiple TCP downloads the clock measures progress across the flows.
UDP-only and short-connection cases emit null for these fields.
The runner refuses zero tunnel traffic, incomplete TCP connection sets and zero
UDP replies. UDP pressure rises through `pps_steps` and stops after observed loss
exceeds 1%; retain every trial's summary. `max_pps_under_1pct_loss` reports the
last sustainable measured rate (the failing step's delivered `pps` is not a
loss-free capacity claim). `saturation_observed` and `generator_rate_limited`
keep unsaturated or generator-limited results explicit. Compare like scenarios on the same host.
Clean scenarios run for 30 seconds; impaired TCP/mixed scenarios run for 90
seconds because the initial 30-second repeats exceeded 10% goodput variation.
`--seconds` overrides both for smoke tests. The matrix uses JSON syntax (a YAML subset) to avoid a PyYAML runtime dependency.

The Rust driver owns an AF-framed Unix datagram socketpair. The hidden client
flag `--tun-mock-pair <path>` receives one FD via SCM_RIGHTS and pumps it through
the production data path. It disables helper/network configuration even when a
loaded/imported profile asks for it. The other FD belongs to the load generator.
The 5-second handoff timeout bounds a stalled benchmark peer.

The server namespace alone assigns `198.18.0.1/32` to loopback. This matters:
loopback/private IP targets are always DIRECT in the real classifier, even in
global mode. A loopback echo by itself is therefore not evidence of tunnel use.
A small raw TCP download/UDP echo service replaces iperf3, whose control protocol
is not implemented by this driver. The targets never use the physical network.
TCP uses smoltcp with a 1 MiB receive buffer per flow. UDP sends timestamps
and sequence numbers and drains for two seconds after sending.
`udp_received` counts unique replies, `udp_duplicate_replies` counts repeated
application replies, and `udp_replies_per_flow` follows the driver's source-port
order. The loss fraction still uses all offered packets as its denominator.
`flows-1008` uses port 5203, opens one batch of 1008 short connections, and
requires every connection to close after the client FIN (not a continuous churn test).

CPU percentages use one logical core as 100%. Client and driver CPU are process
CPU divided by wall time (including connection setup/drain); server CPU is the
mean Docker container sample and includes the target service. Keep that definition
unchanged in comparisons. Check `driver_cpu_pct` and `udp_offered_pps` to detect a
generator bottleneck. Netem loss applies independently in each direction.
The runtime uses Debian trixie's iproute2 for netem `seed` support. Client and
server seeds are fixed separately and recorded in `scenario.netem_seeds`.
This reproduces the random event stream, but scheduling and packet ordering can
still vary. Repeated measurements remain required. The comparison tool rejects
different measurement durations, including smoke versus full runs.

Microbenchmarks:

```sh
cargo bench --locked -p dodo-core -p dodo-client --bench hot_paths
```

Rule benchmarks use suffix misses at 10/1000/10000 rules. UDP NAT benchmarks send
to a local draining socket with 1/1024/4096 live mappings. Keep the NAT reply
receiver alive throughout measurement and assert the mapping count afterward;
closing it would benchmark repeated socket creation instead of steady hits. FlowMux benchmarks
measure synchronous queue-full admission with 1/256/1008 pending workers; their
current-thread executor is intentionally not polled during measurement. These
are not end-to-end throughput figures. Criterion stores estimates under
`target/criterion`; archive them alongside the run before changing implementation.

Local regression checks (no privileged resources):

```sh
cargo test --locked --workspace
cargo build --locked -p dodo-client -p dodo-server
python3 scripts/bench/test_mock_pair.py
python3 scripts/bench/test_compare.py
python3 scripts/bench/test_run.py
```

The process smoke test uses a DNS-port query with an echo server and asserts both
tunnel counters. The client library test
`handed_off_socket_receives_dns_reply_through_main_stream` checks a DNS response
with reversed endpoints through the handed-off FD and the main QUIC stream.
These tests cannot replace macOS real-utun/manual acceptance.

BuildKit caches the Cargo registry and release target between source changes;
binaries are copied out of the cache into the runtime image. This changes build
time only, not the benchmark workload or measurement window.

From B3 onward, `quic` explicitly selects legacy dodo/0 and `h3` selects strict
HTTP/3. Both use the same QUIC scenarios and preserve the netem workload; the
worker rejects results whose negotiated protocol differs. Source manifests
include the vendored H2 patch. Older baseline runs predate the protocol field.
