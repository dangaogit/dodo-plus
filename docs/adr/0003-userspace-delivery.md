# ADR 0003: Capture on utun, delivery in userspace

**Status:** Accepted  
**Date:** 2026-09-02

Split routing used to mean “DNS answer → helper `ensure_host_route` /32 → whatever lands on utun is tunneled.” That couples domain policy to a hot OS routing table and cannot see GeoIP on the packet.

**Decision:** While connected and Mode is `rule` or `global`, helper installs **Capture** only (split-default + server exclude + DNS hijack). `dodo-client` **classifies** each flow in userspace and **Delivers** it: TUNNEL on the existing QUIC path, DIRECT via a local relay bound to the physical iface, REJECT drop. Domain rules, GeoIP, and the Mode default run in that classifier — not as per-A host routes.

DNS hijack stays for anti-pollution and upstream selection, and may attach a domain identity (cache / Fake-IP / later SNI). It does not maintain the routing table.

**Rejected:** Keep DNS-pave as the product split plane (racey, chatty `route(8)`). Dump chnroutes CIDRs into the kernel (large macOS tables). “Domain rules are DNS-only; packets are GeoIP-only” (drops domain intent on shared CDN IPs).

**Consequences:** Rule mode must Capture like global (today only global installs `0.0.0.0/1`). DIRECT needs a client-side TCP/UDP stack — lift `dodo-server`’s `TcpRelay` rather than invent one. Pave becomes a compat flag (`DODO_DNS_PAVE`), default off. Helper shrinks to tun + Capture + DNS hijack. See [`docs/userspace-delivery.md`](../userspace-delivery.md).
