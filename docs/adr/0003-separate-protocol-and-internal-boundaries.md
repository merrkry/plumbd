---
status: accepted
---

# Separate protocol-facing boundaries from internal dialing and resolution

## Context and Problem Statement

A programmable network proxy sits between external network protocols (client TCP and UDP connections, standalone or intercepted DNS queries, upstream DNS servers, L7 proxy protocols, and L4 tunnels such as OS sockets or WireGuard) and internal policy logic (routing, split DNS, FakeIP, Happy Eyeballs, failover, DDNS refresh, and request-storm suppression). Mixing these roles by embedding name resolution inside a generic outbound dialer, hiding dialing behind passive routing decisions, or passing raw streams across policy boundaries creates ad-hoc bootstrap special cases, turns address-layer and transport mismatches into runtime errors, and limits internal strategies to what external wire protocols can express. How should Plumbd structure its core networking, DNS, and connection boundaries?

## Decision Drivers

- Preserve external protocol fidelity, including 0-RTT / early-data proxy handshakes, lossless DNS semantics, and native datapath optimizations
- Allow internal dialing and name resolution to express rich asynchronous semantics (such as incremental address arrival for lazy Happy Eyeballs, failover, and DDNS refresh)
- Distinguish IP dialing from domain dialing and TCP from UDP structurally rather than behind catch-all runtime errors
- Keep bootstrap cycle-free through ordinary composition, without introducing a dedicated bootstrap concept into the API
- Support both L7 proxy chains and L4 tunnels (such as WireGuard and Tailscale) under one coherent model
- Map cleanly across the WASI 0.3 guest/host boundary without pinning guest tasks on long-lived connections or duplicating DNS wire codecs across guest languages

## Decision Outcome

Separate protocol-facing boundaries from composable internal dialing, resolution, and tiered lazy connections, splitting the networking model into two layers:

- **External protocol boundaries**:
  - Boundaries facing peers on the wire are defined by the **externally observable network effect** required by the protocol, and hand long-lived work back to the native datapath immediately so policy tasks are not pinned for connection lifetimes.
  - For admitted client TCP and UDP connections (separated by transport), policy decides the externally visible outcome for the session, such as pairing the client connection with an upstream connection to relay, handing intercepted DNS traffic to native DNS serving, actively rejecting it, or silently dropping it.
  - For DNS serving (both standalone DNS listeners and intercepted DNS traffic), policy produces a standard DNS response or silently drops the query. Upstream DNS clients execute wire-level DNS message exchange over a dialer. Across the policy boundary, DNS messages use opaque handles with query inspection and standard response-building helpers (alongside lossless upstream exchange), avoiding duplicate DNS wire codecs in guest languages.
- **Internal mechanisms**:
  - **Typed dialing capabilities and first-class resolvers**: Dialing is factored into orthogonal target-layer (IP vs domain) and transport (TCP vs UDP) capabilities. A resource remains a single lifecycle unit exposing only the capabilities it supports; each capability is either provided natively by a protocol or composed (such as combining a resolver with an IP dialer to provide domain dialing). Resolution is a first-class internal abstraction decoupled from DNS wire framing, supporting asynchronous incremental results and dynamic refresh across both proxy dialing and future L4 tunnels. Bootstrap needs no dedicated API concept and follows directly from whether a target requires resolution. QUIC layers above UDP (like TLS above TCP) rather than forming a base dialer axis, and multicast/broadcast traffic stays outside dialers.
  - **Three-tier lazy connections**: Connections separate three distinct views, with explicit transport establishment and read-only state inspection as dedicated operations rather than implicit side effects of dialing:
    - An **opaque, lazy-by-default handle** for zero-copy handoff across relaying and protocol carriers without forcing eager on-wire handshakes.
    - A **native internal datapath view** that preserves zero-hop handoff and batched packet I/O.
    - A **restricted standard I/O view** opened by consuming the opaque handle for policy-side reads, writes, and active probes.

Within this framework, Plumbd naturally unlocks:

- Imperative dialing strategies (RFC 8305 lazy Happy Eyeballs, multi-node failover, cross-outbound racing) written as ordinary async policy code without adding a routing DSL
- Cycle-free bootstrap, split DNS, FakeIP, DNS hijacking, and dynamic DDNS refresh across L7 proxies and L4 tunnels
- 0-RTT / early-data protocol fidelity alongside zero-copy native relaying and policy-initiated active networking on one connection model
- Programmable handling of operational traffic-control concerns (such as request-storm suppression and blackholing) because admission decisions flow through policy code

### Consequences

- Good, because target-kind and transport mismatches fail structurally instead of collapsing into runtime errors
- Good, because bootstrap, split DNS, lazy Happy Eyeballs, failover, L7 proxy chaining, and L4 tunnels compose from one small set of primitives
- Good, because lazy opaque handles preserve 0-RTT protocols and zero-copy native handoff while explicit establishment, read-only inspection, and restricted I/O views cover racing, observability, and probing cleanly
- Bad, because splitting dialer capabilities and connection tiers adds API surface compared to a single untyped connector
