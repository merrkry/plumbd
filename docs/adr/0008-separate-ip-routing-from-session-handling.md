---
status: proposed
---

# Separate IP routing from session handling

## Context and Problem Statement

A TUN device can deliver a TCP SYN for a remote destination. Plumbd can forward the packet through WireGuard or answer the SYN locally and proxy the connection. Once Plumbd answers, the client has a TCP peer. A session handler can no longer choose to forward the original exchange intact.

The same WireGuard interface can carry transit traffic, replies to local dials, and new connections initiated by peers. How can policy choose which traffic to intercept while keeping all three uses independent of the interface type?

## Decision Drivers

- Let policy connect interfaces to the same IP stack or isolate networks that reuse addresses.
- Forward packets that carry no transport ports, including ICMP messages and noninitial IP fragments.
- Let policy change routes while interfaces, peer state, and local connections remain in use.
- Keep packet processing in the native datapath and preserve the session decisions in [ADR-0003](0003-separate-protocol-and-internal-boundaries.md).

## Considered Options

- Give each tunnel its own inbound and outbound, with forwarding as a session outcome.
- Let guest code decide how to handle each IP packet or the first packet of each flow.
- Let policy compose IP interfaces and supply routing rules for the native datapath.

## Decision Outcome

Allow policy to use the same IP interface for inbound, outbound, and forwarded traffic. Policy can attach interfaces to a common IP stack to share local addresses and ports, or use separate stacks for isolation.

Policy defines routing rules that select which traffic to deliver locally, intercept for a proxy, forward, or drop. The native datapath applies the rules without calling the guest for each packet or new IP flow. Only traffic selected for proxy handling enters the session model in [ADR-0003](0003-separate-protocol-and-internal-boundaries.md).

Policy can change routes without restarting interfaces or discarding established sessions. Subsequent transit packets follow the new routes. A route change can still make a peer unreachable.

### Consequences

- Policy must choose between forwarding and interception before the proxy accepts a connection. A TLS server name learned after interception can still guide the choice of upstream proxy.
- Rules limit what policy can express at the IP layer. In return, forwarding never waits for the guest or requires a definition of flow identity and expiry for every IP protocol.
- Connection migration between stacks and full OS network namespace emulation are out of scope. Routing within Plumbd leaves host routes and DNS settings unchanged.
