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
- Attach bidirectional interfaces to an IP stack and let policy install a router that the native datapath executes.

## Decision Outcome

Policy attaches bidirectional interfaces to an IP stack and builds a router before serving traffic. The native datapath applies the routing rules before it opens a new local transport session. Policy can replace the router while the stack runs.

### Interfaces and stacks

An IP interface sends and receives packets. A TUN interface exchanges packets with the host. When the router selects a WireGuard interface, WireGuard chooses the peer by destination address. On receipt, WireGuard checks the packet's source address against the authenticated peer's allowed addresses before passing the packet to the stack.

Policy chooses which interfaces to attach to each IP stack. Interfaces on one stack share a local address space, ports, and transport state. Separate stacks can use the same addresses and ports independently. Assigning an address to a host TUN device and assigning an address to Plumbd's stack are separate decisions.

### Packet and session handling

The router can deliver packets locally, forward them through another interface, or drop them. Policy can also select traffic for transparent interception, where the stack accepts TCP or UDP on behalf of the original destination. For example, the router can forward TUN traffic for one subnet through WireGuard and intercept the remaining TCP and UDP traffic. The same choices apply to traffic arriving through WireGuard.

Forwarding requires no listener, upstream dial, or session callback. For local traffic, the stack delivers replies to existing sockets and directs new requests to the selected service. A listener can serve a proxy protocol inside the stack, and an outbound can dial through that same stack. This extends the separation of I/O and protocol serving in [ADR-0005](0005-separate-external-io-from-protocol-serving.md).

### Route replacement

New routing decisions, including those for subsequent transit packets, use the replacement rules. Existing local and intercepted sessions keep their transport state and service. A route change cannot turn an intercepted TCP connection into a forwarded packet stream.

Replacing routes preserves interfaces, WireGuard peer state, and bound sockets. Removing a route can still make a peer unreachable. As in [ADR-0004](0004-manage-resource-lifetimes-through-ownership.md), draining a listener stops new admissions while accepted work continues.

### Consequences

- Each stack needs rules for source address selection, listener scope, and return paths when several interfaces share it.
- Routing decisions can use only information available before transport processing. For example, a handler can use a TLS server name to choose an upstream proxy after interception. By then it cannot choose IP forwarding.
- The guest cannot run arbitrary code for each packet or new IP flow. Per-packet callbacks would put guest scheduling on the forwarding path. Caching a decision per flow would require rules for identifying flows and expiring decisions even for fragmented traffic.
- Connection migration between stacks and full OS network namespace emulation are out of scope. Installing routes on a stack leaves host routing and DNS settings unchanged.
