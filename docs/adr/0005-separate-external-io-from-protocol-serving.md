---
status: accepted
---

# Separate external I/O from protocol serving and session handling

## Context and Problem Statement

An inbound combines resources with different lifetimes. Policy may need to rotate credentials for new connections while keeping a port bound and letting established sessions finish. If each inbound requires exclusive use of the port, policy cannot prepare a second inbound on that port before retiring the first. This limits the make-before-break strategy in [ADR-0002](0002-replace-resources-not-policy.md).

Tying protocol processing to a listener also makes it harder to test. A client can send part of a SOCKS5 handshake over a loopback socket, but completing the write tells the test little about how far the server has progressed.

Which parts of an inbound should policy be able to replace independently, and how can tests exercise the production protocol code with precise control over I/O?

## Decision Drivers

- Preserve exclusive resources and established sessions across changes to the service
- Make partial reads, backpressure and cancellation reproducible in protocol tests
- Preserve the native datapath and the transport semantics described in [ADR-0003](0003-separate-protocol-and-internal-boundaries.md)

## Considered Options

- Replace the entire inbound and test it through real listeners
- Support selected configuration changes in place and expose internal protocol functions to tests
- Let policy compose external I/O, protocol servers and handlers independently

## Decision Outcome

Let policy compose three independently usable parts. A listener or device supplies external I/O. A protocol server handles framing, authentication and protocol state. A handler decides the outcome of a session or DNS query.

Policy can keep a listener bound while it prepares a replacement server and directs new connections to it. Existing connections retain the state they need under [ADR-0004](0004-manage-resource-lifetimes-through-ownership.md). This supports changes to both protocol configuration and handler behavior without requiring a separate reconfiguration operation for each setting.

A protocol server accepts caller-supplied I/O. For example, a test can feed a SOCKS5 server part of a handshake through an in-memory stream, wait until the server requests the remaining bytes, then cancel the operation. Policy can also invoke a handler directly when it already has a session or DNS query. Neither path requires a listening port.

Expose a lifecycle distinction only where it changes what policy can do with a resource. For a listener, binding a port and starting to serve external traffic are separate decisions. A protocol server can process caller-supplied streams before either happens. An outbound uses the same dialing operation for a policy probe and a client session. There is no universal sequence of lifecycle steps.

Preserve the transport semantics of each I/O source. TCP supplies byte streams, UDP preserves datagram boundaries and addressing, and TUN supplies IP packets. Native code can connect these sources to protocol servers directly, retaining stream takeover and batched packet I/O without sending payloads through policy.

### Consequences

- Protocol tests can synchronize on reads and writes. Integration tests still cover real sockets and devices.
- Exposing the parts independently gives policy more combinations to manage. The public API must specify which I/O sources each server accepts and who keeps them alive.
- Policy controls when Plumbd starts processing external requests. The OS may already have queued traffic, and a TUN device supplied by the host shell may already be active.
- Replacing the exclusive resource itself still depends on when the platform releases it.
- Each protocol must account for the I/O it needs beyond its initial transport. For example, SOCKS5 UDP ASSOCIATE also needs a UDP relay endpoint.
