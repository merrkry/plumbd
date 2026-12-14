# TUN IP/TCP/UDP Conformance

## Deliberate Omissions and Deviations

- **Protocol support.** Proxying is limited to TCP and UDP over IPv4 and IPv6. IP forwarding also supports ICMP, ICMPv6, and other IP protocols.
- **Address filtering.** Plumbd drops packets with unspecified, multicast, or limited broadcast addresses. It also rejects IPv4 addresses in `0.0.0.0/8` and `240.0.0.0/4`, and IPv4-mapped IPv6 addresses. Subnet-directed broadcasts are not filtered.
- **Source routing.** IPv4 packets with Loose Source Route (option 131) or Strict Source Route (option 137) options and IPv6 packets with a Routing header are dropped.
- **ICMP and ICMPv6.** Plumbd generates no echo replies or ICMP errors. For example, a rejected UDP datagram receives no Port Unreachable response.
- **Forwarding limits.** Transit packets are silently dropped if their TTL or hop limit would reach zero or if they exceed the outgoing interface's MTU. This applies to IPv4 even when the Don't Fragment flag is clear.
- **IPv6 fragments.** When Plumbd is the destination, overlapping fragments invalidate the entire datagram (RFC 5722). Forwarded fragments may still overlap.
- **TCP 4-tuple reuse.** A new `SYN` may reuse a 4-tuple in `TIME_WAIT` only if its sequence number is at or beyond the next expected sequence number from the previous connection (RFC 6191). If accepted, the new `SYN-ACK` uses a sequence number beyond the previous `FIN`.
