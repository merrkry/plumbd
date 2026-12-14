# TUN IP/TCP/UDP Conformance

`plumbd-tun` binds the TUN device and passes IPv4 and IPv6 packets to `plumbd-ip`. For traffic routed into the interface, `plumbd-ip` terminates TCP connections and handles UDP flows locally on behalf of remote destinations.

## Deliberate Omissions and Deviations

- **No ICMP or ICMPv6 generation**: `plumbd-ip` does not emit ICMP or ICMPv6 messages. Echo requests (`ping`) receive no replies, rejected or unsupported UDP packets generate no Destination/Port Unreachable errors, and oversized packets generate no Packet Too Big messages.
- **IPv4 source routing dropped**: IPv4 packets carrying Loose Source Route (`LSRR`, option 131) or Strict Source Route (`SSRR`, option 137) options are silently dropped.
- **IPv6 overlapping fragments rejected**: Reassembly rejects overlapping IPv6 fragments per RFC 5722 and records a bounded rejection table so subsequent fragments for the same identification are also discarded.
- **Non-unicast and non-TCP/UDP traffic dropped**: Multicast, unspecified, limited broadcast (`255.255.255.255`), and protocols other than TCP and UDP are ignored without signaling errors back to the host stack. Subnet-directed broadcast addresses are not filtered because the packet decoder does not track interface subnet masks.
- **4-tuple reuse**:
  - For a `CLOSED` entry, a fresh TCP `SYN` removes the entry and starts a new connection with a random initial sequence number.
  - For a `TIME_WAIT` entry, reuse occurs only while not draining, when the incoming `SYN`'s sequence number is at or past the previous receive point (RFC 6191), the old socket has no unread payload, and the old application's I/O has finished or was handed off to the direct relay; the new connection then selects an advancing initial sequence number past the old `FIN`. Otherwise the `SYN` is delivered to the existing `TIME_WAIT` socket.
