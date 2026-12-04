# TUN IP/TCP/UDP Conformance

`plumbd-tun` terminates IPv4 and IPv6 packets locally on behalf of arbitrary remote destinations routed into the TUN interface. It intentionally omits host-router behaviors that a local proxy TUN endpoint does not need.

## Deliberate Omissions and Deviations

- **No ICMP or ICMPv6 generation**: The TUN stack does not emit ICMP/ICMPv6 messages. Echo requests (`ping`) receive no replies, rejected or unsupported UDP packets generate no Destination/Port Unreachable errors, and oversized packets generate no Packet Too Big messages.
- **IPv4 source routing dropped**: IPv4 packets carrying Loose Source Route (`LSRR`, option 131) or Strict Source Route (`SSRR`, option 137) options are silently dropped.
- **IPv6 overlapping fragments rejected**: Reassembly rejects overlapping IPv6 fragments per RFC 5722 and records a bounded rejection table so subsequent fragments for the same identification are also discarded.
- **Non-unicast and non-TCP/UDP traffic dropped**: Multicast, broadcast, unspecified, and protocols other than TCP and UDP are ignored without signaling errors back to the host stack.
- **Fast 4-tuple reuse**: A fresh TCP `SYN` matching an existing `TIME_WAIT` or `CLOSED` 4-tuple reuses the slot with an advancing initial sequence number so short-lived local client reconnects do not stall.
