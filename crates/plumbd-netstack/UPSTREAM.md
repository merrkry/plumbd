# Upstream Provenance (`smoltcp`)

`plumbd-netstack` is a trimmed, standalone L3/L4 TCP/IP wire codec and TCP state machine derived from [`smoltcp`](https://github.com/smoltcp-rs/smoltcp) (0BSD license, see [LICENSE](LICENSE)).

## Baseline

- Upstream `smoltcp-rs/smoltcp` `main`: commit `c68ace4` (post-`v0.14.0`, PR #1247)
- Fork baseline (`merrkry/smoltcp` branch `kotoconn`): commit `fb6e96b9b3134d4bad94b4537d94c5e17961f90c`

## Local Modifications Beyond Upstream

1. **Pluggable storage and standalone TCP context** (`src/socket/tcp/storage.rs`): `TcpContext` supplies time, PRNG, IP MTU, segmentation offload caps, and source address selection without an `iface::Interface`. `Buffer` allows `plumbd-tun` to supply scattered zero-copy receive/transmit storage and emit segments via `dispatch_scattered` without gathering payloads first.
2. **Dynamic receive target**: TCP sockets adjust their receive target independently of backing buffer capacity, honoring already-advertised receive windows and deferring window growth until handshake completion.
3. **`TIME-WAIT` 4-tuple reuse**: `time_wait_reuse` checks whether a fresh bare SYN can safely reuse a `TIME-WAIT` tuple with no unread payload and computes a fresh initial sequence number.
4. **Zero-window probe termination**: stops the zero-window probe timer once the transmit buffer drains (`fb6e96b`).
5. **Out-of-order `FIN` buffering**: preserves out-of-order `FIN` delivery across gap reassembly (`e1a4c74`).

## Trimmed Scope

Removed `iface`, `SocketSet`, Ethernet/ARP, ICMP/ICMPv6, DHCP, DNS, 6LoWPAN, IEEE 802.15.4, and upstream Cargo feature matrices. Only IPv4, IPv6 (with extension headers and fragmentation), TCP, UDP wire codecs, and the TCP state machine with congestion control remain.

## Cherry-Picking Upstream Fixes

When auditing upstream `smoltcp` fixes after `c68ace4`, focus on `src/socket/tcp.rs`, `src/socket/tcp/congestion/`, `src/storage/assembler.rs`, and `src/wire/{ip,ipv4,ipv6*,tcp,udp}.rs`. Keep scheduling, packet I/O, memory pooling, and flow tables in `plumbd-tun`.
