# Upstream Provenance (`smoltcp`)

`plumbd-netstack` is a trimmed, standalone L3/L4 TCP/IP wire codec and TCP state machine derived from [`smoltcp`](https://github.com/smoltcp-rs/smoltcp) (0BSD license, see [LICENSE](LICENSE)).

## Upstream and Fork Revisions

- Upstream baseline (`smoltcp-rs/smoltcp` branch `main`): commit `c68ace4` (post-`v0.14.0`, PR #1247)
- Fork baseline (`merrkry/smoltcp` branch `kotoconn`): commit `fb6e96b9b3134d4bad94b4537d94c5e17961f90c`

The retained modules include all applicable upstream fixes through [`7de3776`](https://github.com/smoltcp-rs/smoltcp/commit/7de37764f793ad70c44096d746f9f8715496709b).

## Local Modifications Beyond Upstream

1. **Pluggable storage and standalone TCP context** (`src/socket/tcp/storage.rs`): `TcpContext` supplies time, PRNG, IP MTU, segmentation offload caps, and source address selection without an `iface::Interface`. `Buffer` allows `plumbd-ip` to supply scattered zero-copy receive/transmit storage and emit segments via `dispatch_scattered` without gathering payloads first.
2. **Dynamic receive target**: TCP sockets adjust their receive target independently of backing buffer capacity, honoring already-advertised receive windows and deferring window growth until handshake completion.
3. **`TIME-WAIT` 4-tuple reuse**: `time_wait_reuse` checks whether a fresh bare SYN can safely reuse a `TIME-WAIT` tuple with no unread payload and computes a fresh initial sequence number.
4. **Zero-window probe termination**: stops the zero-window probe timer once the transmit buffer drains (`fb6e96b`).
5. **Out-of-order `FIN` buffering**: preserves out-of-order `FIN` delivery across gap reassembly (`e1a4c74`).
6. **Final TCP acknowledgment**. Entering `TIME-WAIT` makes the ACK for the peer's FIN immediately eligible for transmission, even when the FIN carries data.

## Trimmed Scope

`plumbd-netstack` provides the IPv4, IPv6, TCP, and UDP wire codecs in `src/wire/`, including IPv6 extension and fragment headers. The TCP state machine in `src/socket/tcp.rs` uses `src/socket/tcp/congestion/` for congestion control and `src/storage/assembler.rs` to track gaps in received data.

`plumbd-ip` handles packet I/O, IP fragment reassembly, scheduling, buffer pools, and TCP and UDP flow tables.

`plumbd-netstack` excludes smoltcp's `iface`, `SocketSet`, `PacketBuffer`, Ethernet/ARP, ICMP/ICMPv6, DHCP, DNS, 6LoWPAN, IEEE 802.15.4, and Cargo feature matrix.
