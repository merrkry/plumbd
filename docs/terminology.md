# Terminology

Plumbd combines IP packet routing, transport connection proxying, and application protocol handling (such as DNS serving and protocol sniffing). Because proxy protocols span multiple OSI layers at once, Plumbd names components by the data unit they process, how traffic enters them, and the role they play rather than by OSI layer numbers.

## Core terms

### Network stacks and IP plane

- **Host network** (API: `system`): The operating system's network stack, offering the same socket-binding and IP-dialing model as a Plumbd IP stack without Plumbd managing its routing table.
- **IP stack**: An isolated userspace network environment with its own addresses, routes, policy rules, ports, and sockets, modeled on an operating system's network stack.
- **IP interface**: A packet I/O endpoint attached to an IP stack. Includes host-facing virtual interfaces (such as TUN) and **IP tunnels** (packet-carrying overlay protocols such as WireGuard and Tailscale).
- **Local delivery**: Delivering an incoming IP packet to a local address and socket bound on the same IP stack.
- **IP forwarding**: Routing an IP packet between interfaces on an IP stack without terminating TCP or UDP or creating a proxy session. Preserves original transport endpoints, ICMP, and IP fragments.
- **Interception**: Capturing non-local IP traffic through IP stack routing rules so the stack terminates TCP or tracks UDP flows and delivers them as proxy sessions.

### Proxy sessions and relaying

- **Inbound**: A bound transport entry point (TCP and/or UDP sockets paired with a protocol server) that accepts client traffic and produces sessions. Distinct from an IP interface, which attaches to an IP stack and produces sessions only when intercepted.
- **Outbound**: A dialer capability for opening upstream TCP connections or UDP flows through the host network (`system`), a Plumbd IP stack or attached IP interface, a proxy protocol client, or a composed dialer (such as combining a resolver with an IP dialer).
- **Carrier**: The underlying outbound used by a proxy protocol, DNS client, or resolver-backed dialer to reach its remote peer.
- **Proxy protocol**: A client/server protocol carried over a carrier that frames authentication, target addressing (IP or domain), and TCP stream or UDP flow relaying (HTTP CONNECT, SOCKS5, Shadowsocks 2022, VLESS, AnyTLS, Hysteria 2).
- **Raw inbound**: An inbound that accepts raw, unframed TCP connections or UDP datagrams on a bound socket and assigns a configured destination endpoint to each session.
- **Session** (or **proxy session**): One incoming TCP request or UDP flow presented to policy for a routing decision, whether accepted by an inbound or intercepted by an IP stack. Distinct from protocol-internal sessions such as TLS, AnyTLS, or WireGuard sessions.
- **Relay**: Bridging a session's incoming TCP stream or UDP flow bidirectionally with an upstream connection. Policy can supply a prepared connection or delegate dialing through an outbound to the datapath.
- **Address-preserving UDP mapping**: A per-client, per-address-family UDP relay mapping that preserves endpoint-independent mapping and filtering (EIM/EIF) and reports the actual remote reply source address back to the client.

### Name resolution and application protocols

- **Resolver**: An internal asynchronous name-resolution capability that yields IP addresses, decoupled from DNS wire framing.
- **DNS serving, hijacking, and forwarding**: Answering wire-level DNS queries on a DNS listener (**DNS serving**), diverting intercepted or proxied DNS sessions to a DNS responder (**DNS hijacking**), or exchanging wire-level DNS messages with an upstream DNS server over a carrier (**DNS forwarding**).
- **Sniffing** (or **protocol sniffing**): Non-destructively inspecting opening payload bytes of an accepted TCP stream or UDP flow to identify the carried protocol or target hostname (such as TLS SNI or HTTP Host) before selecting an outbound.

### Data units

- **Packet**: A raw IPv4 or IPv6 packet exchanged on an IP interface or forwarded across an IP stack.
- **Stream**: A TCP byte stream.
- **Datagram** / **UDP flow**: A single UDP message (**datagram**) or a peer-addressed sequence of datagrams tracked as one session (**UDP flow**).
- **Transport**: TCP or UDP.

## Avoided terms

- **`L3`, `L4`, `L7` (and `Layer 3` / `Layer 4` / `Layer 7`) in architecture, protocol, API, or CLI names**: Proxy protocols span multiple OSI layers at once. In broader networking (RFC 1919, Envoy, NGINX, HAProxy), an "L7 proxy" parses and mediates the carried application protocol (such as HTTP requests or gRPC), whereas SOCKS5, HTTP CONNECT, Shadowsocks 2022, VLESS, AnyTLS, and Hysteria 2 relay opaque TCP streams and UDP flows (circuit-level proxying) even when framed inside TLS, HTTP, or QUIC. Anti-censorship ecosystems frequently call those same protocols "L7 proxies", creating direct contradiction across readers. Likewise, WireGuard and Tailscale attach as IP interfaces that can forward packets, intercept sessions, or dial TCP and UDP sockets rather than acting solely as "L3 tunnels". Narrow exception: `L3` and `L4` remain acceptable strictly in low-level wire-codec, checksum, and kernel offload code (such as TCP/UDP checksum helpers or Linux `VIRTIO_NET_HDR_GSO_UDP_L4`) where they unambiguously refer to the IP header versus the TCP/UDP header.
- **`Transparent proxy`, `transparent relay`, and `transparent mapping`**: Overloaded with conflicting meanings across HTTP standards (non-modifying proxies, prompting RFC 3040 and RFC 9110 to adopt "interception proxy" instead), Linux netfilter (`TPROXY`) and anti-censorship tools (client-unaware traffic capture that lumps packet capture, stack termination, and session proxying together), and EIM/EIF UDP relays (which also apply to explicit SOCKS5 and proxy-protocol clients).
- **`Direct` as a protocol or outbound kind**: Anti-censorship tools (Clash/mihomo, sing-box, Xray-core) use `direct` for host-socket egress, and sing-box also reuses `direct` for unframed fixed-destination inbounds. Plumbd models native TCP/UDP egress on network stacks (`system` and `IP stack`) and names the unframed fixed-destination listener a raw inbound. (Ordinary prose such as "use sockets directly" for bypassing Plumbd's outbounds remains fine.)
- **`TUN inbound`**: TUN is an IP interface attached to an IP stack, not a bound-socket inbound. Traffic arriving on TUN can be delivered locally, forwarded to another interface, or intercepted as a proxy session according to routing rules.

## Mapping from external terminology

| External term | External context | Plumbd equivalent and difference |
| --- | --- | --- |
| `L3 tunnel` / `endpoint` | VPNs, sing-box (`endpoints`) | **IP interface** / **IP tunnel** attached to an **IP stack**. Unlike sing-box, which splits TUN (`inbounds`) from WireGuard and Tailscale (`endpoints`), Plumbd models all three uniformly as IP interfaces. |
| `TUN inbound` | sing-box, Clash/mihomo | **TUN interface** (an **IP interface** attached to an **IP stack**), not an inbound. |
| `L4 proxy` / `L7 proxy` / `circuit-level gateway` | Envoy, NGINX, HAProxy, RFC 1919, anti-censorship tools | **Proxy protocol** / **relay** for TCP stream and UDP flow proxying (RFC 1919 circuit-level proxying), regardless of whether the carrier framing uses TLS, HTTP, or QUIC. Application-aware features are named concretely (**DNS serving**, **HTTP client**, **sniffing**). |
| `Transparent proxy` / `TPROXY` / `TUN proxy` | RFC 3040, Linux netfilter, Clash/mihomo, Xray-core, sing-box | **Interception** on an **IP stack** (matching RFC 3040 and RFC 9110 **interception proxy**), explicitly separated from **local delivery** and **IP forwarding**. For EIM/EIF UDP relays, use **address-preserving UDP mapping**. |
| `Forward` / `forwarding` | General proxy handlers, port forwarding | Reserved strictly for **IP forwarding** (packet transit between IP interfaces with no proxy session) and **DNS forwarding** (sending DNS queries to an upstream DNS server). Bridging a proxy session to an outbound always uses **relay**. |
| `Direct` (outbound) / `freedom` | Clash/mihomo, sing-box (`direct`), Xray-core (`freedom`) | **Host network (`system`) outbound** or **IP stack outbound**. Native TCP/UDP dialing belongs to a network stack rather than a separate outbound protocol. |
| `Direct` (inbound) / `dokodemo-door` | sing-box (`direct`), Xray-core (`dokodemo-door`) | **Raw inbound**: an unframed TCP/UDP listener with a configured destination endpoint. |
| `Transport` (framing) | Xray-core, sing-box (WebSocket, gRPC, XHTTP) | **Transport** means strictly TCP or UDP. The underlying outbound used by a proxy protocol or DNS client is its **carrier**. |
| `Tunnel` | Generic synonym for proxy or VPN | Used only for packet-carrying **IP tunnels** (WireGuard, Tailscale) or protocol-defined terms (such as an RFC 9110 HTTP CONNECT tunnel), not as a generic synonym for a proxy relay. |
