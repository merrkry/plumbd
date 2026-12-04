# Hysteria 2

Plumbd uses BBR for both client and server and omits Hysteria 2's fixed-bandwidth mode ([Brutal](https://v2.hysteria.network/docs/advanced/Full-Client-Config/#bandwidth)). On a saturated link, Brutal keeps sending at its configured rate while competing TCP senders back off, starving other traffic. Although Brutal can sustain higher throughput on some lossy links, the gain is too limited to justify the loss of network fairness, with no expected benefit for censorship resistance.

On the server inbound, Plumbd sends TCP response status `0` immediately after accepting an authenticated `0x401` stream and parsing the target address, before policy routing and outbound dialing complete (matching Plumbd's HTTP CONNECT and SOCKS5 inbounds). If policy rejects the session or the outbound dial fails, the stream closes after admission rather than returning a non-zero Hysteria 2 TCP status code.
