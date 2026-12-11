# Hysteria 2

Plumbd uses BBR for both client and server and omits Hysteria 2's fixed-bandwidth mode ([Brutal](https://v2.hysteria.network/docs/advanced/Full-Client-Config/#bandwidth)). On a saturated link, Brutal keeps sending at its configured rate while competing TCP senders back off, starving other traffic. Although Brutal can sustain higher throughput on some lossy links, the gain is too limited to justify the loss of network fairness, with no expected benefit for censorship resistance.

After parsing an authenticated `0x401` request, Plumbd leaves the TCP stream pending. Acceptance sends status `0` and rejection sends status `1`. Accepting for payload inspection or relaying to a lazy upstream can send success before the upstream is ready. Subsequent failure closes that stream.
