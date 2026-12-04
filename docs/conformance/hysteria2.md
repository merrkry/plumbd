# Hysteria 2

Plumbd uses BBR for both client and server and omits Hysteria 2's fixed-bandwidth mode ([Brutal](https://v2.hysteria.network/docs/advanced/Full-Client-Config/#bandwidth)). On a saturated link, Brutal keeps sending at its configured rate while competing TCP senders back off, starving other traffic. Although Brutal can sustain higher throughput on some lossy links, the gain is too limited to justify the loss of network fairness, with no expected benefit for censorship resistance.
