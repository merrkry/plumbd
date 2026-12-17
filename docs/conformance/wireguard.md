# WireGuard

Until Plumbd knows a peer's UDP endpoint, it discards outgoing IP packets for that peer. The peer can initiate a handshake to make its endpoint known. Plumbd does not resend the earlier packets.

Changing the configured endpoint preserves the WireGuard session. The peer can receive transport packets at its new address before another handshake. A fresh authenticated packet from the previous address can direct replies back there.

The [IP forwarding and proxy limits](ip-stack.md) also apply to traffic inside the tunnel.
