# AnyTLS

Plumbd follows the reference `anytls-go` implementation where it differs from the [AnyTLS protocol](https://github.com/anytls/anytls-go/blob/main/docs/protocol.md). A padding record written after the payload is exhausted carries a Waste frame whose payload is the full record size, so shaped writes match official clients.

The protocol has no per-stream flow control. When a session's receive budget is full, Plumbd stops reading that TLS connection, as the reference does, instead of closing the stream. A stalled stream therefore delays its siblings on the same session; official clients open one stream per session at a time.

Like the reference client, clients return a stream once SYN is queued, and a SYNACK carrying an error closes it. A session returns to the pool only after SYNACK (or a data/FIN frame from peers that omit SYNACK on UoT streams), and one that leaves a stream unacknowledged for the handshake timeout is retired; the reference watches only reused sessions, with a shorter deadline.

AnyTLS has no half-close: `CMD_FIN` terminates both directions on both client and server. Sending `CMD_FIN` via `shutdown()` removes the stream and signals local read EOF without waiting for a peer `CMD_FIN`; receiving `CMD_FIN` removes the stream, signals EOF after buffered data, and fails subsequent writes on that stream.

Servers acknowledge SYN when they admit the stream, before routing, which the protocol permits. They reject clients older than protocol version 2.
