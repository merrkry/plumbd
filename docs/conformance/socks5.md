# SOCKS5

SOCKS5 CONNECT remains pending after authentication and target parsing. Acceptance sends `REP=0x00` and rejection sends `REP=0x02` (connection disallowed by ruleset). Accepting for payload inspection or relaying to a lazy upstream can send success before the upstream is ready. Subsequent failure closes the connection. UDP ASSOCIATE negotiates the relay separately from per-flow UDP decisions.

Plumbd reports the local inbound TCP endpoint in the CONNECT reply's `BND.ADDR` and `BND.PORT`. [RFC 1928](https://www.rfc-editor.org/rfc/rfc1928.html#section-6) assigns these fields to the outbound endpoint, which may still be unknown at acceptance. The reply uses the same local endpoint even when the handler establishes the upstream first.

On the outbound client side, Plumbd requires an IP-capable UDP carrier to advertise and execute `UDP ASSOCIATE`. Although RFC 1928 allows `BND.ADDR` to carry a domain name (`ATYP=0x03`), deployed SOCKS5 servers (including Plumbd's own inbound) return concrete IP relay addresses, so a domain-only UDP carrier is not advertised as a general SOCKS5 UDP outbound.
