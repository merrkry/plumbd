# SOCKS5

Plumbd reports the local inbound TCP endpoint in the CONNECT reply's `BND.ADDR` and `BND.PORT`. [RFC 1928](https://www.rfc-editor.org/rfc/rfc1928.html#section-6) assigns these fields to the outbound endpoint, which is unknown when Plumbd admits a connection independently of routing and outbound establishment.

On the outbound client side, Plumbd requires an IP-capable UDP carrier to advertise and execute `UDP ASSOCIATE`. Although RFC 1928 allows `BND.ADDR` to carry a domain name (`ATYP=0x03`), deployed SOCKS5 servers (including Plumbd's own inbound) return concrete IP relay addresses, so a domain-only UDP carrier is not advertised as a general SOCKS5 UDP outbound.
