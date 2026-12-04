# SOCKS5

Plumbd reports the local inbound TCP endpoint in the CONNECT reply's `BND.ADDR` and `BND.PORT`. [RFC 1928](https://www.rfc-editor.org/rfc/rfc1928.html#section-6) assigns these fields to the outbound endpoint, which is unknown when Plumbd admits a connection independently of routing and outbound establishment.
