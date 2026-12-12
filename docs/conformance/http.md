# HTTP CONNECT

After parsing and authenticating a CONNECT request, Plumbd leaves the success reply pending. Accepting sends `HTTP/1.1 200 Connection Established` once and preserves any tunnel bytes read with the headers. Rejecting a pending request sends `403 Forbidden`.

[RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.6) calls for establishing the tunnel before sending a successful response. A handler can establish its upstream first and reject on failure. Accepting to inspect payload or handing a lazy connection to the relay can send success before the upstream is ready. A subsequent failure closes the tunnel.
