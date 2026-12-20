# DNS

With caching enabled, a DNS client remembers plain `SERVFAIL` replies and timeouts while awaiting an upstream response for one second. During that interval the client answers matching queries without contacting the upstream again. A and AAAA queries are independent.

A `SERVFAIL` reply must be complete and unsigned, with no EDNS options and no resource records other than an optional OPT record. Caller cancellation, timeouts while waiting to start a query and connection errors do not create failure entries.

[RFC 9520 section 3.2](https://www.rfc-editor.org/rfc/rfc9520.html#section-3.2) recommends increasing the interval for persistent failures. Plumbd keeps the one-second minimum to allow a prompt retry after recovery. Cache hits do not extend the interval.
