# Happy Eyeballs

`ResolveDialer` sorts candidate destination addresses using the carrier-agnostic destination subset of [RFC 6724](https://www.rfc-editor.org/rfc/rfc6724.html) (default policy table precedence in section 2.1 and address scope in sections 3.1 and 3.2, preserving DNS arrival order on ties) and interleaves address families per [RFC 8305 section 4](https://www.rfc-editor.org/rfc/rfc8305.html#section-4).

RFC 6724 source-address and local routing-table rules (such as matching source scope, matching label, and longest common prefix against host interfaces) are intentionally omitted because `ResolveDialer` composes over arbitrary IP dialers, including remote proxy and IP tunnel carriers whose exit routing and source addresses are not owned by the local OS.

When a connection attempt wins the race, `ResolveDialer` cancels remaining in-flight DNS queries immediately rather than letting background resolution tasks outlive the dial attempt to warm the cache. [RFC 8305 section 5](https://www.rfc-editor.org/rfc/rfc8305.html#section-5) permits cancelling remaining DNS work on winner selection, and immediate cancellation keeps resource teardown and `Context::wait()` strictly bounded by connection lifetime.
