---
status: accepted
---

# Trust policy code as part of the host

## Context and Problem Statement

A guest can execute arbitrary logic and use host capabilities to communicate over the network, modify persistent state, and launch other programs. When the host allows subprocesses, the guest can execute arbitrary code with the privileges of the host process.

Does running a guest in WebAssembly make it safe to load untrusted code? What can the host guarantee about the behavior of a guest that combines these capabilities?

## Decision Drivers

- Let guests combine host capabilities using ordinary program logic.
- Make it easy to avoid accidental side effects, concurrency errors, and protocol violations in guest code.
- Make clear which guarantees apply to individual operations and which apply to the whole program.

## Considered Options

- Support untrusted guests by restricting their capabilities and the ways they can combine them.
- Trust guests to decide how to combine the capabilities the host grants.

## Decision Outcome

### Security

Guest and host code share a security context and require the same level of trust. The host controls which capabilities it grants, but Plumbd does not treat the WebAssembly component boundary as a security boundary. Running untrusted guests safely is out of scope.

For example, the host can deny a guest direct socket access while allowing it to launch subprocesses. The guest can then run `curl` to make requests outside Plumbd's routing.

### Correctness

The host guarantees the behavior of individual operations. The guest is responsible for the correctness of the network behavior it composes from those operations.

Design the [Rust SDK](0010-give-first-class-support-only-to-rust-guests-using-the-sdk.md) to make it easy to write correct concurrent code and follow network protocols. Use types and defaults to prevent common mistakes. For example, the [high-level networking APIs](0001-use-wasi-for-policy-runtime.md) help guests avoid accidentally bypassing Plumbd's routing.

The host cannot guarantee that arbitrary guest code behaves correctly. We will not restrict what guests can express or complicate the API to pursue such a guarantee.

### Consequences

- To prevent a particular side effect, the host would have to account for every way the guest could produce it with the capabilities it has.
- The guest decides how tasks share state and how cancellation propagates. It must ensure that tasks can make progress and that cancellation leaves shared state consistent.
