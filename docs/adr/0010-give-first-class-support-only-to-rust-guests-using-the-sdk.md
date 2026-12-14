---
status: accepted
---

# Give first-class support only to Rust guests using the SDK

## Context and Problem Statement

[ADR-0001](0001-use-wasi-for-policy-runtime.md) chose WASI 0.3 for running policy. Guests in different languages can implement the same component interface defined in WIT. Which guests should Plumbd design its policy API around?

## Decision Drivers

- Let policy authors use familiar language features to express ownership and asynchronous work.
- Keep the same mental model for developers who work on both sides of the host boundary.
- Support asynchronous networking with the WASI 0.3 tools available today.

## Considered Options

- Design the policy API around bindings generated from WIT.
- Maintain idiomatic SDKs for several guest languages.
- Give first-class support only to Rust guests that use Plumbd's policy SDK.

## Decision Outcome

Give first-class support only to Rust guests that use Plumbd's policy SDK. Design and test the policy API around idiomatic Rust. WASI 0.3 tooling is still immature outside Rust, and each additional SDK would need its own way to express the same concepts.

Use WIT to describe what crosses the host boundary. Designing the policy API around generated bindings would force authors to work directly with the concrete types those bindings expose.

For example, forwarding a session through the bindings requires choosing a TCP or UDP operation and wrapping the connection in nested variants. The Rust SDK offers one generic forwarding function. The compiler selects the trait implementation for the handler's connection type, and the SDK constructs the variants.

### Consequences

- Using Rust on both sides lets developers share code between the host and guest and reason about [ownership](0004-manage-resource-lifetimes-through-ownership.md) in the same terms.
- Authors who use another language or bypass the SDK in Rust must adapt their own bindings to interface changes and supply any equivalent checks they need.
