# Architecture Decision Records

This directory records architectural decisions that are hard to reverse, surprising without context, and the outcome of a real trade-off among genuine alternatives. Explicit non-goals and rejected approaches belong here so they are not accidentally reintroduced.

## Conventions

- Format: [MADR 4.0](https://adr.github.io/madr/), using `-` list markers and unwrapped paragraphs to match the rest of the repository.
- Naming: `NNNN-slug.md`, named after the decision rather than a module or subsystem.
- Lifecycle: the wording of an accepted ADR may evolve with the implementation as long as the decision and its underlying trade-offs still hold. If the decision or its trade-offs change materially, add a new ADR and update the old one's `status` to `superseded by ADR-NNNN`. Valid statuses: `proposed`, `accepted`, `deprecated`, `superseded by ADR-NNNN`.

## Index

- [0001: Use WASI 0.3 and Wasmtime for the policy runtime](0001-use-wasi-for-policy-runtime.md) (`accepted`)
- [0002: Replace resources instead of hot-reloading policy](0002-replace-resources-not-policy.md) (`accepted`)
- [0003: Separate protocol-facing boundaries from internal dialing and resolution](0003-separate-protocol-and-internal-boundaries.md) (`accepted`)
- [0004: Manage resource lifetimes through ownership](0004-manage-resource-lifetimes-through-ownership.md) (`accepted`)
- [0005: Separate external I/O from protocol serving and session handling](0005-separate-external-io-from-protocol-serving.md) (`accepted`)
- [0006: Run policy as a long-lived program](0006-run-policy-as-a-long-lived-program.md) (`accepted`)
- [0007: Provide persistence as a policy capability](0007-provide-persistence-as-a-policy-capability.md) (`accepted`)
- [0008: Separate IP routing from session handling](0008-separate-ip-routing-from-session-handling.md) (`proposed`)
