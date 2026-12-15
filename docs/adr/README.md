# Architecture Decision Records

Record architectural decisions that are hard to reverse, surprising without context, and involve a real trade-off among viable alternatives.

## What belongs in an ADR

Use the decision named in the title to set the scope. Explain why the choice matters, why it fits Plumbd better than the alternatives, and which costs and limitations we accept. Record explicit non-goals so future readers know what the decision leaves out.

Keep the decision outcome focused on the choice and its rationale. Use the consequences section for lasting trade-offs. Even a proposed ADR should leave API specifications, detailed behavior, and implementation plans to other documents.

When reviewing a detail, ask whether it could change without revisiting the decision. If so, omit it unless it helps explain the trade-off.

## Conventions

- Format: [MADR 4.0](https://adr.github.io/madr/), using `-` list markers and unwrapped paragraphs to match the rest of the repository.
- Naming: `NNNN-slug.md`, named after the decision rather than a module or subsystem.
- Lifecycle: clarify an accepted ADR in place. If the decision or its trade-offs change materially, add a new ADR and update the old one's `status` to `superseded by ADR-NNNN`. Valid statuses: `proposed`, `accepted`, `deprecated`, `superseded by ADR-NNNN`.

## Index

- [0001: Use WASI 0.3 and Wasmtime for the policy runtime](0001-use-wasi-for-policy-runtime.md) (`accepted`)
- [0002: Replace resources instead of hot-reloading policy](0002-replace-resources-not-policy.md) (`accepted`)
- [0003: Separate protocol-facing boundaries from internal dialing and resolution](0003-separate-protocol-and-internal-boundaries.md) (`accepted`)
- [0004: Manage resource lifetimes through ownership](0004-manage-resource-lifetimes-through-ownership.md) (`accepted`)
- [0005: Separate external I/O from protocol serving and session handling](0005-separate-external-io-from-protocol-serving.md) (`accepted`)
- [0006: Run policy as a long-lived program](0006-run-policy-as-a-long-lived-program.md) (`accepted`)
- [0007: Provide persistence as a policy capability](0007-provide-persistence-as-a-policy-capability.md) (`accepted`)
- [0008: Separate IP routing from session handling](0008-separate-ip-routing-from-session-handling.md) (`accepted`)
- [0009: Model userspace IP stacks on operating system networking](0009-model-userspace-ip-stacks-on-operating-system-networking.md) (`accepted`)
- [0010: Give first-class support only to Rust guests using the SDK](0010-give-first-class-support-only-to-rust-guests-using-the-sdk.md) (`accepted`)
- [0011: Trust policy code as part of the host](0011-trust-policy-code-as-part-of-the-host.md) (`accepted`)
