# AGENTS.md

Plumbd is a programmable network proxy.

## Project Status

The project is highly experimental with no compatibility requirements. Aggressively refactor when making changes.

### Platform Support

- Full: `x86_64-linux`
- Implemented but not tested: `aarch64-linux`
- Planned, not fully implemented: `x86_64-windows` `aarch64-android`

## Documentation

- [docs/design.md](docs/design.md): design premise, structure, core concepts, and behavioral contracts.
- [docs/adr/](docs/adr/README.md): architecture decision records (MADR) for hard-to-reverse trade-offs and explicit non-goals.
- [docs/conformance/](docs/conformance/README.md): deliberate deviations and interoperability choices relative to external network and protocol specifications.

## Correctness

Use `debug_assert!` for invariants not enforced by the type system or runtime checks.

Time limits are allowed only at external boundaries (subprocesses, OS I/O, policy code). Never use fixed delays to express ordering dependencies; use explicit synchronization or observable completion so code and tests stay deterministic under parallel execution.

## Verification

Run toolchain commands through `mise exec --`. Use `mise exec -- cargo xtask check` for standard format, lint, dependency, and test checks, and `mise exec -- cargo xtask nightly` for the full suite.

## Version Control

Use scoped commit messages by crate name or aspect.
