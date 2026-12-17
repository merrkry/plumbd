# AGENTS.md

Plumbd is a programmable network proxy.

## Project Status

Plumbd is highly experimental. The latest design takes precedence over backward compatibility. Each change must migrate affected callers, update affected tests and non-design documentation, and remove obsolete code. You must not add or retain compatibility layers, even temporarily.

### Platform Support

- Full: `x86_64-linux`
- Implemented but not tested: `aarch64-linux`
- Planned, not fully implemented: `x86_64-windows` `aarch64-android`

## Documentation

Do not edit any documentation under `docs` without explicit approval from a human maintainer. Report any mismatch between the documentation and the intended design or implementation, and any design decision worth recording.

- [docs/design.md](docs/design.md) must stand on its own. Describe only Plumbd's core concepts and how they relate. Leave readers to infer the capabilities that follow from this model. The document must not reference ADRs, discuss proposal status, or include details specific to an API, programming language, or implementation.
- [docs/terminology.md](docs/terminology.md): canonical vocabulary, avoided terms, and how Plumbd's terms relate to external conventions.
- [docs/adr/](docs/adr/README.md): architecture decision records (MADR) for hard-to-reverse trade-offs and explicit non-goals.
- [docs/conformance/](docs/conformance/README.md): deliberate deviations and interoperability choices relative to external network and protocol specifications.

## Correctness

Use `debug_assert!` for invariants not enforced by the type system or runtime checks.

Time limits are allowed only at external boundaries (subprocesses, OS I/O, policy code). Never use fixed delays to express ordering dependencies; use explicit synchronization or observable completion so code and tests stay deterministic under parallel execution.

## Verification

Use `mise exec -- cargo xtask {fmt,clippy,test}` for formatting, linting and testing.

CI runs the full verification suite nightly. For day-to-day development, running the tests relevant to your changes is usually enough, e.g. `mise exec -- cargo xtask test -p <package> [filter]`.

## Version Control

Use scoped commit messages by crate name or aspect.
