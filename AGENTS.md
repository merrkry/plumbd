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

## Version Control

Use scoped commit messages by crate name or aspect.