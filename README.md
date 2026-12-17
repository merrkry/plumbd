# Plumbd

Plumbd is an experimental programmable network proxy written in Rust.

Instead of a configuration DSL, Plumbd separates a native Rust datapath from policy written in ordinary code. Reading the policy code alone should be enough to understand the network setup Plumbd manages.

Plumbd is in early development and its policy SDK and interfaces are not yet stable.

## Architecture

- **Native datapath and WASI 0.3 policy**: Protocol handling and relaying stay in Rust, while policy runs as a WASI 0.3 WebAssembly component (with first-class Rust support). Applications can also embed the native datapath without the policy runtime.
- **Explicit, composable primitives**: Network I/O, protocol servers, resolvers, and outbounds compose independently with ownership-driven lifetimes, without implicit host routing or DNS interception.
- **Userspace IP stacks**: IP interfaces such as TUN, WireGuard, and Tailscale attach to isolated, OS-style userspace IP stacks where policy separates local delivery, IP forwarding, and proxy interception.

## Documentation

- [Design](docs/design.md): Core concepts and semantics.
- [Terminology](docs/terminology.md): Shared vocabulary, avoided terms, and mappings to external conventions.
- [Architecture Decision Records](docs/adr/README.md): Key architectural choices and trade-offs.
- [Network Conformance Notes](docs/conformance/README.md): Protocol interoperability notes and deliberate deviations.

## License

Plumbd is licensed under the [MIT License](LICENSE). See [NOTICE.md](NOTICE.md) for third-party notices. Run `plumbd --licenses` for the bundled license texts and source links for MPL dependencies.
