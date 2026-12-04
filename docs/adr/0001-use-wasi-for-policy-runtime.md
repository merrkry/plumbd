---
status: accepted
---

# Use WASI 0.3 and Wasmtime for the policy runtime

## Context and Problem Statement

Plumbd is a rewrite of [Kotoconn](https://github.com/merrkry/kotoconn), where QuickJS and embedded Node.js (libnode) were tried as the policy runtime. Plumbd expresses proxy policy in a general-purpose programming language. Which runtime should execute user policy code?

## Decision Drivers

- Practical packaging and deployment across desktop (Linux, Windows) and mobile (Android), including mobile binary-size, memory, and JIT constraints
- Host-mediated networking so policy's built-in network APIs route through Plumbd's outbounds instead of silently bypassing the proxy
- Low toolchain and cross-language binding complexity across the Rust/policy boundary
- Strong support for asynchronous and network programming
- A usable standard library, avoiding rebuilding core primitives in the host and falling back into custom-DSL maintenance

## Considered Options

- WASI 0.3 with Wasmtime (Cranelift JIT on desktop, Pulley bytecode on Android)
- Node.js (libnode, native addon, or separate process)
- Embedded CPython
- Embedded QuickJS (alone, or with LLRT / txiki.js)
- Embedded Lua or Luau
- Native Rust dynamic libraries or host recompilation

## Decision Outcome

Chosen option: "WASI 0.3 with Wasmtime (Cranelift JIT on desktop, Pulley bytecode on Android)", because it meets every decision driver (see below). Standard WASI HTTP calls route through a policy-configured default outbound (failing if unset), and we accept the cost of adding custom WIT bindings for host primitives outside WASI (such as subprocesses or WebSocket).

## Pros and Cons of the Options

### WASI 0.3 with Wasmtime (Cranelift JIT on desktop, Pulley bytecode on Android)

- Good, because WebAssembly and WASI are widely adopted and actively invested in across the industry as an embedding platform
- Good, because the host builds and packages with Cargo across desktop and Android without a C++/V8 or CPython toolchain
- Good, because runtime memory and binary footprint stay low, and Pulley avoids JIT signal-handler conflicts with Android ART
- Good, because WASI 0.3's native async component model supports concurrent async networking directly without older WASI's inverted event-loop workarounds
- Good, because WASI 0.3 is supported on stable Rust since 1.100
- Good, because policy's networking APIs route through Plumbd's outbounds with domain preservation and scoped cleanup
- Good, because WIT keeps cross-language boundary tooling unified and guest languages bring their own standard libraries
- Bad, because non-Rust WASI 0.3 tooling is still maturing
- Bad, because policy requires a compilation step and has no runtime `eval`, so code updates replace the component
- Bad, because host primitives outside WASI require custom WIT bindings

### Node.js (libnode, native addon, or separate process)

- Good, because policy code runs without a compilation step
- Good, because it has strong built-in asynchronous and network programming support
- Good, because its standard library and ecosystem are mature, requiring no host-supplied basic primitives
- Bad, because embedding libnode carries heavy V8 binary, memory, cross-compilation, and OS signal-handler burdens, especially on mobile
- Bad, because inverting control (loading the Rust datapath as a Node.js native addon) requires an external Node.js installation and does not fit Android's native VPN app host
- Bad, because running a separate Node.js process adds an external runtime dependency, multi-process lifecycle management, and IPC overhead
- Bad, because standard Node.js networking APIs hit OS sockets directly instead of routing through Plumbd's outbounds
- Bad, because the Rust/JS binding toolchain adds cross-language complexity

### Embedded CPython

- Good, because CPython provides a broad standard library and has official Android support
- Bad, because the standard library lacks built-in async HTTP and WebSocket servers, pushing policy toward external packages or host shims
- Bad, because standard Python networking APIs open OS sockets directly instead of routing through Plumbd's outbounds
- Bad, because embedding CPython adds cross-platform packaging overhead and a separate Rust/Python binding layer

### Embedded QuickJS (alone, or with LLRT / txiki.js)

- Good, because the runtime is small and easy to package on mobile
- Bad, because bare QuickJS lacks a usable standard library and async I/O, forcing the host to rebuild core primitives
- Bad, because layering LLRT or txiki.js couples Plumbd to niche third-party runtimes with ongoing compatibility and maintenance risks

### Embedded Lua or Luau

- Good, because the runtime is small and easy to package
- Bad, because it lacks a modern standard library and built-in async networking, pushing core primitives onto the host

### Native Rust dynamic libraries or host recompilation

- Good, because there is no runtime boundary overhead and policies use Rust's ecosystem directly
- Bad, because policy edits require native target toolchains, ABI compatibility, and per-platform repackaging (such as re-signing an Android APK)
