# Design

Plumbd is a programmable network proxy.

## Principle

Configuring a proxy means operating a complex network system. Encoding that control in a custom configuration DSL adds a second complex, ad-hoc language on top of the system it tries to manage, hiding behavior behind implicit defaults.

Plumbd avoids a configuration DSL by splitting the proxy along one boundary: policy is ordinary code in a general-purpose language that owns decisions and resource lifetimes, while the native datapath is explicit mechanism that carries traffic, maintains protocol state, and performs no unrequested side effects such as implicit host routing or DNS interception. The goal is for user policy code to hold direct control over the entire network setup Plumbd manages, so reading that code alone is enough to understand how the system runs.

## Structure

Ordinary Rust code should be able to drive and exercise the full native datapath directly, without going through the policy runtime, to keep development and testing straightforward. The datapath therefore has no dependency on the policy runtime.

A running **engine** pairs the datapath with one policy instance, holds no behavior-affecting process-global state, and is the single owner of its active network resources. A platform-specific **host shell** wraps the engine, owning process lifecycle, restarts, and OS resources that outlive an engine instance.

## Core concepts and semantics

### Inbounds and outbounds

An **inbound** accepts client traffic, such as a proxy listener or a TUN interface. An **outbound** sends traffic either directly over the host network with explicit socket settings or through another outbound as its carrier. A carrier must exist before, and outlive, any outbound that depends on it, keeping outbound chains acyclic and rooted at the host network.

Policy's networking APIs bind directly to an outbound rather than re-entering inbound routing, preventing bootstrap deadlocks and routing loops, preserving domain targets when supported, and following the outbound's lifecycle. This is a routing design, not a security boundary or sandbox.

### Sessions and associations

A **session** is the unit of routing: one per stream for TCP (including multiplexed inbounds) and one per original destination within a UDP **association**, routed on its first datagram with sibling sessions kept independent. Shared UDP ingress may drop datagrams under load so one stalled session cannot block others.

### Independent inbound admission

Each inbound adapter terminates its own transport (including TCP on TUN) and admits sessions independently of routing and outbound dialing. This unifies TUN and socket inbounds under one model and lets policy inspect initial payload before routing even when clients wait for the inbound handshake. When payload inspection ends, buffered bytes are handed back unchanged and in order, and unsuccessful inspection yields no metadata. As a trade-off, inbound handshake replies cannot wait for or reflect outbound connection errors.

### Abort and drain

Termination follows two distinct intents: **abort** stops immediately and discards pending work, while **drain** stops accepting new work and finishes already accepted work gracefully, falling back to abort if completion fails.
