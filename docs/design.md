# Design

Plumbd is a programmable network proxy.

## Principle

Configuring a proxy means operating a complex network system. Encoding that control in a custom configuration DSL adds a second complex, ad hoc language on top of the system it tries to manage, hiding behavior behind implicit defaults.

Plumbd avoids a configuration DSL by drawing a single boundary between policy and the native datapath. Policy is ordinary code in a general-purpose language that makes decisions and manages resource lifetimes. The datapath carries traffic and maintains protocol state without unrequested side effects such as implicit host routing or DNS interception. The goal is for policy code to control the entire network setup Plumbd manages, so reading that code alone is enough to understand how the system runs.

## Structure

Ordinary Rust code should be able to drive and exercise the full native datapath directly, without going through the policy runtime, to keep development and testing straightforward. The datapath therefore has no dependency on the policy runtime.

A running **engine** binds policy handlers to individual inbounds, holds no behavior-affecting process-global state, and is the single owner of its active network resources. A platform-specific **host shell** wraps the engine, owning process lifecycle, restarts, and OS resources that outlive an engine instance.

## Core concepts and semantics

### Inbounds and outbounds

An **inbound**, such as a proxy listener or a TUN interface, accepts client traffic. An **outbound** sends traffic either directly over the host network with explicit socket settings or through another outbound as its carrier. A carrier must exist before, and outlive, any resource that depends on it, keeping carrier chains acyclic and rooted at the host network.

Policy's networking APIs bind directly to an outbound rather than re-entering inbound routing, preventing bootstrap deadlocks and routing loops, preserving domain targets when supported, and following the outbound's lifecycle. This is a routing design, not a security boundary or sandbox.

### Sessions

A **session** is the unit of routing for incoming client traffic. The inbound's handler makes an independent decision for each session. Shared UDP ingress may drop datagrams under load so one stalled session cannot block others.

Inbound and outbound connections are independent. Policy controls how and when each side proceeds within the constraints of its protocol. When policy pairs them to form a relay, the datapath treats the two sides symmetrically, forwarding traffic in both directions.

Resource lifetimes follow ownership. Policy can retain the resources it acquires across handler calls or transfer ownership to the datapath.

### Abort and drain

Termination follows two distinct intents: **abort** stops immediately and discards pending work, while **drain** stops accepting new work and finishes already accepted work gracefully, falling back to abort if completion fails.
