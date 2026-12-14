# Design

Plumbd is a programmable network proxy.

## Principle

Configuring a proxy means operating a complex network system. Encoding that control in a custom configuration DSL adds a second complex, ad hoc language on top of the system it tries to manage, hiding behavior behind implicit defaults.

Plumbd avoids a configuration DSL by drawing a single boundary between policy and the native datapath. Policy is ordinary code in a general-purpose language that makes decisions and manages resource lifetimes. The datapath carries traffic and maintains protocol state without unrequested side effects such as implicit host routing or DNS interception. The goal is for policy code to control the entire network setup Plumbd manages, so reading that code alone is enough to understand how the system runs.

## Structure

Ordinary Rust code should be able to drive and exercise the full native datapath directly, without going through the policy runtime, to keep development and testing straightforward. The datapath therefore has no dependency on the policy runtime.

Each **engine** manages its own network resources and runs independently of other engines in the same process. The platform-specific **host shell** manages the process, restarts the engine and retains OS resources that outlive it.

## Core concepts and semantics

### Inbounds and outbounds

An **inbound** accepts client traffic. Plumbd's high-level networking APIs use an **outbound** chosen by policy, both for client traffic and for policy's own requests. An outbound can use the host network directly or another outbound as its carrier.

Policy can pass a domain name to an outbound that supports it or use a **resolver** to obtain IP addresses.

With host permission, policy can use sockets and system DNS directly, bypassing Plumbd's outbounds and resolvers. Policy authors then take responsibility for routing, name resolution and avoiding routing loops.

### IP interfaces and routing

[ADR-0008](adr/0008-separate-ip-routing-from-session-handling.md) proposes a common model for TUN and WireGuard. An **IP interface** sends and receives IP packets. Policy can attach several interfaces to one **IP stack** to share local addresses, ports, and connections. Separate stacks can use overlapping addresses independently.

Policy builds a **router** for the stack. The native datapath uses it to forward packets between interfaces, deliver them locally, intercept traffic for a proxy, or drop packets. For example, one WireGuard interface can carry traffic for a remote subnet while accepting connections to a local proxy and carrying replies to outbound requests.

Policy can replace routes without restarting interfaces or closing sockets. Existing proxy sessions keep their handlers. Forwarded packets follow the new routes immediately.

### Sessions

A **session** represents an incoming TCP request or UDP flow that Plumbd handles as a proxy. The inbound's handler makes an independent decision for each session. Forwarding an IP packet creates no proxy session. Shared UDP ingress may drop datagrams under load so one stalled session cannot block others.

Inbound and outbound connections are independent. Policy controls how and when each side proceeds within the constraints of its protocol. When policy pairs them to form a relay, the datapath treats the two sides symmetrically, forwarding traffic in both directions.

Resource lifetimes follow ownership. Policy can retain the resources it acquires across handler calls or transfer ownership to the datapath.

### Abort and drain

Termination follows two distinct intents: **abort** stops immediately and discards pending work, while **drain** stops accepting new work and finishes already accepted work gracefully, falling back to abort if completion fails.
