# Design

Plumbd is a programmable network proxy.

## Principle

Configuring a proxy means operating a complex network system. Encoding that control in a custom configuration DSL adds a second complex, ad hoc language on top of the system it tries to manage, hiding behavior behind implicit defaults.

Plumbd avoids a configuration DSL by drawing a single boundary between policy and the native datapath. Policy is ordinary code in a general-purpose language that makes decisions and manages resource lifetimes. The datapath carries traffic and maintains protocol state without unrequested side effects such as implicit host routing or DNS interception. The goal is for policy code to control the entire network setup Plumbd manages, so reading that code alone is enough to understand how the system runs.

## Structure

An **engine** is the application's networking context. It owns the network resources the application creates.

Native applications use the engine directly as a library. A **policy** uses it through the policy runtime.

The platform-specific **host shell** manages the application lifecycle and retains OS resources across restarts.

## Core concepts and semantics

### Inbounds and outbounds

An **inbound** accepts client traffic. Policy chooses an **outbound** for proxied traffic and for its own requests. Policy can listen and dial through the host network or a Plumbd IP stack. An outbound can also use another outbound as its carrier.

Policy can pass a domain name to an outbound that supports it or use a **resolver** to obtain IP addresses.

With host permission, policy can use sockets and system DNS directly, bypassing Plumbd's outbounds and resolvers. Policy authors then take responsibility for routing, name resolution and avoiding routing loops.

### IP stacks and proxy sessions

An **IP stack** has its own addresses, ports, connections, and routes. Policy can attach multiple **IP interfaces** to a stack to connect it to several networks. Separate stacks can use overlapping address ranges independently.

Policy controls which traffic a stack delivers locally, forwards between interfaces, or intercepts for proxying. Forwarding preserves the original transport endpoints and creates no proxy session.

An inbound presents each incoming TCP request or UDP flow to policy as a **session**. Policy decides whether to relay each session and which outbound to use. A bidirectional relay joins two independent connections that can use different IP stacks.

### Resource lifetimes

Resource lifetimes follow ownership. Policy can retain the resources it acquires across handler calls or transfer ownership to the datapath.

Termination follows two distinct intents: **abort** stops immediately and discards pending work, while **drain** stops accepting new work and finishes already accepted work gracefully, falling back to abort if completion fails.
