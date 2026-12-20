# Design

Plumbd is a programmable network proxy.

## Principle

Configuring a proxy means operating a complex network system. Encoding that control in a custom configuration DSL adds a second complex, ad hoc language on top of the system it tries to manage, hiding behavior behind implicit defaults.

Plumbd avoids a configuration DSL by drawing a single boundary between policy and the native datapath. Policy is ordinary code in a general-purpose language that makes decisions and manages resource lifetimes. The datapath carries traffic and maintains protocol state without unrequested side effects such as implicit host routing or DNS interception. The goal is for policy code to control the entire network setup Plumbd manages, so reading that code alone is enough to understand how the system runs.

## Structure

An **engine** is the application's networking context. It owns the network resources the application creates.

Native applications use the engine directly as a library. A **policy** uses it through the policy runtime.

The platform-specific **host shell** manages the application lifecycle and retains OS resources across restarts.

## Semantics

### Networking

Policy listens and dials through the host network or through isolated Plumbd IP stacks, which can each attach multiple IP interfaces and use overlapping address ranges independently. Outbounds compose through carriers and resolvers, and serve both proxied sessions and policy's own requests.

On an IP stack, policy separates local delivery, IP forwarding between interfaces, and interception into proxy sessions. A relay joins two independent connections that may belong to different network stacks.

With host permission, policy can bypass Plumbd's outbounds and resolvers to use OS sockets and system DNS directly. Policy authors then take responsibility for routing, name resolution, and avoiding routing loops.

### Resource lifetimes

Resource lifetimes follow ownership. Policy can retain the resources it acquires across handler calls or transfer ownership to the datapath.

Cancelling a request stops delivery of the result to that caller. The resource that accepted the request decides whether to finish the work.

Termination follows two distinct intents: **abort** stops immediately and discards pending work, while **drain** stops accepting new work and finishes already accepted work gracefully, falling back to abort if completion fails.
