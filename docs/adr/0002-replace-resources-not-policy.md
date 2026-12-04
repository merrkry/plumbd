---
status: accepted
---

# Replace resources instead of hot-reloading policy

## Context and Problem Statement

In practice, proxy users need dynamic runtime updates (such as changing rule sets or outbounds) alongside occasional updates to policy code itself. Because Plumbd expresses proxy behavior in general-purpose policy code, policy needs to create and manage the corresponding native and OS resources directly. How should Plumbd support runtime updates while keeping resource-management complexity under control?

## Decision Drivers

- Zero-downtime routine updates (such as rule sets and outbounds)
- High expressiveness for policy code to create and manage native resources directly
- Android policy upgrades must not kill the VPN service or revoke permission
- Manageable resource lifecycle complexity

## Considered Options

- Make-before-break resource lifecycle APIs inside policy, with no hot reload for policy code
- Full policy hot reload (overlapping generations or dynamic code reload)
- Static startup configuration with engine restart for every change

## Decision Outcome

Chosen option: "Make-before-break resource lifecycle APIs inside policy, with no hot reload for policy code", because it meets every decision driver (see below).

This splits runtime updates into two parts:

- **Dynamic resource replacement inside a running policy**: The engine exposes a constrained resource lifecycle API that gives policy a make-before-break model for replacing native resources, while the engine handles handoff and drains in-flight traffic. This does not cover mutually exclusive resources such as TUN or fixed ports.
- **No hot reload for policy code**: Updating policy code stops and restarts the engine cleanly rather than overlapping two policy instances, while the host shell retains long-lived OS resources (such as an Android VPN TUN descriptor) across restarts.

## Pros and Cons of the Options

### Make-before-break resource lifecycle APIs inside policy, with no hot reload for policy code

- Good, because routine outbound, DNS, and rule updates happen without interrupting active sessions
- Good, because the engine handles handoff and cleanup, keeping resource lifecycles predictable
- Good, because only one policy instance runs at a time, avoiding cross-generation handoff complexity
- Good, because Android code upgrades can restart the engine while keeping the VPN service and permission alive
- Bad, because mutually exclusive resources (such as TUN or fixed ports) cannot be swapped make-before-break
- Bad, because policy code upgrades briefly interrupt active connections during engine restart

### Full policy hot reload (overlapping generations or dynamic code reload)

- Good, because code updates can drain active connections on the old generation while the new one accepts traffic
- Bad, because expressive policy code directly creates and owns native Rust and OS resources, making live diffing and handoff across arbitrary policy versions extremely complex even in runtimes with dynamic evaluation
- Bad, because moving inbound and TUN configuration out of policy into static host config to simplify handoff undermines Plumbd's core design

### Static startup configuration with engine restart for every change

- Good, because resource lifecycles are trivial and every change follows one restart path
- Bad, because routine rule-set or outbound updates drop active connections unnecessarily
