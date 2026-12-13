---
status: accepted
---

# Manage resource lifetimes through ownership

## Context and Problem Statement

[ADR-0002](0002-replace-resources-not-policy.md) lets a running policy replace an outbound while existing connections finish. A handler can select an outbound from a collection that changes after registration. By the time a relay establishes the connection, the handler may have returned and policy may have replaced the outbound. What keeps the original outbound alive, and when should it stop accepting work?

## Decision Drivers

- Let native and guest code express dependencies through ordinary values, closures and tasks
- Preserve work already accepted across resource replacement, including lazy connection establishment
- Let the engine shut down even when policy retains handles

## Considered Options

- An explicit dependency graph built at registration
- Engine-managed replaceable slots
- Owning handles with separate controls for admission and cancellation

## Decision Outcome

Use owning handles in both native and guest code because the dependencies of a call may only be known when it runs. A handler can capture a fixed outbound or select one from a changing collection and retain its handle for the duration of the call.

Separate ownership from the resource's ability to accept work. Releasing the last owning handle starts a graceful drain automatically. The engine can track a resource for shutdown and observation without keeping it open. Any holder can explicitly drain or abort the resource, and the change applies to all handles. Engine abort must be able to stop work independently of handle release.

A drain stops new work and waits for accepted work to finish. An abort also cancels accepted work. Accepted work holds a lease that can move with its result. For example, a lazy connection owns its opener and carries the outbound's lease into the relay. The relay can establish that connection while the outbound drains, even after the handler is gone. A new dial through the same outbound fails.

## Pros and Cons of the Options

### An explicit dependency graph built at registration

- Good, because requiring each dependency to exist at registration keeps the declared graph acyclic
- Good, because the engine can reject attempts to close a resource with dependents and drain dependents before their carriers during shutdown
- Bad, because policy authors must keep declarations in sync with what their code captures and uses
- Bad, because listing every candidate keeps unused outbounds alive and cannot account for candidates added later

### Engine-managed replaceable slots

- Good, because the engine controls handoff and draining directly behind a stable reference
- Bad, because each replaceable resource kind requires its own slot and replacement API instead of using ordinary values and collections
- Bad, because fixed one-for-one slots do not fit dynamic selection across changing collections and still need separate lifetime tracking for work already accepted

### Owning handles with separate controls for admission and cancellation

- Good, because closures, collections and tasks retain the resources they use through ordinary language semantics
- Good, because policy can replace an outbound in a collection while earlier calls retain their selections
- Bad, because the engine cannot see every reference inside policy, so policy authors must break cycles that would prevent automatic release
- Bad, because holders of a shared resource must coordinate explicit shutdown if other holders still need to start work
