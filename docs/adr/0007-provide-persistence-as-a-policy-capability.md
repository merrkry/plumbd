---
status: accepted
---

# Provide persistence as a policy capability

## Context and Problem Statement

After an [engine restart](0002-replace-resources-not-policy.md), a user may expect the proxy to remember their choice of outbound. Clients may still connect to FakeIP addresses the previous policy instance issued. A policy author who adds either feature needs a way to save state across restarts. Which parts of persistence should Plumbd handle for every policy?

## Decision Drivers

- Let policy authors change how they organize state without changing the host configuration
- Give policy access to persistent state without requiring filesystem access
- Keep the cost of crossing the host boundary low for frequent operations
- Let policy authors decide which changes must survive a restart and when

## Considered Options

- Rely on the WASI filesystem for all persistence
- Offer general-purpose persistence as a host capability
- Add persistence separately to each feature that needs it

## Decision Outcome

Offer persistent storage as an optional host capability, independent of filesystem access. The host chooses the storage location and handles platform-specific I/O and crash recovery. A later policy instance can recover state when the host grants it access to the same storage.

Policy decides what to keep, how to organize it and when to discard it. Once the host grants storage, policy authors can add new kinds of state without asking users to configure each one.

Persistence APIs should let policy express its recovery requirements. Each API must make clear which changes take effect together, when they become durable and what callers can assume after failure or cancellation. For example, a policy that promises to restore every FakeIP assignment needs confirmation before answering DNS. A policy that can lose recent latency samples can defer saving them.

Design persistence APIs so that processing a collection does not require a separate host call for every item. For example, a guest can build a local index from a bulk read. For larger collections, the host can search the data and return only the matches.

## Pros and Cons of the Options

### Rely on the WASI filesystem for all persistence

- Good, because each guest can choose its own storage engine
- Bad, because each guest language needs a portable way to handle durable writes and crash recovery
- Bad, because users must grant filesystem access even when policy only needs to save its own state

### Offer general-purpose persistence as a host capability

- Good, because policy authors can rely on the same storage guarantees across features and platforms
- Good, because the host can change how it stores data without requiring policy authors to manage files
- Bad, because the host and guest SDKs must maintain an additional interface

### Add persistence separately to each feature that needs it

- Good, because each feature can provide defaults suited to its recovery needs
- Bad, because policy authors who implement their own features still need a way to save state
