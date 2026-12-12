---
status: accepted
---

# Run policy as a long-lived program

## Context and Problem Statement

A policy can start a control service, wait for configuration, download rules through its own dialer and open a TUN device at different times. It may repeat these steps as the network changes. Who decides when setup ends, which services keep running and how they shut down?

## Decision Drivers

- Let policy use ordinary control flow and lexical scope to own resources throughout a run
- Support calls into policy while it sets up services, handles traffic and shuts down
- Give the host a reliable exit result and a way to terminate an unresponsive policy

## Considered Options

- Host-managed initialization and shutdown hooks
- A long-lived policy entry point

## Decision Outcome

Give each policy instance one long-lived entry point, `run`, so policy can use the same control flow to create, update and shut down its services. The host must allow callbacks throughout the run. For example, a policy can register a dialer and immediately await a download that calls back into that dialer. Delaying callbacks until setup finishes would deadlock the download.

The host reports a successful start when execution of `run` begins. Plumbd has no global readiness state because services can become available independently. For example, a control service may already be accepting requests while policy waits for the configuration needed to open a TUN device. Policy controls when each service accepts traffic as described in [ADR-0005](0005-separate-external-io-from-protocol-serving.md). Callers observe the service they depend on or receive a service-specific notification from policy.

Cancellation of individual requests is cooperative in both directions. The host signals when a caller abandons a request. Policy can cancel individual host operations, such as a losing connection attempt. Policy decides which tasks share a request's cancellation and which continue independently. Ownership of acquired resources follows [ADR-0004](0004-manage-resource-lifetimes-through-ownership.md).

On a graceful shutdown request, policy chooses the order in which to stop services and awaits any work it wants to finish before returning. The host enforces the outer shutdown deadline and can abort the instance. Returning from `run` ends service even when policy initiates the exit. On return or trap, the host aborts remaining work, completes cleanup and retains the instance's exit result. The embedder can wait for that result independently of requesting shutdown.

### Callback dispatch

Use request streams for callbacks into policy (pull). For example, each inbound can have its own stream. The task reading that stream owns the handler closure and the resources it captures. Each request carries a reply handle that lets policy observe cancellation. Policy can reply once or drop the handle to abandon the request. The host retains ownership of the incoming session.

The host could instead call an exported async function for each request (push). In a Wasmtime 51 microbenchmark, push had lower dispatch overhead and both models accepted new calls while earlier calls were suspended. Dropping the host's call future in the push prototype left guest work running, so push also needs explicit cancellation. We accept the extra cost of pull to keep handler lifetimes local. A shared export would require policy to look up each handler and track when to release it.

## Pros and Cons of the Options

### Host-managed initialization and shutdown hooks

- Good, because the host can report initialization failures directly to the caller that starts the instance
- Good, because the host can apply a common shutdown order across policies
- Bad, because policy must pass state between hooks or store it outside their scopes
- Bad, because the order in which the host invokes hooks and stops services can limit what policy can do during shutdown

### A long-lived policy entry point

- Good, because local variables and closures can retain resources for exactly the part of the run that needs them
- Good, because policy can respond to a configuration change or a failed background task by restarting one service or exiting the whole program
- Bad, because embedders must observe the exit result to learn about failures during policy setup, such as a port already in use
- Bad, because policy authors must coordinate cancellation and orderly shutdown before the host's deadline
