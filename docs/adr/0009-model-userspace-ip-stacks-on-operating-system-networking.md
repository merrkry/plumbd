---
status: accepted
---

# Model userspace IP stacks on operating system networking

## Context and Problem Statement

[ADR-0008](0008-separate-ip-routing-from-session-handling.md) separates IP routing from proxy session handling. How should policy authors think about the networks their services use?

Two tunnels might provide different paths into one network, or they might lead to independent networks that reuse the same addresses. The distinction matters to every service that uses those tunnels.

## Decision Drivers

- Let policy authors draw on their knowledge of operating system networking.
- Express which services share a network and which need isolation.
- Let network topology and proxy services change independently.

## Considered Options

- Let each service choose its own interfaces.
- Describe the network through a single ordered list of traffic rules.
- Model each userspace IP stack as an independent network environment.

## Decision Outcome

Use the operating system's IP stack as the mental model. Policy authors decide which interfaces belong to the same network environment and which services use it.

Choosing interfaces per service would spread knowledge of the topology across services. A single rule list would make network boundaries implicit in the interactions between rules. A stack gives those boundaries an explicit place in the design.

### Consequences

- Policy authors can reason about a network independently of any one proxy service. Even simple configurations introduce the distinction between a service and its network.
- Familiar terminology creates expectations about OS behavior. Full OS compatibility and control over host routing are outside this decision.
