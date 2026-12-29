# Architecture Decision Record — Initial decisions

## ADR-001: Project name

**Decision:** Mendicant Bias.
**Status:** Selected as working project name.
**Note:** The same name is associated with a fictional AI in the Halo franchise. No legal clearance is implied. Review naming/trademark implications before commercial branding or hosted product launch.

## ADR-002: Architecture

**Decision:** Hybrid.
Local agents retain endpoint facts and enforce local policy; shared services coordinate intelligence, review, and distribution; federated contributors can provide analysis and opt-in isolated compute.

## ADR-003: First platform

**Decision:** Linux.
Start with a read-only, unprivileged Rust agent. Do not write a custom kernel component in the MVP.

## ADR-004: License

**Decision:** Apache License 2.0.
Use the standard Apache-2.0 license text. Contributions are licensed under the same terms unless a contribution is explicitly marked otherwise and accepted under project policy.

## ADR-005: Remediation safety

**Decision:** No automatic production changes in MVP.
Future actions must be declarative, typed, locally approved, staged, monitored, and reversible where technically possible.

## ADR-006: AI role

**Decision:** AI is an analysis assistant, not a trusted authority.
All outputs require validation and appropriate human review. Model output never directly executes privileged actions or approves its own work.
