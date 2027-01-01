---
name: architecture-review
description: Use before changing FraudLens scoring, event processing, case management, tenant boundaries, model governance, integrations or agent features. Map the actual security architecture first.
---

# Architecture review
1. Read `AGENTS.md`, architecture, threat model, evaluation protocol and roadmap.
2. Confirm the work is based on `feat/p0-security-remediation`; inspect its current tip and do not work from stale `main`.
3. Map transaction ingress, feature provenance, scoring/calibration, outbox/consumers, case persistence, investigator identity, RLS, artifact registry and governance services.
4. Preserve security boundaries and transactionality. Never add an agent path that bypasses the authenticated application service or tenant context.
5. Compare designs before adding a broker, store, framework, vector database or microservice. Prefer a bounded service in the existing application.
6. For copilots, define an allow-listed tool registry, typed output, immutable evidence references, provider fallback, resource budgets and human approval for writes.
7. Separate model-quality evidence from narrative-quality evaluations.
8. Return trust-boundary map, chosen design, affected interfaces, threat scenarios, test seams, migration and rollback plan. Never implement autonomous fraud decisions.
