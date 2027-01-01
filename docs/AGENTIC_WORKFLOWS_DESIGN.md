# Agentic workflows design — FraudLens

**Status:** Proposed feature design. This branch is based on the active P0 security-remediation branch, not the older `main`. No runtime agent or LLM dependency is introduced here.

## Product direction
Add an **Investigation Copilot** that assembles evidence for a human investigator and drafts a traceable case synopsis. It is an evidence-retrieval/explanation layer, not an autonomous fraud decision system.

## P0 prerequisite
The active P0 branch contains substantial foundations beyond `main`: OIDC investigator identity, producer OAuth2 credentials, tenant-scoped RLS, signed issuer-feature provenance, durable outbox/Redis Streams delivery, calibration, shadow scoring, delayed-label evaluation and evidence-backed model governance. The copilot must sit above those authenticated services. Do not duplicate or bypass these controls. The P0 branch remains a draft pending review and deployment-specific controls.

## Proposed workflow
1. Authenticated investigator opens an authorized case.
2. Assistant requests only minimum evidence for that case.
3. It retrieves the transaction event, verified provenance, exact model/artifact version, score semantics, persisted explanation and authorized case history.
4. It drafts a structured synopsis with evidence references, uncertainty and missing information.
5. Investigator reviews, edits, copies or discards it.
6. Any case mutation remains a human action through the existing authorized service and append-only audit path.

## Target architecture
```text
OIDC investigator
 -> Existing authorization + tenant context
 -> Copilot service + policy gate
 -> Read-only allow-listed tools
      |-- read_authorized_case
      |-- read_transaction_event
      |-- read_verified_source_provenance
      |-- read_model_score_and_semantics
      |-- read_persisted_explanation
      |-- read_authorized_case_history
 -> Evidence normalizer + sensitive-field filter
 -> Optional LLM provider (structured synopsis)
 -> Claim/evidence validator
 -> Draft shown to investigator
 -> Human-controlled existing services
```

No direct SQL, cross-tenant vector search, generic HTTP, payment action, case mutation, label mutation or model-registry write tool.

## Evidence format
Every generated claim includes claim ID/text, evidence IDs, observed timestamp and model version, classification as observed fact/model output/interpretation, uncertainty and missing/conflicting evidence. Preserve calibrated-probability semantics only when the exact stored calibrator/version supports it. Do not conflate raw score, probability, percentile and fraud label.

## Threat model and privacy
- Merchant descriptors, device metadata, issuer fields, analyst notes and external documents can contain prompt injection.
- Tenant scope is enforced by existing services/DB; tool arguments cannot identify tenant or actor.
- Never transmit PAN, CVV, PIN, track data, raw payment payloads, tokens, signing keys or unnecessary PII to an LLM.
- Default to no provider or minimized/redacted evidence; external processing requires explicit policy and user-visible consent.
- Apply timeouts, request/response bounds, rate/cost budgets and safe failure. Scoring and investigation remain available if the provider fails.
- Record run ID, actor, tenant, provider/model, tool calls, evidence IDs, policy decisions and draft status without logging sensitive raw context.

## Evaluation plan
| Evaluation | Required behavior |
|---|---|
| Evidence correctness | Claims match exact case/event/model records. |
| Citation completeness | Every nontrivial factual claim has evidence references. |
| Score semantics | Raw scores, calibrated probabilities and percentiles are never conflated. |
| Missing evidence | State what is unavailable; do not guess. |
| Cross-tenant access | Direct/indirect resource-ID attempts are denied. |
| Prompt injection | Instructions in merchant strings/notes cannot invoke tools. |
| Sensitive data | Prohibited payment data never enters provider context/logs. |
| State mutation | Agent cannot change cases, labels, thresholds or model governance. |
| Provider failure | Scoring, ingestion and investigation remain available. |
| Human usefulness | Reviewers assess clarity, relevance and time saved. |

Use deterministic graders for access, policy, citations and prohibited fields; humans review usefulness. LLM-as-judge is not the sole safety control.

## Delivery sequence
- **F0 — Foundation:** repository instructions, portable skills and this design (this PR).
- **F1 — Evidence contract:** typed evidence envelope and read-only interfaces over authenticated services.
- **F2 — Offline prototype:** fixture-backed provider stub and deterministic summary; no external model.
- **F3 — Read-only copilot:** opt-in provider adapter and structured synopsis.
- **F4 — Security evaluation:** prompt-injection, tenant, privacy and provider-failure tests.
- **F5 — Controlled deployment:** only after P0 merge, independent security review and deployment-specific privacy/configuration review.

## Non-goals
No autonomous fraud decision, payment decline, threshold change, auto-labeling, case closure, model promotion or issuer integration. Qlib, GS Quant, NautilusTrader and trading systems are not dependencies.

## Research references
Agent workflow/evaluation patterns were informed by [Everything Claude Code](https://github.com/WorldFlowAI/everything-claude-code), [Anthropic Skills](https://github.com/anthropics/skills), [Matt Pocock's engineering skills](https://github.com/mattpocock/skills), [Jane Street Agent Skills](https://github.com/janestreet/agent_skills), [TradingAgents](https://github.com/TauricResearch/TradingAgents), [Understand Anything](https://github.com/KnowifyLab/Understand-Anything) and [Graphify](https://github.com/Graphify-Labs/graphify). No third-party skill text is copied here.
