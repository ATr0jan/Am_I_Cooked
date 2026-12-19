# STDS v0.1 minimum rule contract

This document defines the minimum structure. The machine-readable authority is `schema/stds-rule.schema.json`.

## 1. Required top-level fields

Every rule MUST contain the sections marked MUST below. Only `supplemental_evidence` is optional. The schema rejects undeclared top-level fields.

| Field | Requirement |
|---|---|
| `schema_version` | MUST be `0.1.0`. |
| `id` | MUST be a stable uppercase namespaced identifier. |
| `revision` | MUST be a positive integer. |
| `metadata` | MUST identify the rule and its ownership. |
| `references` | MUST identify authoritative supporting sources and machine-readable vulnerability identifiers when applicable. |
| `applicability` | MUST define where the rule can run. |
| `prerequisites` | MUST define required access and conditions. |
| `execution` | MUST define approved collectors, mode, safety and limits. |
| `assertions` | MUST define the boolean composition of checks. |
| `evidence` | MUST define the facts needed to support the result. |
| `supplemental_evidence` | MAY define optional context that cannot establish the result. |
| `classification` | MUST define result classification limits. |
| `limitations` | MUST state conditions the rule does not establish. |
| `remediation` | MUST provide corrective guidance and retest criteria. |
| `validation` | MUST identify labeled fixtures. |
| `lifecycle` | MUST define maturity and status. |

## 2. Evaluation order

A conforming engine MUST process a rule in this order:

1. Parse YAML or JSON safely.
2. Validate the JSON Schema.
3. Validate semantic constraints.
4. Verify rule trust source and revision integrity.
5. Evaluate applicability.
6. Evaluate prerequisites and safety policy.
7. Collect only the declared facts using only the declared collectors.
8. Evaluate assertions using STDS three-valued logic.
9. Verify required evidence freshness and provenance.
10. Emit exactly one result state and the supporting evidence.

An engine MUST NOT execute collectors before steps 1–6 succeed.

## 3. Minimum result rules

- `PASS` requires the combined insecure condition to evaluate false and required evidence to be present and fresh.
- `FAIL` requires the rule's insecure condition to evaluate true and required evidence to be present and fresh.
- `INCONCLUSIVE` is REQUIRED when required evidence is missing, stale or conflicting and no PASS or FAIL conclusion is valid.
- `NOT_APPLICABLE` is REQUIRED when applicability evaluates false.
- `SKIPPED` is REQUIRED when policy, permission or an unsupported required capability prevents execution.
- `ERROR` is REQUIRED for an execution failure not represented by the other states.

An engine MUST include the rule ID, revision, rule hash, engine version, result state, evidence references, timestamps and limitations in the result.

## 4. Supplemental evidence

`supplemental_evidence` is optional context. It MUST NOT be required to produce the rule's PASS or FAIL result.

Each entry MUST declare an ID, an approved collector, a purpose, a sensitivity level and `affects_result: false`.

STDS v0.1 permits these purposes only:

- `explain_configuration_source`;
- `show_network_exposure`;
- `explain_authentication_prerequisites`.

Failure to collect supplemental evidence MUST NOT change a valid result to `INCONCLUSIVE`. The engine MUST report supplemental evidence separately from conclusive evidence and MUST apply the declared sensitivity and redaction policy.
