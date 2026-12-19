# Implementation plan

## Decisions locked

- Develop the standard, community rules and engine in separate directories of one Git repository.
- Keep user-authored and user-installed rules in a Git-ignored local directory with their own namespace, trust policy and reporting labels.
- Define portable fact names and rule contracts first.
- Use Debian as the first implementation and fixture environment while keeping the standard distribution-neutral.
- Do not claim verified exploitability until the later behavioral-validation milestone.

## Phase 0 — STDS v0.1

Deliverables:

1. Normative terminology and conformance language.
2. Rule JSON Schema and duplicate-key-safe YAML loading requirements.
3. Typed fact, evidence, result and finding contracts.
4. Applicability, capability, policy and safety semantics.
5. Typed operators and three-valued logic.
6. Versioning, immutable revisions and compatibility rules.
7. Conformance fixtures for valid, invalid, unsupported, missing, stale and conflicting evidence.
8. Exact rule-authoring specification.
9. Beginner-first Rule Workbench design and command contract.

Exit criteria:

- A rule can be validated without engine-specific interpretation.
- Every required field has one defined meaning, type, allowed values and failure behavior.
- Every example is executable against a fixture and has one expected result.
- Ambiguous language has been removed or replaced with enumerated alternatives.

## Phase 1 — Rule-authoring SDK

Build linting, fixture execution, conformance and benchmark commands. The SDK must validate rules independently of live targets and must report the exact path, rule and constraint for each failure.

The engine will also provide a guided Rule Workbench. Beginner mode is the default; developer and expert modes expose progressively more implementation detail without changing validation or safety behavior.

## Phase 2 — Initial approved rule pack

Start with a small Linux configuration and inventory pack. Use portable fact names; declare Debian applicability only where behavior is genuinely Debian-specific. Store all fixtures and limitations with the rule revision.

Initial worked examples:

1. SSH configuration: direct root login and password authentication enabled.
2. Python `cryptography`: CVE-2026-69249 package/version detection, including provenance and vendor-backport handling.
3. Oracle24Shell: CVE-2026-127507 product/version and exposure correlation, with behavioral validation restricted to controlled labs.

The `cryptography` rule MUST distinguish an affected package version from demonstrated vulnerable certificate-chain behavior. The Oracle24Shell rule MUST distinguish affected software, reachable exposure, threat intelligence and target-specific behavioral validation.

## Phase 3 — Reference engine

Implement local Linux collection, Debian-backed fact adapters, SQLite evidence storage, deterministic evaluation and JSON reporting. Keep approved and user rule sources separate in configuration, execution policy and output.

## Phase 4 — Trusted distribution

Add signed approved-rule bundles, compatibility checks, offline import, atomic activation, rollback and revocation. User rules remain independently installed and visibly untrusted unless separately approved by policy.

## Phase 5 — MVP release

Integrate the standard, SDK, initial rules, engine and distribution. Publish coverage, unsupported capabilities, inconclusive counts, benchmark results and known limitations.

## Rule-authoring documentation quality gate

The authoring guide must include, for every field and operator:

- exact syntax and data type;
- whether it is required, optional or conditionally required;
- allowed values and validation constraints;
- evaluation semantics, including missing and conflicting values;
- a valid example;
- an invalid example and the required diagnostic;
- the resulting state for true, false, unknown, unsupported and policy-blocked cases.

Normative text uses MUST, MUST NOT, MAY and defined terms only. It must not use undefined subjective terms such as “appropriate”, “secure”, “reasonable”, “if needed” or “where possible”. Each rule template must be copyable, complete and testable without guessing.
