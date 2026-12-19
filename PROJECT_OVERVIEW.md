# Am I Cooked?

## Project overview and engineering charter

**Status:** Initial project baseline | **Document version:** 0.1.0 | **License:** Apache-2.0

**Working standard name:** Security Test Definition Standard (STDS). This charter describes the target architecture and release requirements. The [engine README](am-i-cooked-engine/README.md) documents the current implementation. Numerical performance targets are proposals.

## 1. Executive summary

Am I Cooked? is an open-source, community-driven security assessment framework built around a portable test definition standard. It inventories authorized systems and networks, identifies outdated software and vulnerable dependencies, evaluates effective configurations, and safely validates vulnerable behavior where feasible. Its purpose is to answer whether a system is actually exposed, what evidence supports that conclusion, and what to fix first.

The primary product is the standard and trusted community rule ecosystem; the reference application is one implementation. Rules must evolve independently of the engine, dashboard and intelligence feeds. Success is measured by accuracy, reproducibility, coverage and useful remediation, not the number of alarming findings.

**Flagship feature:** Verified Exploitable Findings — target-specific, safely demonstrated security failures with reproducible evidence. Known exploitation in the wild is a separate threat-intelligence indicator, not proof that a particular target is exploitable or compromised.

## 2. Mission and principles

- Evidence over assumptions; every finding has traceable evidence and explicit limitations.
- No hype: potential impact, confidence, exploitability and remediation priority remain distinct.
- Community ownership with accountable review, reproducible tests and transparent revision history.
- False positives and false negatives are defects; uncertainty is not a confirmed false positive.
- Non-destructive production assessments, authorized scope and least privilege by default.
- Portable declarative rules, deterministic evaluation and backward compatibility.
- User ownership of security data; no telemetry by default.
- Honest coverage: skipped, unsupported, stale and inconclusive assessments are visible.
- A clean report means no findings within tested scope, not a guarantee of security.

## 3. Approved product decisions

| Area | Decision |
|---|---|
| Name | Am I Cooked? |
| Licensing | Apache 2.0 for project code, specification and original community rules; third-party content must have compatible redistribution rights |
| Audience | Individuals, security professionals and businesses |
| Platforms | Linux first, Windows second, macOS later |
| Deployment | Standalone CLI; optional self-hosted server and dashboard |
| Validation | Safe behavioral checks on authorized targets; higher-risk research isolated to controlled labs |
| Governance | Core maintainers initially, transitioning to a community technical committee |
| Updates | Daily automatic update checks, configurable installation, manual updates and offline imports |
| Privacy | No telemetry by default; optional sanitized reports with explicit consent |
| Integrations | Independent core engine; optional third-party adapters |
| Scope | General-purpose standard, phased implementation of test categories |
| Contributor tooling | Local rule testing, regression fixtures and repeatable benchmarking |

## 4. Scope and architecture

The engine discovers assets, collects facts, evaluates applicable rules, correlates evidence and intelligence, deduplicates findings and reports remediation. Collection and evaluation are separate: reusable typed facts can support multiple rules without repeated network requests. Cached facts carry timestamps, provenance and freshness limits. Newly disclosed vulnerabilities may be correlated against existing inventory without rescanning, but stale evidence cannot support current verified status.

```mermaid
flowchart TD
  A[Community rule directory] --> B[CI and independent review]
  B --> C[Signed release bundle]
  C --> D[Verified rule updater]
  D --> E[Reference engine]
  F[Authorized scope and policy] --> E
  G[Local and remote collectors] --> H[Typed evidence store]
  H --> E
  I[Vulnerability intelligence] --> E
  E --> J[Correlation and classification]
  J --> K[CLI and machine-readable reports]
  J --> L[Optional API and dashboard]
```

### Directories in the AIC repository

| Directory | Responsibility |
|---|---|
| am-i-cooked-standard | Normative schema, operator semantics, evidence and result contracts, compatibility rules, conformance fixtures |
| am-i-cooked-rules | Community rules, validation fixtures, documentation, release manifests, quality records |
| am-i-cooked-engine | CLI, collectors, policy, evaluator, updater, storage, reporting, contributor SDK and optional adapters |
| am-i-cooked-user-rules/rules | Git-ignored local user-authored and user-installed rules |

Private rule repositories are supported without publishing organization-specific details. Public and private namespaces must prevent ID collisions. The same trust and execution policies apply to private rules.

### Test categories

| Category | Coverage | Phase |
|---|---|---|
| Host inventory | OS, packages, firmware where available, running services, patch status | MVP Linux |
| Configuration | Effective settings, default configurations, permissions, authentication, firewall and encryption policies | MVP Linux subset |
| Dependencies | Language packages, lockfiles, SBOMs, vulnerable libraries | MVP basic package matching; expand later |
| Network | Authorized asset discovery, service identification, exposure and authenticated inspection | Post-MVP |
| CVE validation | Vendor-aware version and patch matching, prerequisites, safe behavioral evidence | MVP evidence matching; behavioral validation post-MVP |
| Hardening/compliance | Benchmark-based checks and policy profiles | Incremental |
| Containers/cloud/IoT | Images, Kubernetes, cloud configuration, embedded systems, AD and application security | Future |

Outdated software is a maintenance observation unless evidence supports a specific security issue. Default settings are not inherently vulnerable. No credential guessing, destructive payloads, persistence or arbitrary community code in production rules.

## 5. STDS: the test definition standard

STDS is the normative contract between rule authors and conforming engines. Start with v0.1.0, stabilize v1.0.0 after conformance testing. Use YAML as the human authoring format and a published JSON Schema for structural validation, plus semantic validation for cross-field constraints. Reject duplicate keys, unsafe YAML tags, unknown operators, unbounded inputs and unsupported required capabilities.

### Required rule sections

| Section | Contract |
|---|---|
| Identity | Stable namespaced ID, schema version, immutable revision |
| Metadata | Name, description, category, authors, license, maturity |
| References | CVE/advisory identifiers, source URLs and dates where applicable |
| Applicability | Product, platform, version constraints and required capabilities |
| Prerequisites | Access, privileges, services and environmental conditions |
| Execution | Approved collector IDs and versions, mode, timeout, resource budget |
| Assertions | Typed predicates, explicit all/any logic and missing-value semantics |
| Evidence | Required facts, source, timestamps, redaction and freshness |
| Classification | Source severity, evidence requirements, confidence ceiling and limitations |
| Safety | Permissions, permitted side effects, policy requirements |
| Remediation | Corrective guidance, references and retest criteria |
| Validation | Positive, negative, inconclusive and regression fixtures |
| Lifecycle | Revision, review, deprecation and replacement metadata |

Reviewer identities and approval attestations should be recorded in trusted release metadata rather than accepted as self-asserted rule fields.

### Executable example

The [SSH configuration rule](am-i-cooked-rules/rules/AIC-CONFIG-SSH-0001.yaml) shows the current schema, both required checks, limits on the conclusion, and the [fixtures used by the pack check](am-i-cooked-rules/fixtures/ssh).

### Evaluation and compatibility

- Define typed equality, membership, bounded pattern matching, existence, boolean composition and ecosystem-specific version comparisons. Never use lexical comparison for package versions.
- Use three-valued logic for true, false and unknown; missing facts never silently become false. Applicability and policy checks precede evaluation.
- Use vendor patch metadata and distribution-aware package versions to account for backports.
- Keep evaluation deterministic for identical rule revision, evidence, policy and intelligence snapshot.
- Version schema and collector interfaces independently using semantic versioning. Unsupported required features produce explicit unsupported/skipped results, not silent passes.
- Publish reference fixtures and an engine conformance suite. Breaking changes require migration guidance and a documented support window.
- Rule revisions are immutable; corrections create new revisions. Preserve historical findings and exact rule hashes.

## 6. Evidence, classification and reporting

### Result states

| State | Meaning |
|---|---|
| PASS | Tested security condition satisfied within the evaluated scope |
| FAIL | Evidence supports the defined insecure condition |
| INCONCLUSIVE | Missing, conflicting or stale evidence prevents a conclusion |
| NOT_APPLICABLE | Rule does not apply |
| ERROR | Execution failed |
| SKIPPED | Policy, permissions or unsupported capability prevented execution |

Finding lifecycle is separate: open, under review, remediated, accepted risk, suppressed, confirmed false positive, or reopened. Suppressions require reason, scope, owner and optional expiry; they do not erase evidence.

### Severity: potential impact

Retain vendor severity and CVSS version/vector where available. Critical, high, medium, low and informational describe impact, not certainty. Project-assigned severity for configuration findings must have documented rationale. Environmental priority is separate from source severity.

### Confidence: strength of target evidence

| Level | Meaning |
|---|---|
| C0 | Unknown or insufficient evidence |
| C1 | Suspected from indirect indicators |
| C2 | Probable affected version or equivalent inventory evidence |
| C3 | High confidence: relevant patch or configuration condition verified |
| C4 | Confirmed vulnerable condition with documented required evidence and prerequisites |
| C5 | Vulnerable behavior safely demonstrated on the target |

The engine derives confidence from evidence, freshness, contradictions and rule limits. Authors cannot simply declare C5. Levels are ordinal evidence classes, not calibrated probabilities. Rules may not support every level. A known false positive is excluded from actionable counts, not merely downgraded.

### Exploitability: separate dimensions

Earlier discussions proposed E0–E5. Preserve these as display labels, not a single monotonic scale: public PoC and in-the-wild exploitation do not establish target-specific exploitability.

| Label | Meaning |
|---|---|
| E0 | Unknown |
| E1 | Theoretical exploitability documented |
| E2 | Public proof of concept documented |
| E3 | Exploitation in the wild documented |
| E4 | Target-specific prerequisites verified |
| E5 | Target-specific exploitability safely validated |

Store external threat status (PoC availability, KEV, EPSS and source dates) independently from target validation (unknown, conditional, prerequisites verified, behavior validated). Multiple labels can coexist. Actual compromise is a separate incident-response question and is never inferred from vulnerability status.

### Crown jewel: Verified Exploitable Findings

Admission requires a reviewed rule capable of safe behavioral validation, authorized execution, fresh target-specific evidence, a reproducible security assertion and documented limitations. Merely detecting a version, default configuration or KEV listing is insufficient. No requirement to execute harmful exploits to earn this classification. If safe validation cannot establish the claimed behavior, report the strongest supported lower classification. Higher-risk research remains isolated to labs and does not automatically promote production findings.

### Priority and presentation

Use explainable policy based on impact, confidence, target exposure, threat intelligence, asset criticality and verified mitigations. Avoid an opaque universal 0–100 score. Verified findings receive prominent placement, while critical high-confidence issues and known exploited vulnerabilities remain urgent even without behavioral validation. Low-confidence findings appear in an investigation queue, not as confirmed emergencies.

Every report includes asset identity, rule ID/revision/hash, engine version, evidence timestamps, source severity, confidence, threat status, target validation, priority rationale, remediation, references, limitations and retest instructions. Deduplicate by asset, affected component and underlying issue while retaining contributing evidence. Show assessed, skipped, errored, unsupported and inconclusive counts, plus inventory freshness and scope. Export JSON in MVP; SARIF and human-readable HTML/PDF later. Support historical comparison and targeted retesting.

## 7. Vulnerability intelligence

Integrate CVE.org, NVD, CISA KEV, OSV, GitHub Advisory Database, FIRST EPSS and vendor advisories. Public research references may inform rule review but are not automatically executed or downloaded as executable content. Respect source licenses, rate limits and freshness. Preserve source provenance, reconcile conflicting records explicitly and prefer authoritative vendor patch information for product-specific determinations.

Pipeline: ingest advisory → normalize affected products and prerequisites → draft candidate rule → validate against vulnerable, patched and incomplete-evidence fixtures → independent review → signed publication. AI may assist drafting, but never auto-approve or publish. Some CVEs cannot be reliably tested; disclose coverage gaps rather than invent detection logic.

## 8. Community governance and contribution workflow

Anyone may propose a rule through a fork and pull request. Protect main branches, require CI, CODEOWNERS review and independent approval; no self-approval or unreviewed direct pushes. Higher-risk validation rules require at least two independent reviewers with technical and safety expertise. Core maintainers initially own releases, security response and specification changes; transition to a technical committee through a published charter, conflict-of-interest policy and transparent RFC process.

Contributions include rule definition, authoritative references, limitations, fixtures, expected results, benchmark output and remediation. CI checks schema, semantics, safety, duplicate IDs, licensing, secret scanning, regression behavior and performance budgets. Reviewers verify accuracy, severity rationale and evidence claims. Maintain a code of conduct, CONTRIBUTING.md, SECURITY.md, vulnerability disclosure channel and contributor attribution. Use Apache-2.0 licensing with a proposed Developer Certificate of Origin sign-off; confirm governance details before public launch.

Rule maturity: draft → experimental → reviewed → stable; deprecated rules have replacements where possible; revoked rules are blocked. Stable is the default channel; preview is opt-in; development is for controlled contributor environments. Emergency revocation must be available independently of ordinary release cadence.

## 9. Trusted rule distribution

Approved merges produce immutable, signed bundles rather than executable Git pulls. Manifest includes release ID, schema compatibility, rule IDs/revisions, hashes, release timestamp, channel and revocations. The updater checks daily by default, supports manual checks, configurable installation and offline imports. Verify trust roots, signatures, hashes, compatibility and freshness before staging; activate atomically and preserve last-known-good bundles. Support rollback without re-enabling revoked rules or accepting unauthorized downgrade attacks. Failed updates leave the current trusted rules active and visibly report the error.

Use established signed-update metadata mechanisms (for example TUF) rather than inventing cryptography. Document key rotation, compromise response, expiry, offline freshness policy and recovery. No unsigned community bundle execution in normal operation. Private trust roots are explicit and separately managed.

## 10. Rule development, testing and benchmarking

Contributor tooling is a first-class deliverable, not an afterthought. Provide a local CLI/SDK that validates, evaluates and benchmarks rules without requiring the full dashboard or access to production targets.

Available commands (see the [workbench guide](am-i-cooked-engine/docs/rule-workbench.md) for runnable examples):

~~~text
aic rule validate RULE
aic rule test RULE --fixtures FIXTURE_DIR
aic rule check-pack
aic compare PREVIOUS_SCAN.json CURRENT_SCAN.json
~~~

Benchmarking, candidate revision comparison and a dedicated STDS conformance command are planned.

### Validation harness

- Fixture-driven tests with labeled positive, negative, patched, not-applicable, incomplete, stale, conflicting and malformed evidence cases.
- Regression fixtures for every confirmed accuracy defect; cover vendor backports and configuration precedence when relevant.
- Mock collectors for deterministic replay; no live target access required for routine CI.
- Controlled, isolated vulnerable and patched environments for integration validation, with synthetic data, restricted egress and explicit cleanup. Higher-risk research is separate from production rule execution.
- Test engine compatibility, resource limits, timeout behavior, redaction and scope enforcement.
- Record fixture provenance, environment, engine version, rule revision, expected result and actual result. Independent ground truth must not be derived solely from the rule being tested.

### Accuracy metrics

| Metric | Formula / meaning |
|---|---|
| Precision | TP / (TP + FP) |
| Recall | TP / (TP + FN) |
| False-positive rate | FP / (FP + TN) |
| False-negative rate | FN / (FN + TP) |
| Inconclusive rate | Inconclusive / applicable attempts |
| Execution error rate | Errors / attempted executions |
| Coverage | Supported environments, labeled cases and untested conditions |

Report denominators, sample sizes and environment coverage. Undefined metrics are N/A. Do not silently discard inconclusive results; report them separately and show coverage alongside accuracy. Small fixture sets cannot establish real-world accuracy. Distinguish synthetic benchmarks from independently verified field outcomes.

### Performance benchmarking

Measure cold/warm runtime, median and p95 latency, peak memory, CPU time, collector calls, bytes transferred, timeouts and concurrency effects where relevant. Record hardware, OS, runtime, dataset, cache state, repetitions and engine version. Compare candidate revisions against a pinned baseline on equivalent environments; emit machine-readable and human-readable results. Separate collector cost from evaluator cost. Use configurable category-specific budgets and flag regressions for review; avoid universal timing thresholds before collecting baseline measurements.

MVP release gates: all required labeled fixtures pass; no known safety-policy violation; no unexpected errors; no unexplained regression in existing fixtures; benchmark results present and within approved budgets or documented reviewer exception. Later add environment matrices, statistically meaningful field validation and public per-revision quality records.

### Feedback loop

Allow users to mark suspected false positives and submit sanitized evidence after preview and explicit consent. Maintainers triage, reproduce, correct or revoke the rule, add regression fixtures and publish a new revision. Confirmed false positives are excluded from actionable findings. Track false negatives equally. No automatic upload of IPs, hostnames, credentials or raw configuration. Public quality records show review history, validated environments, metrics, sample sizes and open accuracy reports.

## 11. Security and privacy architecture

Treat community rules, feeds and imported evidence as untrusted input. Declarative rules use allowlisted typed collectors and bounded operators only; no arbitrary shell commands, unrestricted Python, dynamic imports or arbitrary network destinations. Complex functionality belongs in separately reviewed, versioned engine components. Optional third-party adapters are isolated and subject to the same scope policy.

Enforce explicit authorized targets, local/remote permission boundaries, least privilege, rate limits, timeouts, concurrency and resource limits. Validate resolved destinations and redirects against scope. Separate production-safe checks from lab research; deny unsafe operations by default. Audit execution, policy decisions, updates and approvals. Protect credentials using OS key stores or a secret manager; never embed secrets in rules or logs. Redact sensitive evidence, restrict local storage access, provide retention/deletion controls and encrypt sensitive data where appropriate. No telemetry by default; optional reports are consent-based. Support offline assessments and private rule sources. Dashboard/API later require authentication, RBAC, secure transport and audit trails.

## 12. Application experience and technology

| Component | Proposed technology |
|---|---|
| Engine | Python, Pydantic, safe YAML parser and JSON Schema |
| CLI | Typer / Rich |
| Storage | SQLite initially; PostgreSQL for optional server |
| API/dashboard | FastAPI / React, post-MVP |
| Collectors | Native Linux package and configuration interfaces; optional osquery, SSH, PowerShell/WinRM later |
| Optional adapters | Nmap, Nuclei, Trivy, OSV-Scanner; consider Lynis, OpenSCAP, OpenVAS and Wazuh interoperability |
| CI | GitHub Actions with restricted permissions and isolated test jobs |
| Deployment | Native CLI and optional Docker packaging |

Existing tools are references and optional integrations, not mandatory core dependencies. Preserve external tool provenance and do not automatically equate their results with verified findings.

Scan profiles: Quick (obvious issues), Local (inventory/configuration), Network (authorized discovery), Deep (authenticated assessment), Compliance (benchmark policy), CVE Targeted (selected rules), Continuous (scheduled reassessment). MVP implements Local and CVE Targeted for supported local evidence; other profiles follow as capabilities mature. Dashboard prioritizes verified findings, urgent confirmed issues, investigation queue, maintenance and coverage gaps. Show rule update status, release history and remediation retests.

## 13. Roadmap and acceptance criteria

| Milestone | Deliverable | Acceptance criteria |
|---|---|---|
| M0: Standard | STDS v0.1, schema, semantics, result/evidence contracts | Published specification and deterministic conformance fixtures |
| M1: Contributor SDK | Lint, fixture runner, benchmark and comparison tools | Positive/negative/unknown cases, regression gates and reproducible benchmark reports |
| M2: Community rule governance | Governance, PR templates, protected branches, CI | Invalid or unsafe rules rejected; approvals traceable |
| M3: Reference engine | Linux CLI, local inventory, configuration checks, package/advisory matching, SQLite/JSON | End-to-end authorized local assessment; correct handling of missing facts and vendor backports |
| M4: Distribution | Signed bundles, daily checks, manual/offline updates, rollback/revocation | Tampered/incompatible bundles rejected; atomic update and recovery tested |
| M5: MVP release | Integrated M0–M4, documentation and initial reviewed rule pack | Conformance, safety, accuracy and update tests pass; explicit coverage report; no unsupported verified-exploitability claims |
| M6: Expanded validation | Authorized network and authenticated remote collectors; safe behavioral checks | Reviewed target-specific evidence and flagship classification gates verified |
| M7: Platform expansion | Windows, then macOS; optional adapters | Platform-specific conformance and regression matrices |
| M8: Server and ecosystem | API/dashboard, scheduling, private rule management, historical tracking, broader cloud/container/IoT coverage | Access controls, auditability, retention and integration tests |

MVP deliberately prioritizes the standard, contributor tooling and trusted distribution. The flagship behavioral-validation capability is a post-MVP milestone, not a claim that the initial release can prove exploitability for every CVE. Basic threat-intelligence matching and confidence-aware findings are MVP. Advanced analytics, enterprise agents, SARIF, public field-quality dashboards and broad compliance packs are future work.

## 14. Definition of done and project success

A rule is ready for stable publication when it conforms to the standard, has independent review, reproducible fixtures, documented limitations and remediation, passes safety and regression gates, and is distributed through a trusted release. A release is ready when the engine passes conformance, scope enforcement, redaction, update integrity and recovery tests, and documentation explains supported and unsupported capabilities.

Track precision, recall, inconclusive rates, time from advisory to reviewed rule, remediation retest outcomes, coverage, contributor review latency and benchmark regressions. Establish numerical targets after collecting representative baselines; do not advertise unsupported accuracy percentages or guaranteed coverage.

## 15. Open implementation decisions

The approved product direction is settled. Remaining engineering choices include namespace governance, schema evolution, collector capability catalog, signing infrastructure and trust-root ownership, compatibility support windows, category-specific performance budgets, initial rule pack and committee transition criteria. The proposed DCO and STDS working name require maintainer confirmation. No external repositories, live scanners or test environments have been created by this document.

## 16. Project manifesto

Our goal is not to report the most vulnerabilities. Our goal is to report the vulnerabilities that matter, explain why they matter, and provide the evidence to support the conclusion. We welcome community contributions while holding every rule to the same standards of safety, accuracy, transparency and reproducibility. We treat uncertainty honestly and correct mistakes openly. Am I Cooked? should earn trust by making security findings actionable rather than alarming.
