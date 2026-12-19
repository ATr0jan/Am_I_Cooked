# Writing an STDS v0.1 rule

This is a prescriptive procedure. Follow every step in order.

## Procedure

1. Choose a permanent namespaced `id`. Do not reuse an ID for another condition.
2. Set `schema_version` to `0.1.0`.
3. Set `revision` to `1` for a new rule. Increase the revision for every correction or behavior change.
4. Write one security condition in `metadata.description`. Do not combine unrelated conditions.
5. Declare the exact platforms, products, versions and capabilities in `applicability`.
6. Declare required access, privileges, services and environmental conditions in `prerequisites`.
7. Select only allowlisted collectors. Set a finite timeout and resource budget in `execution`.
8. Define named checks. Each check MUST identify one collector, one fact path and one supported operator. Supply `expected` as specified in the [operator reference](#operator-reference).
9. Set `assertions.condition` to `all` or `any` and list the exact check IDs in `required_checks`.
10. List every fact required to distinguish PASS, FAIL and INCONCLUSIVE in `evidence.required_facts`.
11. Declare severity, severity source, maximum confidence and missing-evidence behavior.
12. State every material limitation. A limitation MUST describe a conclusion the rule does not establish.
13. Provide remediation and a retest procedure.
14. Provide positive, negative, inconclusive and regression fixtures as applicable.
15. Set `metadata.maturity` to `draft` for a new, unreviewed rule. Set `lifecycle.status` to `active` for a current rule. The other lifecycle values are `deprecated` and `revoked`.
16. Run schema validation, semantic validation and all fixtures before submission.

## Operator reference

Each required check tests for an insecure condition. The following table covers the four operators implemented by the AIC v0.1 reference engine.

| Operator | What to write in `expected` | Example fact | Check result |
|---|---|---|---|
| `exists` | Omit the field. | `false` | True. A known value counts as present, including zero and the empty string. |
| `equals` | A value of the same type as the fact. Use quotes for strings that YAML could read as booleans or numbers. | `"yes"` | True for `expected: "yes"`. False for `expected: "no"`. String matching is case-sensitive. |
| `version_less_than` | A quoted version string. See the ESR exception below. | `"2.10"` | True for `expected: "2.11"`. False for `expected: "2.10"`. |
| `version_greater_than_or_equal` | A quoted PEP 440 version string. | `"2.10"` | True for `expected: "2.10"`. False for `expected: "2.11"`. |

A missing fact, JSON `null`, or the literal string `"unknown"` yields an unknown check result for all four operators, including `exists`.

Run `aic rule validate RULE.yaml` to check field requirements before running fixtures. Only `exists` and `not_exists` can omit `expected`. For a missing comparison value, the diagnostic names both the check and the operator, for example `assertions.checks[0].expected: check 'root_login' uses operator 'equals', which requires 'expected'`.

**Version ordering.** Both version operators use PEP 440 ordering for Python package versions. For `version_less_than`, the APT, shadow, Chromium and Firefox ESR Debian collectors use Debian version ordering on their respective package `.version` facts. Include the complete epoch and revision supplied by the advisory. Use only version strings that the selected comparator can parse.

Write `expected: "2.10"` to preserve the trailing zero. YAML parses `expected: 2.10` as a number. Validation reports the check ID, operator and field path for that error, including the repository key when a threshold inside an origin mapping has the wrong type.

Validation also parses each string threshold with the comparator used by that check. For example, a Python package check rejects `"42..0"` as an invalid PEP 440 version. A Debian package check rejects `"3.0.4-"` because the revision after the final hyphen is empty.

**Firefox ESR exception.** The ESR check accepts an `expected` mapping keyed by package origin. The `debian-trixie` entry contains the full Debian fix version. The `mozilla-apt` entry contains the numeric upstream fix version. For Mozilla, the evaluator extracts the release from `153.<minor>[.<patch>]esr~build<number>` and compares it to the upstream threshold. The build number must be a positive integer with no leading zero. An unsupported origin, missing threshold, or unrecognized Mozilla build yields `INCONCLUSIVE`. See the [complete ESR rule](../../am-i-cooked-rules/rules/AIC-DEPENDENCY-ESR-0001.yaml).

**Combining checks.** Once applicability and evidence requirements are satisfied, `all` gives `FAIL` when every required check is true. `any` gives `FAIL` when at least one required check is true. Either condition gives `PASS` when its combined insecure condition is false. If any required check is unknown, or any required fact is missing or stale, the evaluator returns `INCONCLUSIVE` before combining the checks.

**Unsupported operators.** The schema also names `not_equals`, `not_exists`, `in`, `not_in`, `version_less_than_or_equal`, `version_greater_than`, and `matches_bounded`. Community rules targeting this engine MUST use one of the four implemented operators. Run `aic rule validate RULE.yaml` while editing a rule. The pack check uses the same diagnostics. For example, setting the first SSH check to `operator: not_equals` produces the following diagnostic.

```text
assertions.checks[0].operator: check 'root_login' uses unsupported operator 'not_equals'
```

## Prohibited rule behavior

A rule MUST NOT contain shell commands, embedded executable code, dynamic imports, unrestricted network destinations, credential guessing, destructive actions, persistence or arbitrary payloads.

## Required authoring decisions

The author MUST explicitly decide and encode:

- what makes the rule applicable;
- what evidence is required;
- what result is produced when evidence is missing, stale or conflicting;
- which security condition is represented by PASS and FAIL;
- what the rule does not establish;
- how a user retests remediation.

If a decision cannot be encoded with the STDS fields and allowlisted operators, the rule MUST NOT be submitted as STDS v0.1.
