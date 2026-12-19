"""STDS v0.1 semantic validation.

This module validates relationships that JSON Schema cannot express. Input is a
parsed rule mapping; parsing and schema validation are separate responsibilities.
"""

import re
from dataclasses import dataclass
from typing import Any, Mapping


@dataclass(frozen=True)
class Diagnostic:
    path: str
    message: str


def validate_rule(
    rule: Mapping[str, Any], supported_collectors: set[str] | None = None
) -> list[Diagnostic]:
    """Return all STDS v0.1 semantic violations in deterministic order."""

    diagnostics: list[Diagnostic] = []

    def error(path: str, message: str) -> None:
        diagnostics.append(Diagnostic(path, message))

    execution = rule.get("execution", {})
    execution_collectors = set(execution.get("collectors", []))
    if supported_collectors is not None:
        for index, collector in enumerate(execution.get("collectors", [])):
            if collector not in supported_collectors:
                name = collector.partition("@")[0]
                alternatives = sorted(item for item in supported_collectors if item.partition("@")[0] == name)
                detail = ("registered: " + ", ".join(alternatives)) if alternatives else "unknown collector name"
                error(
                    f"execution.collectors[{index}]",
                    f"collector {collector!r} is not supported by this engine ({detail})",
                )

    assertions = rule.get("assertions", {})
    checks = assertions.get("checks", [])
    check_ids = [check.get("id") for check in checks if isinstance(check, Mapping)]
    check_id_set = set(check_ids)
    if len(check_ids) != len(check_id_set):
        error("assertions.checks", "check IDs must be unique")

    for index, check in enumerate(checks):
        if not isinstance(check, Mapping):
            continue
        operator = check.get("operator")
        if operator and operator not in ("exists", "not_exists") and "expected" not in check:
            error(
                f"assertions.checks[{index}].expected",
                f"check {check.get('id')!r} uses operator {operator!r}, which requires 'expected'",
            )
        collector = check.get("collector")
        if collector not in execution_collectors:
            error(
                f"assertions.checks[{index}].collector",
                f"collector {collector!r} must be declared in execution.collectors",
            )

    required_checks = assertions.get("required_checks", [])
    if len(required_checks) != len(set(required_checks)):
        error("assertions.required_checks", "required check IDs must be unique")
    for index, check_id in enumerate(required_checks):
        if check_id not in check_id_set:
            error(
                f"assertions.required_checks[{index}]",
                f"check ID {check_id!r} must exist in assertions.checks",
            )

    if assertions.get("condition") == "all" and set(required_checks) != check_id_set:
        error(
            "assertions.required_checks",
            "condition 'all' requires every declared check to be listed",
        )

    evidence = rule.get("evidence", {})
    required_facts = evidence.get("required_facts", [])
    if len(required_facts) != len(set(required_facts)):
        error("evidence.required_facts", "required facts must be unique")

    supplemental = rule.get("supplemental_evidence", [])
    supplemental_ids = [
        item.get("id") for item in supplemental if isinstance(item, Mapping)
    ]
    if len(supplemental_ids) != len(set(supplemental_ids)):
        error("supplemental_evidence", "supplemental evidence IDs must be unique")
    for index, item in enumerate(supplemental):
        if not isinstance(item, Mapping):
            continue
        if item.get("affects_result") is not False:
            error(
                f"supplemental_evidence[{index}].affects_result",
                "supplemental evidence must set affects_result to false",
            )

    classification = rule.get("classification", {})
    references = rule.get("references", [])
    identifiers = {
        identifier
        for reference in references
        if isinstance(reference, Mapping)
        for identifier in reference.get("identifiers", [])
    }
    identifier_pattern = re.compile(r"^(CVE-[0-9]{4}-[0-9]{4,}|GHSA-[a-z0-9-]+)$")
    for reference_index, reference in enumerate(references):
        for identifier_index, identifier in enumerate(reference.get("identifiers", [])):
            if not identifier_pattern.fullmatch(identifier):
                error(
                    f"references[{reference_index}].identifiers[{identifier_index}]",
                    "identifier must match CVE-YYYY-NNNN or GHSA-... format",
                )
    if classification.get("type") in {"vulnerable_dependency", "exposure", "verified_exploitable"} and not identifiers:
        error(
            "references.identifiers",
            "vulnerability-related rules must declare at least one CVE or GHSA identifier",
        )
    if classification.get("type") == "verified_exploitable" and classification.get(
        "maximum_confidence"
    ) != "C5":
        error(
            "classification.maximum_confidence",
            "verified_exploitable requires maximum confidence C5",
        )

    lifecycle = rule.get("lifecycle", {})
    if lifecycle.get("status") in {"deprecated", "revoked"} and not lifecycle.get(
        "replacement"
    ):
        error(
            "lifecycle.replacement",
            "deprecated or revoked rules must identify a replacement",
        )

    if lifecycle.get("status") == "active" and lifecycle.get("replacement"):
        error(
            "lifecycle.replacement",
            "active rules must not identify a replacement",
        )

    return diagnostics
