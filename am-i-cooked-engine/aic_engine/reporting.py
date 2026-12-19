"""Machine-readable rule reporting."""

from typing import Any, Mapping


def build_rule_report(rule: Mapping[str, Any]) -> dict[str, Any]:
    identifiers = [
        identifier
        for reference in rule.get("references", [])
        for identifier in reference.get("identifiers", [])
    ]
    return {
        "rule": {
            "id": rule.get("id"),
            "revision": rule.get("revision"),
            "schema_version": rule.get("schema_version"),
        },
        "classification": rule.get("classification", {}),
        "identifiers": sorted(set(identifiers)),
        "references": rule.get("references", []),
        "limitations": rule.get("limitations", []),
        "remediation": rule.get("remediation", {}),
        "lifecycle": rule.get("lifecycle", {}),
    }
