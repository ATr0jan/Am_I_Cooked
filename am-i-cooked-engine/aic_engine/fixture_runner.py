"""Deterministic fixture execution for the first STDS rule slice."""

import json
import re
from pathlib import Path
from typing import Any, Mapping

from packaging.version import Version

from .rule_validator import load_rule
from .debian_apt import DEBIAN_PACKAGES, debian_less_than


def _evaluate_check(check: Mapping[str, Any], evidence: Mapping[str, Any]) -> bool | None:
    fact = check["fact"]
    if fact not in evidence:
        return None
    actual = evidence[fact]
    if actual is None or actual == "unknown":
        return None
    operator = check["operator"]
    if operator == "exists":
        return True
    if operator == "equals":
        return actual == check.get("expected")
    if operator == "version_greater_than_or_equal":
        return Version(actual) >= Version(check["expected"])
    if operator == "version_less_than":
        if check["collector"] in DEBIAN_PACKAGES and fact == DEBIAN_PACKAGES[check["collector"]] + ".version":
            threshold = check["expected"]
            if isinstance(threshold, dict):
                origin = evidence.get(DEBIAN_PACKAGES[check["collector"]] + ".origin")
                threshold = threshold.get(origin)
                if threshold is None:
                    return None
                if origin == "mozilla-apt":
                    release = re.fullmatch(r"(153\.\d+(?:\.\d+)?)esr~build[1-9]\d*", actual)
                    return Version(release[1]) < Version(threshold) if release else None
            return debian_less_than(actual, threshold)
        return Version(actual) < Version(check["expected"])
    raise ValueError(f"fixture runner does not implement operator {operator!r}")


def evaluate_fixture(rule: Mapping[str, Any], fixture: Mapping[str, Any]) -> dict[str, str]:
    evidence = fixture.get("evidence", {})
    for collector in rule["execution"]["collectors"]:
        if collector in {"chrome_inventory@1.0", "firefox_inventory@1.0"}:
            status_fact = collector.split("_")[0] + ".status"
            status = evidence.get(status_fact)
            if status_fact in fixture.get("stale_facts", []):
                status = None
            if status in {"absent", "outside-scope"}:
                return {"result": "NOT_APPLICABLE", "confidence": "C0", "priority": "informational"}
            if status != "vendor":
                return {"result": "INCONCLUSIVE", "confidence": "C0", "priority": "investigation"}
        if collector not in DEBIAN_PACKAGES:
            continue
        scope = {"host.platform": "linux", "host.distribution.id": "debian", "host.distribution.version": "13"}
        if any(evidence.get(k) not in (None, "unknown", v) for k, v in scope.items() if k not in fixture.get("stale_facts", [])):
            return {"result": "NOT_APPLICABLE", "confidence": "C0", "priority": "informational"}
        installed = DEBIAN_PACKAGES[collector] + ".installed"
        if evidence.get(installed) is False and installed not in fixture.get("stale_facts", []):
            return {"result": "NOT_APPLICABLE", "confidence": "C0", "priority": "informational"}
        origin = evidence.get(DEBIAN_PACKAGES[collector] + ".origin")
        supported_origin = origin == "debian-trixie" or (
            collector == "debian_firefox-esr_inventory@1.0" and origin == "mozilla-apt"
            and any(isinstance(check.get("expected"), dict) and origin in check["expected"]
                    for check in rule["assertions"]["checks"]))
        if any(evidence.get(k) != v for k, v in scope.items()) or not supported_origin:
            return {"result": "INCONCLUSIVE", "confidence": "C0", "priority": "investigation"}
    checks = {check["id"]: check for check in rule["assertions"]["checks"]}
    values = {
        check_id: _evaluate_check(checks[check_id], evidence)
        for check_id in rule["assertions"]["required_checks"]
    }
    required_facts = rule["evidence"]["required_facts"]
    stale_facts = set(fixture.get("stale_facts", []))
    if any(fact not in evidence for fact in required_facts) or stale_facts.intersection(required_facts):
        result = "INCONCLUSIVE"
    elif any(
        key.endswith("patch_status") and value == "unknown"
        for key, value in evidence.items()
    ):
        result = "INCONCLUSIVE"
    elif any(value is None for value in values.values()):
        result = "INCONCLUSIVE"
    elif rule["assertions"]["condition"] == "all":
        result = "FAIL" if all(values.values()) else "PASS"
    else:
        result = "FAIL" if any(values.values()) else "PASS"

    active = evidence.get("service.openssh.active")
    if result == "FAIL":
        if "service.openssh.active" in evidence:
            priority = "high" if active is True else "normal"
        else:
            priority = {"critical": "urgent", "high": "high"}.get(
                rule["classification"]["severity"],
                rule["classification"]["severity"],
            )
        confidence = rule["classification"]["maximum_confidence"]
    elif result == "PASS":
        priority = "informational"
        confidence = rule["classification"]["maximum_confidence"]
    else:
        priority = "investigation"
        confidence = "C0"
    return {"result": result, "confidence": confidence, "priority": priority}


def run_fixtures(rule_path: Path, fixture_dir: Path) -> list[str]:
    rule = load_rule(rule_path)
    failures: list[str] = []
    for fixture_path in sorted(fixture_dir.glob("*.json")):
        failures.extend(f"{fixture_path.name}: {error}" for error in check_fixture(rule, fixture_path))
    return failures


def check_fixture(rule, fixture_path):
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    actual = evaluate_fixture(rule, fixture)
    expected = fixture.get("expected", {})
    return [f"{field}: expected {expected.get(field)!r}, got {actual[field]!r}"
            for field in ("result", "confidence", "priority") if actual[field] != expected.get(field)]
