"""Local assessment orchestration for the first Linux slice."""

from datetime import datetime, timezone
import subprocess
from pathlib import Path
from typing import Callable, Mapping

from .collector_registry import Collector, default_collectors
from .collectors import CollectorUnsupported, local_listeners
from .fixture_runner import evaluate_fixture
from .rule_validator import load_rule


def assess_rule(
    rule: Mapping[str, object],
    collectors: Mapping[str, Collector] | None = None,
    now: Callable[[], datetime] | None = None,
) -> dict[str, object]:
    collector_map = default_collectors(rule) if collectors is None else collectors
    timestamp = (now or (lambda: datetime.now(timezone.utc)))().isoformat()
    facts: dict[str, object] = {}
    provenance: dict[str, dict[str, str]] = {}
    failures: list[dict[str, str]] = []

    for collector_id in rule["execution"]["collectors"]:
        collector = collector_map.get(collector_id)
        if collector is None:
            return _base_result(rule, "SKIPPED", timestamp, reason=f"unsupported collector: {collector_id}")
        try:
            collection = collector()
        except CollectorUnsupported as error:
            return _base_result(rule, "SKIPPED", timestamp, reason=str(error))
        except Exception as error:  # collector boundary: classify execution failure.
            failures.append({"collector": collector_id, "error": str(error)})
            continue
        facts.update(collection.facts)
        for fact in collection.facts:
            provenance[fact] = {
                "collector": collection.collector,
                "source": collection.source,
                "collected_at": timestamp,
            }

    if failures:
        return _base_result(rule, "ERROR", timestamp, errors=failures, evidence=facts, provenance=provenance)

    evaluated = evaluate_fixture(rule, {"evidence": facts})
    result = _base_result(
        rule,
        evaluated["result"],
        timestamp,
        evidence=facts,
        reason=facts.get("firefox.detail") or facts.get("chrome.detail"),
        provenance=provenance,
        confidence=evaluated["confidence"],
        priority=evaluated["priority"],
    )
    if evaluated["result"] == "INCONCLUSIVE" and "debian_firefox-esr_inventory@1.0" in rule["execution"]["collectors"]:
        if facts.get("firefox-esr.origin", "unknown") == "unknown":
            result["reason"] = "APT could not confirm a single supported repository for the installed Firefox ESR version."
        else:
            result["reason"] = "Insufficient version or release evidence for this Firefox ESR package."
    if collectors is None:
        listeners = {"ssh_listening_sockets@1.0": "sshd", "oracle_listener_exposure@1.0": "tnslsnr"}
        for entry in rule.get("supplemental_evidence", []):
            process = listeners.get(entry["collector"])
            if process:
                try:
                    ports = facts.get("ssh.ports", ()) if process == "sshd" else ()
                    context = local_listeners(process, ports=ports)
                except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
                    context = {"status": "unavailable", "reason": str(error)}
                result.setdefault("supplemental_evidence", {})[entry["id"]] = context
    return result


def _base_result(
    rule: Mapping[str, object],
    state: str,
    timestamp: str,
    reason: str | None = None,
    errors: list[dict[str, str]] | None = None,
    evidence: Mapping[str, object] | None = None,
    provenance: Mapping[str, Mapping[str, str]] | None = None,
    confidence: str | None = None,
    priority: str | None = None,
) -> dict[str, object]:
    references = rule.get("references", [])
    identifiers = sorted(
        {
            identifier
            for reference in references
            for identifier in reference.get("identifiers", [])
        }
    )
    result: dict[str, object] = {
        "asset": {"scope": "local"},
        "rule": {
            "id": rule["id"],
            "revision": rule["revision"],
            "schema_version": rule["schema_version"],
        },
        "state": state,
        "identifiers": identifiers,
        "classification": rule.get("classification", {}),
        "confidence": confidence,
        "priority": priority,
        "evidence": evidence or {},
        "provenance": provenance or {},
        "observed_at": timestamp,
        "limitations": rule.get("limitations", []),
        "remediation": rule.get("remediation", {}),
    }
    if reason:
        result["reason"] = reason
    if errors:
        result["errors"] = errors
    return result


def assess_file(path: Path) -> dict[str, object]:
    return assess_rule(load_rule(path))
