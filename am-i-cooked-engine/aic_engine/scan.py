"""Friendly scan selection and execution."""

import json
import os
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from .assessment import assess_rule
from .rule_validator import load_rule, validate_document


PROFILES = {
    "quick": "Configuration and inventory rules",
    "local": "All rules that can assess local evidence",
    "cve-targeted": "Rules with CVE identifiers",
    "all": "All discovered rules",
}


def rule_roots():
    workspace = Path(__file__).resolve().parents[2]
    return {
        "community": Path(os.environ.get("AIC_COMMUNITY_RULES", workspace / "am-i-cooked-rules/rules")).resolve(),
        "user": Path(os.environ.get("AIC_USER_RULES", workspace / "am-i-cooked-user-rules/rules")).resolve(),
    }


def rule_source(path):
    roots = rule_roots()
    if roots["community"].is_relative_to(roots["user"]) or roots["user"].is_relative_to(roots["community"]):
        raise ValueError("Rule directories must be separate")
    for source, root in roots.items():
        if path.resolve().parent == root:
            return source
    return "user"


def discover_rules(source="community") -> list[Path]:
    paths = []
    seen = set()
    for name, root in rule_roots().items():
        if source not in (name, "all"):
            continue
        for path in sorted(root.glob("*.y*ml")):
            if path.suffix not in {".yaml", ".yml"}:
                continue
            if path.is_symlink() or rule_source(path) != name:
                raise ValueError(f"Invalid rule location: {path}")
            rule_id = load_rule(path)["id"]
            if rule_id in seen:
                raise ValueError(f"Duplicate rule ID: {rule_id}")
            check_namespace(rule_id, name)
            seen.add(rule_id)
            paths.append(path)
    return paths


def check_namespace(rule_id, source):
    if (source == "community") != rule_id.startswith("AIC-"):
        raise ValueError(f"{rule_id}: AIC- is reserved for community rules")


def filter_rules(paths: Iterable[Path], profile: str) -> list[Path]:
    selected = []
    for path in paths:
        rule = load_rule(path)
        category = rule.get("metadata", {}).get("category")
        access = rule.get("prerequisites", {}).get("access")
        identifiers = [
            identifier
            for reference in rule.get("references", [])
            for identifier in reference.get("identifiers", [])
        ]
        if profile == "quick" and category not in {"configuration", "inventory"}:
            continue
        if profile == "local" and access not in {"local", "authenticated_local"}:
            continue
        if profile == "cve-targeted" and not any(identifier.startswith("CVE-") for identifier in identifiers):
            continue
        selected.append(path)
    return selected


def parse_selection(selection: str, paths: list[Path]) -> list[Path]:
    value = selection.strip().lower()
    if value in {"all", "a", "*"}:
        return paths
    chosen: list[Path] = []
    for token in value.replace(",", " ").split():
        if token.isdigit():
            index = int(token) - 1
            if index < 0 or index >= len(paths):
                raise ValueError(f"rule number out of range: {token}")
            path = paths[index]
        else:
            matches = [path for path in paths if path.stem.lower() == token or token in path.stem.lower()]
            if len(matches) != 1:
                raise ValueError(f"rule selection is not unique: {token}")
            path = matches[0]
        if path not in chosen:
            chosen.append(path)
    return chosen


def run_scan(paths: Iterable[Path]) -> list[dict[str, object]]:
    results = []
    for path in paths:
        rule = load_rule(path)
        source = rule_source(path)
        check_namespace(rule["id"], source)
        if source == "user":
            diagnostics = validate_document(rule)
            if diagnostics:
                raise ValueError(f"{path.name}: {diagnostics[0].message}")
        if rule["execution"]["mode"] not in {"local", "authenticated_local"} or rule["execution"]["safety"] != "read_only":
            raise ValueError(f"{rule['id']}: scan requires read-only local execution")
        if rule["lifecycle"]["status"] == "revoked":
            raise ValueError(f"{rule['id']}: rule is revoked")
        result = assess_rule(rule)
        result["rule"].update(source=source, trust="user-unreviewed" if source == "user" else "community-local")
        results.append(result)
    return results


def render_scan(results: list[dict[str, object]]) -> str:
    counts: dict[str, int] = {}
    for result in results:
        state = str(result["state"])
        counts[state] = counts.get(state, 0) + 1
    lines = [f"Assessed {len(results)} rule(s)"]
    lines.append("  " + "  ".join(f"{state}: {count}" for state, count in sorted(counts.items())))
    for result in results:
        line = f"  {result['state']:<15} {result['rule']['id']}"
        if "trust" in result["rule"]:
            line += f" [{result['rule']['trust']}]"
        if result.get("reason"):
            line += f" — {result['reason']}"
        lines.append(line)
    report = summarize(results)
    if report["priorities"]:
        lines.append("Finding priorities: " + ", ".join(f"{k}={v}" for k,v in report["priorities"].items()))
    for item in report["remediation_queue"]:
        lines.append(f"  [{item['priority']}] {item['rule_id']}: {item['action']}")
    return "\n".join(lines)


def summarize(results):
    order = ["urgent", "high", "normal", "investigation", "informational"]
    queue = [{"rule_id": r["rule"]["id"], "priority": r.get("priority") or "investigation",
              "action": r.get("remediation", {}).get("description", ""), "source": r["rule"].get("source")}
             for r in results if r["state"] == "FAIL"]
    queue.sort(key=lambda item: (order.index(item["priority"]) if item["priority"] in order else len(order), item["rule_id"]))
    return {"counts": dict(Counter(r["state"] for r in results)),
            "priorities": dict(Counter(i["priority"] for i in queue)), "remediation_queue": queue}


def compare_reports(previous, current):
    def index(report):
        entries = {}
        for row in report["results"]:
            key = row["rule"]["id"]
            if key in entries:
                raise ValueError(f"Ambiguous historical rule ID: {key}")
            entries[key] = {field: row.get(field) for field in ("state", "priority")}
            entries[key]["revision"] = row["rule"].get("revision")
        return entries
    old, new = index(previous), index(current)
    return [{"rule_id": key, "before": old.get(key), "after": new.get(key)}
            for key in sorted(old.keys() | new.keys()) if old.get(key) != new.get(key)]


def scan_json(results: list[dict[str, object]]) -> str:
    return json.dumps({"results": results, **summarize(results)}, indent=2)


def save_scan_json(results: list[dict[str, object]], output_dir: Path) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    path = output_dir / f"aic-scan-{stamp}.json"
    path.write_text(scan_json(results) + "\n", encoding="utf-8")
    return path
