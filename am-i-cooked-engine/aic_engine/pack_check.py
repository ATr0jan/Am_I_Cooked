"""Validate every community rule and execute its declared and regression fixtures."""

import yaml

from .fixture_runner import check_fixture
from .rule_validator import load_rule, validate_document
from .scan import check_namespace, rule_roots, rule_source


def check_pack():
    root = rule_roots()["community"]
    fixture_root = root.parent / "fixtures"
    seen = set()
    results = []
    for path in sorted(root.glob("*.y*ml")):
        if path.suffix not in {".yml", ".yaml"}:
            continue
        errors = []
        row = {"file": path.name, "rule": path.stem, "fixtures_run": 0, "errors": errors}
        results.append(row)
        try:
            if path.is_symlink() or rule_source(path) != "community":
                raise ValueError("invalid community rule location")
            rule = load_rule(path)
            if isinstance(rule.get("id"), str):
                row["rule"] = rule["id"]
                check_namespace(rule["id"], "community")
                if rule["id"] in seen:
                    errors.append("duplicate rule ID")
                seen.add(rule["id"])
            errors.extend(f"{d.path}: {d.message}" for d in validate_document(rule))
            if errors:
                continue
            directories = set()
            for kind, relative in rule["validation"]["fixtures"].items():
                fixture = (root.parent / relative).resolve()
                if not fixture.is_relative_to(fixture_root) or fixture.suffix != ".json":
                    errors.append(f"validation.fixtures.{kind}: expected a JSON file inside {fixture_root}")
                    continue
                directories.add(fixture.parent)
                if not fixture.is_file():
                    errors.append(f"validation.fixtures.{kind}: missing {relative}")
            for directory in sorted(directories):
                for fixture in sorted(directory.glob("*.json")):
                    if fixture.is_symlink():
                        errors.append(f"{fixture.name}: fixture is a symbolic link")
                        continue
                    row["fixtures_run"] += 1
                    try:
                        issues = check_fixture(rule, fixture)
                    except (ValueError, OSError, KeyError, TypeError, AttributeError) as exc:
                        issues = [str(exc)]
                    errors.extend(f"{fixture.relative_to(root.parent)}: {issue}" for issue in issues)
        except (ValueError, OSError, KeyError, TypeError, yaml.YAMLError) as exc:
            errors.append(str(exc))
    return {"status": "pass" if results and all(not r["errors"] for r in results) else "fail",
            "rules": results, "fixtures_run": sum(r["fixtures_run"] for r in results),
            "errors": [] if results else [f"No community rules found in {root}"]}
