"""Safe loading and validation entry point for STDS rules."""

import json
import os
from pathlib import Path
from typing import Any

import yaml
from packaging.version import Version

from .semantic_validator import Diagnostic, validate_rule
from .collector_registry import default_collectors
from .debian_apt import DEBIAN_PACKAGES, version_key


SUPPORTED_OPERATORS = {"exists", "equals", "version_less_than", "version_greater_than_or_equal"}

# Equality is polymorphic. Only enforce a fact type when its collector defines one.
EQUALITY_FACT_TYPES = {
    ("ssh_effective_config@1.0", "ssh.permitrootlogin"): str,
    ("ssh_effective_config@1.0", "ssh.passwordauthentication"): str,
    ("service_status@1.0", "service.openssh.active"): bool,
    ("oracle_patch_inventory@1.0", "oracle.cve.2026_127507.affected"): bool,
}


def _version_diagnostics(value, path, label, debian):
    if not isinstance(value, str):
        return [Diagnostic(path, f"{label}, which requires a version string. Quote the version in YAML.")]
    try:
        if debian:
            version_key(value)
        else:
            Version(value)
    except ValueError:
        syntax = "Debian package" if debian else "PEP 440"
        return [Diagnostic(path, f"{label} with invalid {syntax} version {value!r}.")]
    return []


def expected_type_diagnostics(check, index):
    operator = check.get("operator")
    value = check["expected"]
    path = f"assertions.checks[{index}].expected"
    label = f"check {check.get('id')!r} uses operator {operator!r}"
    if operator in ("version_less_than", "version_greater_than_or_equal"):
        collector = check.get("collector")
        package = DEBIAN_PACKAGES.get(collector) if isinstance(collector, str) else None
        debian = operator == "version_less_than" and package is not None and check.get("fact") == package + ".version"
        if debian and isinstance(value, dict):
            issues = []
            for origin, version in value.items():
                if not isinstance(origin, str):
                    issues.append(Diagnostic(path, f"{label}, which requires string repository keys."))
                issues.extend(_version_diagnostics(version, f"{path}.{origin}", label, origin != "mozilla-apt"))
            return issues
        return _version_diagnostics(value, path, label, debian)
    if operator == "equals":
        collector, fact = check.get("collector"), check.get("fact")
        if isinstance(collector, str) and isinstance(fact, str):
            required = EQUALITY_FACT_TYPES.get((collector, fact))
            if required and not isinstance(value, required):
                kind = "a string" if required is str else "a boolean"
                return [Diagnostic(path, f"{label} on fact {fact!r}, which requires {kind}.")]
    return []


class DuplicateKeyLoader(yaml.SafeLoader):
    """SafeLoader variant that rejects duplicate mapping keys."""


def _construct_mapping(loader: DuplicateKeyLoader, node: yaml.MappingNode, deep: bool = False):
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"duplicate key: {key}",
                key_node.start_mark,
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


DuplicateKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_mapping,
)


def load_rule(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as stream:
        value = yaml.load(stream, Loader=DuplicateKeyLoader)
    if not isinstance(value, dict):
        raise ValueError("rule document must contain a mapping at the top level")
    return value


def validate_file(path: Path) -> list[Diagnostic]:
    """Validate a rule file and return semantic diagnostics.

    JSON Schema validation is performed when the optional ``jsonschema``
    dependency is installed. Semantic validation always runs.
    """

    rule = load_rule(path)
    return validate_document(rule)


def validate_document(rule: dict[str, Any]) -> list[Diagnostic]:
    diagnostics: list[Diagnostic] = []
    schema_path = Path(__file__).parents[2] / "am-i-cooked-standard" / "schema" / "stds-rule.schema.json"
    if "AIC_RULE_SCHEMA" in os.environ:
        schema_path = Path(os.environ["AIC_RULE_SCHEMA"])
    try:
        import jsonschema
    except ImportError:
        diagnostics.append(
            Diagnostic("schema", "jsonschema is not installed; structural validation was not run")
        )
    else:
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        for item in sorted(jsonschema.Draft202012Validator(schema).iter_errors(rule), key=lambda item: list(item.path)):
            location = ".".join(str(part) for part in item.path) or "$"
            diagnostics.append(Diagnostic(location, item.message))
    if not diagnostics:
        diagnostics.extend(validate_rule(rule, supported_collectors=set(default_collectors())))
    assertions = rule.get("assertions")
    checks = assertions.get("checks") if isinstance(assertions, dict) else None
    if isinstance(checks, list):
        for index, check in enumerate(checks):
            operator = check.get("operator") if isinstance(check, dict) else None
            if isinstance(check, dict) and "expected" in check:
                diagnostics.extend(expected_type_diagnostics(check, index))
            if isinstance(operator, str) and operator not in SUPPORTED_OPERATORS:
                diagnostics.append(Diagnostic(
                    f"assertions.checks[{index}].operator",
                    f"check {check.get('id')!r} uses unsupported operator {operator!r}",
                ))
    return diagnostics
