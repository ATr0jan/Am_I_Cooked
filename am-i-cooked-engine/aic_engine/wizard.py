"""Beginner-first rule authoring wizard."""

from pathlib import Path
from typing import Callable

import yaml

from .rule_validator import load_rule, validate_file


Input = Callable[[str], str]
Output = Callable[[str], None]


def _yes_no(prompt: str, input_fn: Input, output_fn: Output) -> bool:
    while True:
        answer = input_fn(f"{prompt} [Y/n] ").strip().lower()
        if answer in {"", "y", "yes"}:
            return True
        if answer in {"n", "no"}:
            return False
        output_fn("Please answer yes or no.")


def build_ssh_rule(input_fn: Input = input, output_fn: Output = print) -> dict:
    output_fn("SSH rule wizard — Beginner mode")
    output_fn("This creates a read-only rule for an insecure effective sshd configuration.")
    if not _yes_no(
        "Detect direct root login with password authentication?", input_fn, output_fn
    ):
        raise ValueError("The first wizard currently supports the recommended SSH condition only.")

    confirmations = [
        ("Use local rule ID USER-CONFIG-SSH-0001?", "id"),
        ("Use the recommended rule name and description?", "description"),
        ("Apply to Linux OpenSSH servers?", "applicability"),
        ("Use authenticated local, read-only collection?", "prerequisites"),
        ("Use the approved SSH collectors?", "collectors"),
        ("Use high severity with maximum confidence C3?", "classification"),
        ("Include configuration trace, socket exposure and account-state context?", "supplemental"),
    ]
    accepted: set[str] = set()
    for prompt, key in confirmations:
        if not _yes_no(prompt, input_fn, output_fn):
            raise ValueError(f"Beginner wizard requires a decision for {key}; no rule was written.")
        accepted.add(key)

    rule = {
        "schema_version": "0.1.0",
        "id": "USER-CONFIG-SSH-0001",
        "revision": 1,
        "metadata": {
            "name": "Direct root SSH password authentication permitted",
            "description": "Detects an effective SSH server configuration that permits direct root login and password authentication.",
            "category": "configuration",
            "authors": ["Am I Cooked? maintainers"],
            "license": "Apache-2.0",
            "maturity": "draft",
        },
        "references": [{"url": "https://man.openbsd.org/sshd_config", "title": "OpenSSH sshd_config manual"}],
        "applicability": {
            "platforms": ["linux"],
            "products": ["openssh-server"],
            "required_capabilities": ["ssh.effective_configuration", "service.status"],
        },
        "prerequisites": {
            "access": "authenticated_local",
            "privileges": ["read_effective_ssh_configuration", "read_service_status"],
        },
        "execution": {
            "collectors": ["ssh_effective_config@1.0", "service_status@1.0"],
            "mode": "authenticated_local",
            "safety": "read_only",
            "timeout_seconds": 10,
            "resource_budget": {"max_bytes": 1048576, "max_facts": 100},
        },
        "assertions": {
            "condition": "all",
            "checks": [
                {"id": "root_login", "collector": "ssh_effective_config@1.0", "fact": "ssh.permitrootlogin", "operator": "equals", "expected": "yes"},
                {"id": "password_auth", "collector": "ssh_effective_config@1.0", "fact": "ssh.passwordauthentication", "operator": "equals", "expected": "yes"},
            ],
            "required_checks": ["root_login", "password_auth"],
        },
        "evidence": {
            "required_facts": ["ssh.permitrootlogin", "ssh.passwordauthentication", "service.openssh.active"],
            "freshness_seconds": 300,
            "missing_evidence": "inconclusive",
            "redaction": "standard",
        },
        "supplemental_evidence": [
            {"id": "ssh_config_trace", "collector": "ssh_effective_config_trace@1.0", "purpose": "explain_configuration_source", "sensitivity": "standard", "affects_result": False},
            {"id": "ssh_listening_sockets", "collector": "ssh_listening_sockets@1.0", "purpose": "show_network_exposure", "sensitivity": "standard", "affects_result": False},
            {"id": "root_account_state", "collector": "local_account_state@1.0", "purpose": "explain_authentication_prerequisites", "sensitivity": "sensitive", "affects_result": False},
        ],
        "classification": {"type": "insecure_configuration", "severity": "high", "severity_source": "project_policy", "maximum_confidence": "C3"},
        "limitations": [
            "Does not prove that the root account exists or is usable.",
            "Does not prove that SSH is reachable from a specific network.",
            "Does not test authentication.",
            "Does not establish compromise or exploitability.",
            "Effective settings may vary by connection context and Match rules.",
        ],
        "remediation": {
            "description": "Review the approved SSH access policy. Disable direct root password login and password authentication when that policy does not explicitly require them.",
            "retest": "Recollect the effective SSH configuration and service status, then confirm that the insecure condition no longer evaluates true.",
            "references": ["https://man.openbsd.org/sshd_config"],
        },
        "validation": {"fixtures": {"positive": "fixtures/ssh/positive.json", "negative": "fixtures/ssh/negative.json", "inconclusive": "fixtures/ssh/inconclusive.json"}},
        "lifecycle": {"status": "active"},
    }
    return rule


def write_ssh_rule(path: Path, input_fn: Input = input, output_fn: Output = print) -> None:
    rule = build_ssh_rule(input_fn, output_fn)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = path.with_name(f".{path.name}.tmp")
    temporary_path.write_text(yaml.safe_dump(rule, sort_keys=False), encoding="utf-8")
    diagnostics = validate_file(temporary_path)
    if diagnostics:
        temporary_path.unlink(missing_ok=True)
        first = diagnostics[0]
        raise ValueError(f"generated rule failed validation at {first.path}: {first.message}")
    if path.exists():
        temporary_path.unlink(missing_ok=True)
        raise ValueError(f"refusing to overwrite existing file: {path}")
    temporary_path.replace(path)
    output_fn(f"Wrote draft rule to {path}")


def write_cryptography_rule(path: Path, input_fn: Input = input, output_fn: Output = print) -> None:
    """Create the reviewed cryptography example as a Beginner-mode template."""
    output_fn("Cryptography rule wizard — Beginner mode")
    output_fn("This creates a read-only dependency rule for CVE-2026-69249.")
    if not _yes_no("Detect cryptography versions >=42.0.0 and <49.0.0?", input_fn, output_fn):
        raise ValueError("No rule was written.")
    if not _yes_no("Treat unknown vendor backport status as INCONCLUSIVE?", input_fn, output_fn):
        raise ValueError("The template requires explicit vendor-backport handling.")
    source = Path(__file__).parents[2] / "am-i-cooked-rules" / "rules" / "AIC-DEPENDENCY-PYTHON-0001.yaml"
    if not source.exists():
        raise ValueError(f"cryptography template source is missing: {source}")
    rule = load_rule(source)
    rule["id"] = "USER-DEPENDENCY-PYTHON-0001"
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = path.with_name(f".{path.name}.tmp")
    temporary_path.write_text(yaml.safe_dump(rule, sort_keys=False), encoding="utf-8")
    diagnostics = validate_file(temporary_path)
    if diagnostics:
        temporary_path.unlink(missing_ok=True)
        first = diagnostics[0]
        raise ValueError(f"generated rule failed validation at {first.path}: {first.message}")
    if path.exists():
        temporary_path.unlink(missing_ok=True)
        raise ValueError(f"refusing to overwrite existing file: {path}")
    temporary_path.replace(path)
    output_fn(f"Wrote draft rule to {path}")
