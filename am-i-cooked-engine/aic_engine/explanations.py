"""Short, deterministic Beginner-mode field explanations."""

EXPLANATIONS = {
    "references.identifiers": {
        "meaning": "Machine-readable CVE or GHSA identifiers for the security issue.",
        "required": "Required for vulnerable_dependency, exposure and verified_exploitable rules.",
        "example": "CVE-2026-69249",
    },
    "evidence.missing_evidence": {
        "meaning": "The result state emitted when required evidence is absent.",
        "required": "Use inconclusive unless policy explicitly prevents execution.",
        "example": "missing_evidence: inconclusive",
    },
    "classification.maximum_confidence": {
        "meaning": "The highest evidence class this rule may produce.",
        "required": "Authors MUST NOT claim a higher level than the evidence supports.",
        "example": "maximum_confidence: C3",
    },
    "supplemental_evidence": {
        "meaning": "Optional context that explains a result but cannot establish it.",
        "required": "Every item MUST set affects_result to false.",
        "example": "purpose: show_network_exposure",
    },
    "assertions.required_checks": {
        "meaning": "The check IDs used to compute the rule assertion.",
        "required": "Every listed ID MUST exist in assertions.checks.",
        "example": "required_checks: [root_login, password_auth]",
    },
}


def explain(field: str) -> dict[str, str]:
    if field not in EXPLANATIONS:
        raise KeyError(field)
    return EXPLANATIONS[field]
