import json
import unittest
from pathlib import Path

from aic_engine.fixture_runner import evaluate_fixture
from aic_engine.rule_validator import load_rule
from aic_engine.semantic_validator import validate_rule


ROOT = Path(__file__).parents[2]
RULES = ROOT / "am-i-cooked-rules" / "rules"
FIXTURES = ROOT / "am-i-cooked-rules" / "fixtures"


class RuleConformanceTests(unittest.TestCase):
    def test_initial_rules_have_no_semantic_diagnostics(self):
        for filename in (
            "AIC-CONFIG-SSH-0001.yaml",
            "AIC-DEPENDENCY-PYTHON-0001.yaml",
            "AIC-CVE-ORACLE-2026-127507.yaml",
        ):
            with self.subTest(filename=filename):
                self.assertEqual(validate_rule(load_rule(RULES / filename)), [])

    def test_oracle_fixtures_preserve_unknown_patch_status(self):
        rule = load_rule(RULES / "AIC-CVE-ORACLE-2026-127507.yaml")
        fixture = json.loads((FIXTURES / "oracle24shell" / "inconclusive.json").read_text())
        self.assertEqual(evaluate_fixture(rule, fixture)["result"], "INCONCLUSIVE")

    def test_verified_exploitability_cannot_be_declared_at_c3(self):
        rule = load_rule(RULES / "AIC-CVE-ORACLE-2026-127507.yaml")
        rule["classification"]["type"] = "verified_exploitable"
        self.assertTrue(validate_rule(rule))

    def test_vulnerability_rule_requires_identifier(self):
        rule = load_rule(RULES / "AIC-DEPENDENCY-PYTHON-0001.yaml")
        rule["references"][0].pop("identifiers")
        diagnostics = validate_rule(rule)
        self.assertTrue(any("must declare at least one" in item.message for item in diagnostics))

    def test_invalid_identifier_is_rejected(self):
        rule = load_rule(RULES / "AIC-DEPENDENCY-PYTHON-0001.yaml")
        rule["references"][0]["identifiers"] = ["not-a-cve"]
        diagnostics = validate_rule(rule)
        self.assertTrue(any("must match CVE" in item.message for item in diagnostics))

    def test_unsupported_collector_is_rejected_when_catalog_is_supplied(self):
        rule = load_rule(RULES / "AIC-CONFIG-SSH-0001.yaml")
        diagnostics = validate_rule(rule, supported_collectors={"service_status@1.0"})
        self.assertTrue(any("not supported" in item.message for item in diagnostics))

    def test_stale_required_evidence_is_inconclusive(self):
        rule = load_rule(RULES / "AIC-CONFIG-SSH-0001.yaml")
        fixture = {
            "evidence": {
                "ssh.permitrootlogin": "yes",
                "ssh.passwordauthentication": "yes",
                "service.openssh.active": True,
            },
            "stale_facts": ["ssh.permitrootlogin"],
        }
        self.assertEqual(evaluate_fixture(rule, fixture)["result"], "INCONCLUSIVE")


if __name__ == "__main__":
    unittest.main()
