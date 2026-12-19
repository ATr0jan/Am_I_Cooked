import unittest

from aic_engine.semantic_validator import validate_rule


def valid_rule() -> dict:
    return {
        "execution": {"collectors": ["ssh_effective_config@1.0"]},
        "assertions": {
            "condition": "all",
            "checks": [
                {
                    "id": "root_login",
                    "collector": "ssh_effective_config@1.0",
                    "fact": "ssh.permitrootlogin",
                }
            ],
            "required_checks": ["root_login"],
        },
        "evidence": {"required_facts": ["ssh.permitrootlogin"]},
        "supplemental_evidence": [
            {
                "id": "config_trace",
                "affects_result": False,
            }
        ],
        "classification": {
            "type": "insecure_configuration",
            "maximum_confidence": "C3",
        },
        "lifecycle": {"status": "active"},
    }


class SemanticValidatorTests(unittest.TestCase):
    def test_missing_expected_identifies_each_comparison_check(self):
        rule = valid_rule()
        checks = rule["assertions"]["checks"]
        checks[0]["operator"] = "equals"
        checks.append(dict(checks[0], id="minimum_version", operator="version_greater_than_or_equal"))
        rule["assertions"]["required_checks"].append("minimum_version")
        self.assertEqual(
            [(d.path, d.message) for d in validate_rule(rule)],
            [("assertions.checks[0].expected", "check 'root_login' uses operator 'equals', which requires 'expected'"),
             ("assertions.checks[1].expected", "check 'minimum_version' uses operator 'version_greater_than_or_equal', which requires 'expected'")],
        )

    def test_presence_checks_and_explicit_false_value(self):
        rule = valid_rule()
        check = rule["assertions"]["checks"][0]
        for operator in ("exists", "not_exists"):
            check["operator"] = operator
            self.assertEqual(validate_rule(rule), [])
        check.update(operator="equals", expected=False)
        self.assertEqual(validate_rule(rule), [])

    def test_valid_rule_has_no_diagnostics(self):
        self.assertEqual(validate_rule(valid_rule()), [])

    def test_missing_required_check_is_reported(self):
        rule = valid_rule()
        rule["assertions"]["required_checks"] = ["missing"]
        diagnostics = validate_rule(rule)
        self.assertTrue(any("must exist" in item.message for item in diagnostics))

    def test_all_requires_every_check(self):
        rule = valid_rule()
        rule["assertions"]["checks"].append(
            {
                "id": "password_auth",
                "collector": "ssh_effective_config@1.0",
                "fact": "ssh.passwordauthentication",
            }
        )
        diagnostics = validate_rule(rule)
        self.assertTrue(any("every declared check" in item.message for item in diagnostics))

    def test_verified_exploitable_requires_c5(self):
        rule = valid_rule()
        rule["classification"] = {
            "type": "verified_exploitable",
            "maximum_confidence": "C3",
        }
        diagnostics = validate_rule(rule)
        self.assertTrue(any("requires maximum confidence C5" in item.message for item in diagnostics))

    def test_inactive_or_revoked_rule_requires_replacement(self):
        rule = valid_rule()
        rule["lifecycle"] = {"status": "revoked"}
        diagnostics = validate_rule(rule)
        self.assertTrue(any("must identify a replacement" in item.message for item in diagnostics))


if __name__ == "__main__":
    unittest.main()
