import unittest

from aic_engine.wizard import build_ssh_rule


class WizardTests(unittest.TestCase):
    def test_beginner_wizard_builds_complete_rule_from_yes_defaults(self):
        answers = iter(["y"] * 8)
        rule = build_ssh_rule(input_fn=lambda _: next(answers), output_fn=lambda _: None)
        self.assertEqual(rule["id"], "USER-CONFIG-SSH-0001")
        self.assertEqual(rule["assertions"]["required_checks"], ["root_login", "password_auth"])
        self.assertEqual(len(rule["supplemental_evidence"]), 3)

    def test_beginner_wizard_writes_no_rule_when_condition_rejected(self):
        with self.assertRaises(ValueError):
            build_ssh_rule(input_fn=lambda _: "n", output_fn=lambda _: None)


if __name__ == "__main__":
    unittest.main()
