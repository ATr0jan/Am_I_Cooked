import tempfile
import unittest
from pathlib import Path

from aic_engine.rule_validator import load_rule, validate_file


class RuleLoaderTests(unittest.TestCase):
    def test_quoted_thresholds_use_the_evaluators_version_syntax(self):
        rules = Path(__file__).resolve().parents[2] / "am-i-cooked-rules/rules"
        cases = (
            ("PYTHON", "'42.0.0'", "'42..0'", 0, "", "PEP 440"),
            ("PYTHON", "'49.0.0'", "'latest'", 1, "", "PEP 440"),
            ("APT", "'3.0.4'", "'3.0.4-'", 0, "", "Debian package"),
            ("ESR", "'153.9'", "'153..9'", 0, ".mozilla-apt", "PEP 440"),
            ("ESR", "'153.9.0esr-1~deb13u1'", "'1:-1'", 0, ".debian-trixie", "Debian package"),
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "rule.yaml"
            for name, original, malformed, index, key, syntax in cases:
                with self.subTest(name=name, malformed=malformed):
                    template = (rules / f"AIC-DEPENDENCY-{name}-0001.yaml").read_text(encoding="utf-8")
                    path.write_text(template.replace(original, malformed), encoding="utf-8")
                    check = load_rule(path)["assertions"]["checks"][index]
                    location = f"assertions.checks[{index}].expected{key}"
                    diagnostic, = [d for d in validate_file(path) if d.path == location]
                    self.assertIn(repr(check["id"]), diagnostic.message)
                    self.assertIn(check["operator"], diagnostic.message)
                    self.assertIn(f"invalid {syntax} version {malformed}", diagnostic.message)

    def test_version_threshold_types_after_yaml_loading(self):
        rules = Path(__file__).resolve().parents[2] / "am-i-cooked-rules/rules"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "test.yaml"
            for name, original, invalid, location in (
                ("APT", "'3.0.4'", "2.10", "assertions.checks[0].expected"),
                ("ESR", "'153.9'", "153.9", "assertions.checks[0].expected.mozilla-apt"),
            ):
                with self.subTest(rule=name):
                    text = (rules / f"AIC-DEPENDENCY-{name}-0001.yaml").read_text(encoding="utf-8")
                    path.write_text(text.replace(original, invalid), encoding="utf-8")
                    check_id = load_rule(path)["assertions"]["checks"][0]["id"]
                    diagnostic, = [item for item in validate_file(path) if item.path == location]
                    self.assertIn(repr(check_id), diagnostic.message)
                    self.assertIn("version_less_than", diagnostic.message)
                    path.write_text(text.replace(original, f"'{invalid}'"), encoding="utf-8")
                    self.assertFalse(any(item.path == location for item in validate_file(path)))

    def test_duplicate_keys_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "duplicate.yaml"
            path.write_text("id: A\nid: B\n", encoding="utf-8")
            with self.assertRaises(Exception):
                load_rule(path)


if __name__ == "__main__":
    unittest.main()
