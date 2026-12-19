import json
import unittest
from unittest.mock import patch

from aic_engine.assessment import assess_rule
from aic_engine.browser_inventory import collect_browser
from aic_engine.rule_validator import load_rule
from aic_engine.scan import discover_rules, parse_selection, render_scan


class BrowserChannelTests(unittest.TestCase):
    def test_related_package_is_visible_without_changing_target_result(self):
        for name, related, label in (("firefox", "firefox-esr", "Firefox ESR"),
                                     ("chrome", "chromium", "Chromium")):
            rule = load_rule(parse_selection(name, discover_rules())[0])
            for status, expected in (("absent", "NOT_APPLICABLE"), ("vendor", "PASS")):
                with self.subTest(name=name, status=status):
                    record = {"status": status, "related_version": "123.0-1~deb13u1"}
                    if status == "vendor":
                        record["package_version"] = "200.0.0.0-1" if name == "chrome" else "200.0"
                    with patch("aic_engine.browser_inventory.sys.platform", "linux"), \
                         patch("aic_engine.browser_inventory.Path.is_file", return_value=True), \
                         patch("aic_engine.browser_inventory.subprocess.check_output",
                               return_value=json.dumps(record)) as query:
                        collection = collect_browser(name)
                    self.assertEqual(query.call_args.args[0][-1], related)
                    result = assess_rule(rule, {collection.collector: lambda: collection})
                    self.assertEqual(result["state"], expected)
                    self.assertEqual(result["evidence"][related + ".binary_version"], record["related_version"])
                    self.assertIn(f"{label} {record['related_version']} detected", render_scan([result]))
