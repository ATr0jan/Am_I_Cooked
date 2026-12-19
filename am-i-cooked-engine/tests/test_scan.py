import unittest
from pathlib import Path

from aic_engine.scan import filter_rules, parse_selection, render_scan


class ScanSelectionTests(unittest.TestCase):
    def setUp(self):
        self.paths = [Path("AIC-CONFIG-SSH-0001.yaml"), Path("AIC-DEPENDENCY-PYTHON-0001.yaml")]

    def test_all_selection(self):
        self.assertEqual(parse_selection("all", self.paths), self.paths)

    def test_number_selection(self):
        self.assertEqual(parse_selection("2", self.paths), [self.paths[1]])

    def test_name_selection(self):
        self.assertEqual(parse_selection("SSH-0001", self.paths), [self.paths[0]])

    def test_render_scan_shows_summary(self):
        output = render_scan([{"state": "SKIPPED", "rule": {"id": "AIC-TEST"}, "reason": "unsupported"}])
        self.assertIn("Assessed 1 rule(s)", output)
        self.assertIn("AIC-TEST", output)


if __name__ == "__main__":
    unittest.main()
