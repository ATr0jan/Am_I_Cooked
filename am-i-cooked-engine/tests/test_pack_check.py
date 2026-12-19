import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import yaml
from importlib.util import find_spec

from aic_engine.cli import main


class PackCheckTests(unittest.TestCase):
    @unittest.skipUnless(find_spec("jsonschema"), "requires structural validation")
    def test_unknown_collector_and_version_in_single_and_pack_validation(self):
        source = Path(__file__).resolve().parents[2] / "am-i-cooked-rules/rules/AIC-CONFIG-SSH-0001.yaml"
        with tempfile.TemporaryDirectory() as tmp:
            rules = Path(tmp) / "rules"
            rules.mkdir()
            rule_path = rules / source.name
            doc = source.read_text(encoding="utf-8").replace("ssh_effective_config@1.0", "ssh_typo@1.0")
            rule_path.write_text(doc.replace("service_status@1.0", "service_status@9.0"), encoding="utf-8")
            declared = yaml.safe_load(rule_path.read_text())["execution"]["collectors"]
            for command in (["validate", str(rule_path)], ["check-pack"]):
                output = io.StringIO()
                with patch.dict(os.environ, AIC_COMMUNITY_RULES=str(rules)), redirect_stdout(output):
                    self.assertEqual(main(["rule", *command, "--json"]), 1)
                report = json.loads(output.getvalue())
                for index, collector in enumerate(declared):
                    detail = "registered: service_status@1.0" if collector.startswith("service_status@") else "unknown collector name"
                    path = f"execution.collectors[{index}]"
                    message = f"collector {collector!r} is not supported by this engine ({detail})"
                    if command[0] == "validate":
                        self.assertIn({"path": path, "message": message}, report["diagnostics"])
                    else:
                        self.assertIn(f"{path}: {message}", report["rules"][0]["errors"])
                        self.assertEqual(report["fixtures_run"], 0)

    def test_reports_each_unsupported_check_and_continues_to_other_rules(self):
        source = Path(__file__).resolve().parents[2] / "am-i-cooked-rules"
        with tempfile.TemporaryDirectory() as temporary:
            pack = Path(temporary) / "pack"
            shutil.copytree(source / "rules", pack / "rules")
            shutil.copytree(source / "fixtures", pack / "fixtures")
            ssh = pack / "rules/AIC-CONFIG-SSH-0001.yaml"
            rule = yaml.safe_load(ssh.read_text(encoding="utf-8"))
            checks = rule["assertions"]["checks"]
            for check in checks:
                check["operator"] = "not_equals"
            ssh.write_text(yaml.safe_dump(rule), encoding="utf-8")
            single = io.StringIO()
            with redirect_stdout(single):
                self.assertEqual(main(["rule", "validate", str(ssh), "--json"]), 1)
            diagnostics = json.loads(single.getvalue())["diagnostics"]
            for index, check in enumerate(checks):
                self.assertIn({"path": f"assertions.checks[{index}].operator",
                               "message": f"check {check['id']!r} uses unsupported operator 'not_equals'"},
                              diagnostics)
            output = io.StringIO()
            with patch.dict(os.environ, AIC_COMMUNITY_RULES=str(pack / "rules")), redirect_stdout(output):
                self.assertEqual(main(["rule", "check-pack", "--json"]), 1)
            rows = {row["rule"]: row for row in json.loads(output.getvalue())["rules"]}
            for index, check in enumerate(checks):
                self.assertIn(f"assertions.checks[{index}].operator: check {check['id']!r} "
                              "uses unsupported operator 'not_equals'", rows[rule["id"]]["errors"])
            self.assertIn("AIC-DEPENDENCY-SHADOW-0001", rows)
