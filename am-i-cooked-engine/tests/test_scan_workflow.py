import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aic_engine.collectors import collect_service_status, local_listeners, parse_oracle_home
from aic_engine.scan import compare_reports, discover_rules, save_scan_json


class WorkflowTests(unittest.TestCase):
    def test_release_boundaries(self):
        for version, status in [("19.32", "unpatched"), ("19.33", "patched"),
                                ("21.24", "unpatched"), ("21.25", "unknown"),
                                ("23.26.3", "unpatched"), ("23.26.4", "patched")]:
            with self.subTest(version=version):
                inventory = f'Patch 12345678 : applied\nPatch description: "Database Release Update : {version}"\nOPatch succeeded.'
                self.assertEqual(parse_oracle_home(inventory)["patch_status"], status)
        inventory = 'Oracle Database 21c 21.24.0.0.0\nPatch 12345678 : applied\nUnique Patch ID: 99999999\nOPatch succeeded.'
        record = parse_oracle_home(inventory)
        self.assertEqual(record["patch_ids"], ["12345678"])
        self.assertEqual(record["patch_status"], "unknown")

    def test_alias_and_reachability(self):
        def run(command, **kwargs):
            outputs = {"ssh.service": "LoadState=not-found",
                       "sshd.service": "LoadState=loaded\nActiveState=active\nUnitFileState=disabled"}
            return subprocess.CompletedProcess(command, 0, stdout=outputs[command[2]])
        with patch("aic_engine.collectors.os.name", "posix"), patch("shutil.which", return_value="systemctl"):
            facts = collect_service_status("openssh", run).facts
        self.assertTrue(facts["service.openssh.active"])
        self.assertFalse(facts["service.openssh.enabled"])
        def sockets(*args, **kwargs):
            return subprocess.CompletedProcess([], 0, stdout='LISTEN 0 128 127.0.0.1:1522 *:* users:(("tnslsnr",pid=12,fd=8))')
        self.assertEqual(local_listeners("tnslsnr", sockets)["observed_local_endpoints"], ["127.0.0.1:1522"])
        self.assertEqual(local_listeners("sshd", sockets, [22])["local_status"], "unreachable_on_configured_tcp_ports")

    def test_cross_source_spoof_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            user = Path(temp) / "local"
            user.mkdir()
            with patch.dict(os.environ, AIC_USER_RULES=str(user)):
                rule = user / "custom.yaml"
                rule.write_text("id: USER-TEST", encoding="utf-8")
                self.assertEqual(discover_rules("user"), [rule.resolve()])
                self.assertNotIn(rule, discover_rules())
                rule.write_text("id: AIC-SPOOF", encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "reserved"):
                    discover_rules("all")

    def test_compare_saved_scan_with_legacy_report(self):
        row = {"rule": {"id": "AIC-TEST", "revision": 1}, "state": "FAIL",
               "priority": "high", "remediation": {"description": "Apply update"}}
        with tempfile.TemporaryDirectory() as temp:
            report = json.loads(save_scan_json([row], Path(temp)).read_text())
        self.assertEqual(report["counts"], {"FAIL": 1})
        self.assertEqual(report["priorities"], {"high": 1})
        self.assertEqual(report["remediation_queue"][0]["action"], "Apply update")
        changes = compare_reports(report, {"results": []})
        self.assertIsNone(changes[0]["after"])
