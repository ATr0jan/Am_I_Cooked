import unittest
import subprocess
from unittest.mock import Mock
from aic_engine.collectors import collect_ssh_effective_config
import sys
import os
from datetime import datetime, timezone
from pathlib import Path

from aic_engine.assessment import assess_file, assess_rule
from aic_engine.collectors import Collection
from aic_engine.rule_validator import load_rule


ROOT = Path(__file__).parents[2]
SSH_RULE = ROOT / "am-i-cooked-rules" / "rules" / "AIC-CONFIG-SSH-0001.yaml"
CRYPTO_RULE = ROOT / "am-i-cooked-rules" / "rules" / "AIC-DEPENDENCY-PYTHON-0001.yaml"


class AssessmentTests(unittest.TestCase):
    def test_assessment_emits_evidence_provenance_and_finding(self):
        rule = load_rule(SSH_RULE)
        collectors = {
            "ssh_effective_config@1.0": lambda: Collection(
                "ssh_effective_config@1.0",
                {"ssh.permitrootlogin": "yes", "ssh.passwordauthentication": "yes"},
                "fixture-sshd",
            ),
            "service_status@1.0": lambda: Collection(
                "service_status@1.0",
                {"service.openssh.active": True},
                "fixture-systemd",
            ),
        }
        result = assess_rule(
            rule,
            collectors,
            now=lambda: datetime(2026, 12, 17, tzinfo=timezone.utc),
        )
        self.assertEqual(result["state"], "FAIL")
        self.assertEqual(result["priority"], "high")
        self.assertEqual(result["provenance"]["ssh.permitrootlogin"]["source"], "fixture-sshd")

    def test_unsupported_collector_is_skipped(self):
        rule = load_rule(SSH_RULE)
        result = assess_rule(rule, collectors={})
        self.assertEqual(result["state"], "SKIPPED")

    def test_sshd_host_key_skip_reason(self):
        run = Mock(side_effect=subprocess.CalledProcessError(
            1, "sshd", stderr="sshd: no hostkeys available -- exiting."
        ))
        result = assess_rule(load_rule(SSH_RULE), {
            "ssh_effective_config@1.0": lambda: collect_ssh_effective_config(binary="sshd", run=run)
        })
        self.assertEqual(result["state"], "SKIPPED")
        self.assertEqual(result["reason"], "sshd could not read a usable host key with the current permissions.")

    @unittest.skipUnless(sys.platform == "win32", "Windows check")
    def test_live_windows_host_does_not_execute_linux_collectors(self):
        result = assess_file(SSH_RULE)
        self.assertIn(result["state"], {"SKIPPED", "ERROR", "INCONCLUSIVE"})

    @unittest.skipUnless(os.getenv("AIC_TEST_LIVE_SSH") == "1", "requires local Linux openssh-server")
    def test_live_openssh_assessment(self):
        result = assess_file(SSH_RULE)
        self.assertIn(result["state"], {"PASS", "FAIL"}, result)
        self.assertIn(result["evidence"]["service.openssh.unit"], {"ssh", "sshd", "openssh"})
        self.assertIn("ssh_listening_sockets", result["supplemental_evidence"])

    def test_unknown_debian_backport_is_inconclusive(self):
        rule = load_rule(CRYPTO_RULE)
        collectors = {
            "python_package_inventory@1.0": lambda: Collection(
                "python_package_inventory@1.0",
                {
                    "python.package.cryptography.version": "43.0.0-3+deb13u1",
                    "python.package.cryptography.source": "debian",
                    "python.package.vendor_patch_status": "unknown",
                },
                "dpkg-query",
            )
        }
        result = assess_rule(rule, collectors)
        self.assertEqual(result["state"], "INCONCLUSIVE")


if __name__ == "__main__":
    unittest.main()
