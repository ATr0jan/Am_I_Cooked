import subprocess
import unittest
from pathlib import Path
from importlib import metadata
from unittest.mock import patch

from aic_engine.collectors import collect_os_inventory, collect_oracle_inventory, collect_python_package_inventory, collect_service_status, collect_ssh_effective_config


class CollectorTests(unittest.TestCase):
    def test_os_inventory_uses_portable_facts(self):
        with patch.object(Path, "exists", return_value=True), patch.object(
            Path,
            "read_text",
            return_value='ID=debian\nVERSION_ID="12"\nPRETTY_NAME="Debian GNU/Linux 12"\n',
        ):
            result = collect_os_inventory()
        self.assertEqual(result.facts["host.platform"], "linux")
        self.assertEqual(result.facts["host.distribution.id"], "debian")

    def test_sshd_collector_parses_only_allowlisted_facts(self):
        def fake_run(*args, **kwargs):
            self.assertEqual(args[0][1:], ["-G", "-T", "-C", "user=root,host=localhost,addr=127.0.0.1"])
            return subprocess.CompletedProcess(
                args[0],
                0,
                stdout="permitrootlogin yes\npasswordauthentication yes\nunknown value\n",
                stderr="",
            )

        with patch("aic_engine.collectors.shutil.which", return_value="/usr/sbin/sshd"):
            result = collect_ssh_effective_config(run=fake_run)
        self.assertEqual(result.facts["ssh.permitrootlogin"], "yes")
        self.assertNotIn("unknown", result.facts)

    def test_sshd_collector_checks_standard_absolute_paths(self):
        def fake_run(*args, **kwargs):
            return subprocess.CompletedProcess(args[0], 0, stdout="permitrootlogin no\n", stderr="")

        with patch("aic_engine.collectors.shutil.which", return_value=None), patch(
            "aic_engine.collectors.Path.is_file", return_value=True
        ):
            result = collect_ssh_effective_config(run=fake_run)
        self.assertEqual(result.facts["ssh.permitrootlogin"], "no")

    def test_oracle_collector_parses_opatch_inventory(self):
        def fake_run(*args, **kwargs):
            return subprocess.CompletedProcess(
                args[0],
                0,
                stdout="Oracle Database 19.3.0.0.0\nPatch 12345678\nOPatch succeeded.\n",
                stderr="",
            )

        with patch("aic_engine.collectors.Path.is_file", return_value=True):
            result = collect_oracle_inventory(
                environment={"ORACLE_HOME": "/u01/app/oracle/product/19c"},
                oratab=Path("/does/not/exist"),
                run=fake_run,
            )
        self.assertEqual(result.facts["oracle.database.version"], "19.3.0.0.0")
        self.assertEqual(result.facts["oracle.database.patch_ids"], ["12345678"])
        self.assertEqual(result.facts["oracle.cve.2026_127507.affected"], "unknown")

    def test_inactive_service_is_evidence_not_an_error(self):
        def fake_run(command, **kwargs):
            return subprocess.CompletedProcess(command, 0, stdout="LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n", stderr="")

        with patch("aic_engine.collectors.os.name", "posix"), patch("aic_engine.collectors.shutil.which", return_value="/usr/bin/systemctl"):
            result = collect_service_status("ssh", run=fake_run)
        self.assertFalse(result.facts["service.ssh.active"])

    def test_python_package_collector_does_not_invent_vendor_patch_status(self):
        with patch("aic_engine.collectors.metadata.version", return_value="48.0.0"):
            result = collect_python_package_inventory()
        self.assertEqual(result.facts["python.package.cryptography.version"], "48.0.0")
        self.assertEqual(result.facts["python.package.vendor_patch_status"], "unknown")

    def test_python_package_collector_prefers_debian_metadata_outside_venv(self):
        def fake_run(*args, **kwargs):
            return subprocess.CompletedProcess(args[0], 0, stdout="43.0.0-3+deb13u1", stderr="")

        with patch("aic_engine.collectors.metadata.version", return_value="43.0.0"), patch(
            "aic_engine.collectors.os.name", "posix"
        ), patch("aic_engine.collectors.shutil.which", return_value="/usr/bin/dpkg-query"), patch(
            "aic_engine.collectors.collect_os_inventory",
            return_value=type("Result", (), {"facts": {"host.distribution.id": "debian", "host.distribution.version": "13"}})(),
        ):
            result = collect_python_package_inventory(run=fake_run, cve="CVE-2026-69249")
        self.assertEqual(result.facts["python.package.cryptography.source"], "debian")
        self.assertEqual(result.source, "dpkg-query")

    def test_python_package_collector_falls_back_to_debian_metadata(self):
        def fake_run(*args, **kwargs):
            return subprocess.CompletedProcess(args[0], 0, stdout="43.0.0-3+deb13u1", stderr="")

        with patch("aic_engine.collectors.metadata.version", side_effect=metadata.PackageNotFoundError), patch(
            "aic_engine.collectors.os.name", "posix"
        ), patch("aic_engine.collectors.shutil.which", return_value="/usr/bin/dpkg-query"):
            result = collect_python_package_inventory(run=fake_run)
        self.assertEqual(result.facts["python.package.cryptography.version"], "43.0.0-3+deb13u1")
        self.assertEqual(result.facts["python.package.cryptography.source"], "debian")

    def test_python_package_collector_uses_pinned_debian_advisory_status(self):
        def fake_run(*args, **kwargs):
            return subprocess.CompletedProcess(args[0], 0, stdout="43.0.0-3+deb13u1", stderr="")

        with patch("aic_engine.collectors.metadata.version", side_effect=metadata.PackageNotFoundError), patch(
            "aic_engine.collectors.os.name", "posix"
        ), patch("aic_engine.collectors.shutil.which", return_value="/usr/bin/dpkg-query"), patch(
            "aic_engine.collectors.collect_os_inventory",
            return_value=type("Result", (), {"facts": {"host.distribution.id": "debian", "host.distribution.version": "13"}})(),
        ):
            result = collect_python_package_inventory(run=fake_run, cve="CVE-2026-69249")
        self.assertEqual(result.facts["python.package.vendor_patch_status"], "vulnerable")


if __name__ == "__main__":
    unittest.main()
