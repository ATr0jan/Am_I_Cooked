"""Read-only Linux collectors with portable fact names.

Collectors return facts; rules never depend on Debian command output directly.
"""

from dataclasses import dataclass
import os
from pathlib import Path
import re
import shutil
import subprocess
from typing import Callable, Mapping
from importlib import metadata

from .vendor_advisories import get_debian_status


class CollectorUnsupported(RuntimeError):
    """The current host cannot provide a collector's required capability."""


@dataclass(frozen=True)
class Collection:
    collector: str
    facts: dict[str, object]
    source: str


Run = Callable[..., subprocess.CompletedProcess[str]]


def _run(command: list[str], run: Run = subprocess.run, timeout: int = 10) -> str:
    try:
        completed = run(command, check=True, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError as error:
        raise CollectorUnsupported(f"required command is unavailable: {command[0]}") from error
    except subprocess.CalledProcessError as error:
        detail = (error.stderr or error.stdout or "command failed").strip()
        raise RuntimeError(f"collector command failed: {detail}") from error
    return completed.stdout


def collect_os_inventory(os_release: Path = Path("/etc/os-release")) -> Collection:
    facts: dict[str, object] = {"host.platform": "linux"}
    if os_release.exists():
        values = {}
        for line in os_release.read_text(encoding="utf-8").splitlines():
            if "=" not in line or line.startswith("#"):
                continue
            key, value = line.split("=", 1)
            values[key] = value.strip().strip('"')
        if values.get("ID"):
            facts["host.distribution.id"] = values["ID"]
        if values.get("VERSION_ID"):
            facts["host.distribution.version"] = values["VERSION_ID"]
        if values.get("PRETTY_NAME"):
            facts["host.distribution.name"] = values["PRETTY_NAME"]
    return Collection("os_inventory@1.0", facts, str(os_release))


def collect_debian_packages(run: Run = subprocess.run) -> Collection:
    if os.name != "posix" or shutil.which("dpkg-query") is None:
        raise CollectorUnsupported("Debian package collector requires dpkg-query on Linux")
    output = _run(
        ["dpkg-query", "-W", "-f=${Package}\t${Version}\t${Status}\n"],
        run,
        timeout=30,
    )
    facts: dict[str, object] = {}
    packages: list[dict[str, str]] = []
    for line in output.splitlines():
        package, version, status = line.split("\t", 2)
        if status == "install ok installed":
            packages.append({"name": package, "version": version, "status": status})
    facts["package.manager"] = "dpkg"
    facts["package.inventory"] = packages
    return Collection("debian_package_inventory@1.0", facts, "dpkg-query")


def collect_service_status(
    service: str, run: Run = subprocess.run
) -> Collection:
    if os.name != "posix" or shutil.which("systemctl") is None:
        raise CollectorUnsupported("service status collector requires systemctl on Linux")
    units = ("ssh", "sshd", "openssh") if service == "openssh" else (service,)
    for unit in units:
        output = _run(["systemctl", "show", unit + ".service",
                       "--property=LoadState,ActiveState,UnitFileState"], run)
        values = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
        if values.get("LoadState") == "not-found":
            continue
        if values.get("LoadState") not in {"loaded", "masked"}:
            raise CollectorUnsupported(f"systemd could not resolve {unit}")
        prefix = f"service.{service}."
        state = values.get("ActiveState")
        facts = {prefix + "unit": unit, prefix + "state": state,
                 prefix + "startup": values.get("UnitFileState", "unknown"),
                 prefix + "network_reachability": "unknown"}
        if state in {"active", "inactive", "failed"}:
            facts[prefix + "active"] = state == "active"
        if facts[prefix + "startup"] in {"enabled", "enabled-runtime", "disabled", "masked"}:
            facts[prefix + "enabled"] = facts[prefix + "startup"].startswith("enabled")
        return Collection("service_status@1.0", facts, "systemctl show")
    raise CollectorUnsupported(f"systemd found no installed unit for {service}")


def local_listeners(process, run=subprocess.run, ports=()):
    output = _run(["ss", "-H", "-ltnp"], run)
    rows = [line.split() for line in output.splitlines()]
    if any(len(row) < 5 or row[0] != "LISTEN" for row in rows):
        raise ValueError("Unrecognized listening socket inventory")
    endpoints = sorted({row[3] for row in rows if f'("{process}",' in " ".join(row[5:])})
    observed_ports = {row[3].rsplit(":", 1)[-1] for row in rows}
    availability = "listening" if endpoints else "unknown"
    if ports and not endpoints and observed_ports.isdisjoint(map(str, ports)):
        availability = "unreachable_on_configured_tcp_ports"
    return {"observed_local_endpoints": endpoints, "local_status": availability, "process": process,
            "remote_reachability": "unknown", "source": "ss -H -ltnp"}


def collect_ssh_effective_config(
    binary: str | None = None, run: Run = subprocess.run
) -> Collection:
    sshd = binary or shutil.which("sshd")
    if not sshd:
        for candidate in ("/usr/sbin/sshd", "/usr/bin/sshd", "/sbin/sshd"):
            if Path(candidate).is_file():
                sshd = candidate
                break
    if not sshd:
        raise CollectorUnsupported("OpenSSH server collector requires sshd")
    context = ["-C", "user=root,host=localhost,addr=127.0.0.1"]
    try:
        try:
            output = _run([sshd, "-G", "-T", *context], run)
        except RuntimeError as error:
            if not re.search(r"(unknown|illegal|invalid) option.*\bG\b", str(error), re.IGNORECASE):
                raise
            output = _run([sshd, "-T", *context], run)
    except RuntimeError as error:
        if "no hostkeys available" in str(error).lower():
            raise CollectorUnsupported("sshd could not read a usable host key with the current permissions.") from error
        raise
    facts: dict[str, object] = {}
    names = {"permitrootlogin": "ssh.permitrootlogin", "passwordauthentication": "ssh.passwordauthentication"}
    for line in output.splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2 and parts[0] in names:
            facts[names[parts[0]]] = parts[1].strip()
        if len(parts) == 2 and parts[0] == "port" and parts[1].isdigit():
            facts.setdefault("ssh.ports", []).append(int(parts[1]))
    if not facts:
        raise RuntimeError("sshd produced no recognized effective configuration facts")
    return Collection("ssh_effective_config@1.0", facts, sshd)


def collect_python_package_inventory(
    package: str = "cryptography",
    run: Run = subprocess.run,
    cve: str | None = None,
) -> Collection:
    """Collect package version without treating provenance as trusted by default."""
    try:
        version = metadata.version(package)
        source = "python_environment"
        collection_source = "importlib.metadata"
    except metadata.PackageNotFoundError as error:
        if package != "cryptography" or os.name != "posix" or shutil.which("dpkg-query") is None:
            raise CollectorUnsupported(f"Python package is not installed: {package}") from error
        try:
            version = _run(
                ["dpkg-query", "-W", "-f=${Version}", "python3-cryptography"],
                run,
                timeout=10,
            ).strip()
        except (CollectorUnsupported, RuntimeError) as package_error:
            raise CollectorUnsupported(f"Python package is not installed: {package}") from package_error
        if not version:
            raise CollectorUnsupported(f"Python package is not installed: {package}")
        source = "debian"
        collection_source = "dpkg-query"

    # Prefer Debian ownership when available, even if the active interpreter
    # can import the package. This keeps venv and system-Python results equal.
    if package == "cryptography" and os.name == "posix" and shutil.which("dpkg-query"):
        try:
            debian_version = _run(
                ["dpkg-query", "-W", "-f=${Version}", "python3-cryptography"],
                run,
                timeout=10,
            ).strip()
        except (CollectorUnsupported, RuntimeError):
            debian_version = ""
        if debian_version:
            version = debian_version
            source = "debian"
            collection_source = "dpkg-query"
    facts = {
        f"python.package.{package}.version": version,
        f"python.package.{package}.source": source,
        "python.package.vendor_patch_status": "unknown",
    }
    if source == "debian":
        distro = collect_os_inventory()
        status = get_debian_status(
            str(distro.facts.get("host.distribution.id", "")),
            str(distro.facts.get("host.distribution.version", "")),
            f"python3-{package}",
            cve,
        )
        if status:
            facts["python.package.vendor_patch_status"] = status.status
            facts["python.package.vendor_patch_status_source"] = status.source
            facts["python.package.vendor_patch_status_observed_at"] = status.observed_at
    return Collection("python_package_inventory@1.0", facts, collection_source)


def discover_oracle_homes(
    environment: Mapping[str, str] | None = None,
    oratab: Path = Path("/etc/oratab"),
) -> list[str]:
    environment = os.environ if environment is None else environment
    homes: list[str] = []
    if environment.get("ORACLE_HOME"):
        homes.append(environment["ORACLE_HOME"])
    if oratab.exists():
        for line in oratab.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line or line.startswith("#") or ":" not in line:
                continue
            fields = line.split(":")
            if len(fields) >= 2 and fields[1] and fields[1] not in homes:
                homes.append(fields[1])
    return homes


def parse_oracle_home(output: str) -> dict:
    ids = re.findall(r"(?im)^\s*Patch\s+(\d+)\b", output)
    ru = re.findall(r'(?im)^\s*Patch description:\s*"?Database Release Update\s*:\s*(\d+(?:\.\d+)+)', output)
    base = re.findall(r"(?im)^[ \t]*Oracle (?:AI )?Database(?:[ \t]+\d+[a-z]+)?[ \t]+(\d+(?:\.\d+)+)[ \t]*$", output)
    versions = set(ru or base)
    version = versions.pop() if len(versions) == 1 else "unknown"
    status = "unknown"
    if version != "unknown" and "OPatch succeeded." in output:
        parts = tuple(map(int, version.split("."))) + (0, 0)
        branch = parts[0]
        fixed = {19: (19, 33), 23: (23, 26, 4)}.get(branch)
        lower = {19: (19, 3), 21: (21, 3), 23: (23, 4)}.get(branch)
        upper = {19: (19, 32), 21: (21, 24), 23: (23, 26, 3)}.get(branch)
        blocks = re.split(r"(?im)^[ \t]*Patch[ \t]+\d+\b", output)[1:]
        explicit_fix = any(re.search(
            r'(?im)^[ \t]*Patch description:[^\n]*\bfix(?:es)?(?: for)?[ \t]+CVE-2026-127507\b',
            block) for block in blocks)
        if explicit_fix or (fixed and parts[:len(fixed)] >= fixed):
            status = "patched"
        elif (lower and parts[:len(lower)] >= lower and parts[:len(upper)] <= upper
              and (("no interim patches installed" in output.lower() and not ids)
                   or (len(ids) == len(ru) == 1))):
            status = "unpatched"
    return {"version": version, "patch_ids": sorted(set(ids)), "patch_status": status}


def _oracle_inventory(
    environment: Mapping[str, str] | None = None,
    oratab: Path = Path("/etc/oratab"),
    run: Run = subprocess.run,
) -> Collection:
    homes = discover_oracle_homes(environment, oratab)
    if not homes:
        raise CollectorUnsupported("Oracle inventory requires ORACLE_HOME or /etc/oratab")
    facts: dict[str, object] = {"oracle.database.homes": homes}
    records = []
    sources: list[str] = []
    for home in homes:
        opatch = Path(home) / "OPatch" / "opatch"
        if not opatch.is_file():
            records.append({"home": home, "version": "unknown", "patch_ids": [], "patch_status": "unknown"})
            continue
        output = _run([str(opatch), "lsinventory", "-detail", "-oh", home], run, timeout=60)
        sources.append(str(opatch))
        records.append({"home": home, **parse_oracle_home(output)})
    if not sources:
        raise CollectorUnsupported("Oracle OPatch inventory is unavailable for discovered homes")
    facts["oracle.database.inventory"] = records
    facts["oracle.database.version"] = ", ".join(sorted({r["version"] for r in records}))
    facts["oracle.database.patch_ids"] = sorted({i for r in records for i in r["patch_ids"]})
    states = {r["patch_status"] for r in records}
    status = "unpatched" if "unpatched" in states else "patched" if states == {"patched"} else "unknown"
    facts["oracle.database.patch_status"] = status
    facts["oracle.cve.2026_127507.affected"] = {"unpatched": True, "patched": False}.get(status, "unknown")
    return Collection("oracle_inventory@1.0", facts, ";".join(sources))


def collect_oracle_inventory(
    environment: Mapping[str, str] | None = None,
    oratab: Path = Path("/etc/oratab"),
    run: Run = subprocess.run,
) -> Collection:
    return _oracle_inventory(environment, oratab, run)


def collect_oracle_patch_inventory(
    environment: Mapping[str, str] | None = None,
    oratab: Path = Path("/etc/oratab"),
    run: Run = subprocess.run,
) -> Collection:
    collection = _oracle_inventory(environment, oratab, run)
    return Collection("oracle_patch_inventory@1.0", collection.facts, collection.source)
