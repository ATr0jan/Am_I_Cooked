"""Local Debian APT inventory and Debian Policy version ordering."""

import json
import re
import subprocess
import sys
from itertools import zip_longest

from .collectors import Collection, collect_os_inventory


DEBIAN_PACKAGES = {f"debian_{source}_inventory@1.0": source
                   for source in ("apt", "shadow", "firefox-esr", "chromium")}


def version_key(version):
    if not isinstance(version, str):
        raise ValueError("Invalid Debian package version")
    epoch, separator, remainder = version.partition(":")
    upstream, dash, revision = (remainder if separator else version).rpartition("-")
    if not dash:
        upstream, revision = revision, "0"
    if ((separator and not re.fullmatch(r"[0-9]+", epoch))
            or not re.fullmatch(r"[0-9][0-9A-Za-z.+:~-]*", upstream)
            or not re.fullmatch(r"[0-9A-Za-z.+~]+", revision)):
        raise ValueError("Invalid Debian package version")

    def parts(value):
        # Non-digits sort tilde, end, letters, punctuation. Digits sort numerically.
        chunks = []
        while value:
            match = re.match(r"([^0-9]*)([0-9]*)", value)
            letters, digits = match.groups()
            weights = tuple(-1 if c == "~" else ord(c) if c.isalpha() else ord(c)+256 for c in letters)
            chunks.append((weights + (0,), int(digits or "0")))
            value = value[match.end():]
        return chunks

    return int(epoch) if separator else 0, parts(upstream), parts(revision)


def debian_less_than(left, right):
    a, b = version_key(left), version_key(right)
    if a[0] != b[0]:
        return a[0] < b[0]
    for segment_a, segment_b in zip(a[1:], b[1:]):
        for x, y in zip_longest(segment_a, segment_b, fillvalue=((0,), 0)):
            if x != y:
                return x < y
    return False


_CACHE_QUERY = """
import apt_pkg, json, sys
apt_pkg.init()
cache = apt_pkg.Cache(None)
pkg = cache[sys.argv[2]].current_ver
sources = apt_pkg.SourceList()
sources.read_main_list()
origins = [f for f, _ in pkg.file_list if f.site] if pkg and pkg.ver_str == sys.argv[1] else []
trusted = bool(origins) and all(f.origin == 'Debian' and
    f.codename in ('trixie', 'trixie-security', 'trixie-updates') and
    getattr(sources.find_index(f), 'is_trusted', False) for f in origins)
facts = {sys.argv[3] + '.origin': 'debian-trixie' if trusted else 'unknown'}
if sys.argv[2] == 'firefox-esr' and origins and all(
        f.site == 'packages.mozilla.org' and getattr(sources.find_index(f), 'is_trusted', False)
        for f in origins):
    facts['firefox-esr.origin'] = 'mozilla-apt'
if sys.argv[2] == 'apt':
    facts['apt.http_repository_configured'] = any(i.uri.startswith('http:') for i in sources.list)
print(json.dumps(facts))
"""


def collect_apt():
    return collect_debian_package("apt", "apt")


def collect_shadow():
    return collect_debian_package("passwd", "shadow")


def collect_debian_package(binary, source):
    facts = collect_os_inventory().facts if sys.platform.startswith("linux") else {"host.platform": sys.platform}
    sources = "/etc/os-release"
    if facts.get("host.distribution.id") == "debian" and facts.get("host.distribution.version") == "13":
        result = subprocess.run(["/usr/bin/dpkg-query", "-W",
                                 "-f=${db:Status-Status}\t${Version}\t${source:Package}\t${source:Version}", binary],
                                capture_output=True, text=True, timeout=5)
        sources += " + dpkg-query"
        fields = result.stdout.rstrip("\n").split("\t")
        if source != "apt" and (result.returncode == 1 or
                (result.returncode == 0 and fields[0] in {"not-installed", "config-files"})):
            facts[source + ".installed"] = False
        if result.returncode == 0 and len(fields) == 4 and fields[0] == "installed" and fields[2] == source:
            facts.update({source + ".version": fields[1] if source == "apt" else fields[3], source + ".origin": "unknown",
                          source + ".binary_package": binary, source + ".binary_version": fields[1]})
            try:
                output = subprocess.check_output(["/usr/bin/python3", "-I", "-c", _CACHE_QUERY, fields[1], binary, source],
                                                 stderr=subprocess.DEVNULL, text=True, timeout=15)
                facts.update(json.loads(output))
                sources += " + local APT cache"
            except (OSError, subprocess.SubprocessError, ValueError):
                pass
        if source == "shadow":
            facts["accountsservice.package_status"] = "unknown"
            try:
                context = subprocess.run(["/usr/bin/dpkg-query", "-W", "-f=${db:Status-Status}", "accountsservice"],
                                         capture_output=True, text=True, timeout=5)
                if context.returncode == 0:
                    facts["accountsservice.package_status"] = context.stdout.strip()
                elif context.returncode == 1:
                    facts["accountsservice.package_status"] = "not-installed"
            except (OSError, subprocess.TimeoutExpired):
                pass
    return Collection(f"debian_{source}_inventory@1.0", facts, sources)
