"""Read installed vendor browser package records using the host's python-apt."""

import json
import re
import subprocess
import sys
from pathlib import Path

from .collectors import Collection


BROWSERS = {
    "chrome": ("google-chrome-stable", "dl.google.com", r"(\d+(?:\.\d+){3})-\d+"),
    "firefox": ("firefox", "packages.mozilla.org", r"(\d+\.\d+(?:\.\d+)?)(?:~build\d+)?(?:-\d+)?"),
}

_QUERY = """
import apt, json, sys
cache = apt.Cache()
package, site, related = sys.argv[1:]
version = cache[package].installed if package in cache else None
facts = {"status": "absent"}
if version is not None:
    origins = [o for o in version.origins if o.site]
    vendor = bool(origins) and all(o.trusted and o.site == site for o in origins)
    facts = {"status": "vendor" if vendor else "unknown", "package_version": version.version}
if related in cache and cache[related].installed is not None:
    facts["related_version"] = cache[related].installed.version
print(json.dumps(facts))
"""


def collect_browser(name):
    package, site, pattern = BROWSERS[name]
    related, label, target = ("firefox-esr", "Firefox ESR", "Firefox Release") if name == "firefox" else (
        "chromium", "Chromium", "Google Chrome Stable")
    facts = {name + ".package": package, name + ".status": "unknown"}
    source = "local APT cache"
    if sys.platform != "linux" or not Path("/var/lib/dpkg/status").is_file():
        facts[name + ".status"] = "outside-scope"
    else:
        try:
            output = subprocess.check_output(
                ["/usr/bin/python3", "-I", "-c", _QUERY, package, site, related],
                text=True, stderr=subprocess.DEVNULL, timeout=20,
            )
            record = json.loads(output)
            facts[name + ".status"] = record["status"]
            if "related_version" in record:
                version = record["related_version"]
                facts[related + ".binary_version"] = version
                facts[name + ".detail"] = f"{label} {version} detected. This rule covers {target} only."
            if "package_version" in record:
                raw = record["package_version"]
                facts[name + ".package_version"] = raw
                match = re.fullmatch(pattern, raw)
                if match and record["status"] == "vendor":
                    facts[name + ".version"] = match[1]
        except (OSError, subprocess.SubprocessError, ValueError):
            facts[name + ".detail"] = "Could not read installed package and origin from the host APT cache."
    return Collection(name + "_inventory@1.0", facts, source)
