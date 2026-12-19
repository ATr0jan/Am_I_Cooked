"""Versioned execution collectors shared by validation and assessment."""

from functools import lru_cache
from typing import Callable, Mapping

from .collectors import (
    Collection,
    collect_debian_packages,
    collect_os_inventory,
    collect_oracle_inventory,
    collect_python_package_inventory,
    collect_service_status,
    collect_ssh_effective_config,
)
from .browser_inventory import collect_browser
from .debian_apt import collect_apt, collect_shadow, collect_debian_package


Collector = Callable[[], Collection]


def default_collectors(rule: Mapping[str, object] | None = None) -> dict[str, Collector]:
    identifiers = [
        identifier
        for reference in (rule or {}).get("references", [])
        for identifier in reference.get("identifiers", [])
        if identifier.startswith("CVE-")
    ]
    package_cve = identifiers[0] if identifiers else None
    inventory = lru_cache(maxsize=1)(collect_oracle_inventory)
    return {
        "os_inventory@1.0": collect_os_inventory,
        "chrome_inventory@1.0": lambda: collect_browser("chrome"),
        "firefox_inventory@1.0": lambda: collect_browser("firefox"),
        "debian_apt_inventory@1.0": collect_apt,
        "debian_shadow_inventory@1.0": collect_shadow,
        "debian_firefox-esr_inventory@1.0": lambda: collect_debian_package("firefox-esr", "firefox-esr"),
        "debian_chromium_inventory@1.0": lambda: collect_debian_package("chromium", "chromium"),
        "debian_package_inventory@1.0": collect_debian_packages,
        "service_status@1.0": lambda: collect_service_status("openssh"),
        "ssh_effective_config@1.0": collect_ssh_effective_config,
        "python_package_inventory@1.0": lambda: collect_python_package_inventory(cve=package_cve),
        "oracle_inventory@1.0": inventory,
        "oracle_patch_inventory@1.0": lambda: Collection("oracle_patch_inventory@1.0",
            inventory().facts, inventory().source),
    }
