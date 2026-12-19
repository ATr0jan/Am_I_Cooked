"""Pinned vendor advisory facts used by collectors.

This is deliberately small and explicit. It is an input snapshot, not a
replacement for a future signed advisory feed.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class VendorStatus:
    status: str
    source: str
    observed_at: str


DEBIAN_STATUS = {
    ("debian", "13", "python3-cryptography", "CVE-2026-69249"): VendorStatus(
        "vulnerable",
        "https://security-tracker.debian.org/tracker/CVE-2026-69249",
        "2026-12-17",
    )
}


def get_debian_status(
    distribution: str, version: str, package: str, cve: str | None
) -> VendorStatus | None:
    if not cve:
        return None
    return DEBIAN_STATUS.get((distribution, version, package, cve))
