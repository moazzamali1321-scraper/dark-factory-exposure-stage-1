"""The arithmetic of the spec: versions, ranges, names, fix-by days and weights."""
from __future__ import annotations

import re

VERSION_RE = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")

EXPLOITED_FACTOR = 10
OVERDUE_FACTOR = 5
# (severity floor, days to fix), highest floor first (spec §9).
FIX_BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))

Version = tuple  # (major, minor, patch)


def parse_version(text) -> Version | None:
    """A version as a comparable tuple, or None when `text` is not a version (spec §3)."""
    if not isinstance(text, str):
        return None
    found = VERSION_RE.fullmatch(text)
    if not found:
        return None
    return tuple(int(part) for part in found.groups())


def is_package(text) -> bool:
    """Whether `text` is a package name (spec §3)."""
    return isinstance(text, str) and PACKAGE_RE.fullmatch(text) is not None


def is_id(text) -> bool:
    """Whether `text` is a team, deployment or advisory id (spec §3)."""
    return isinstance(text, str) and ID_RE.fullmatch(text) is not None


def inside(version: Version, ranges) -> bool:
    """Whether `version` lies inside any of `ranges`, each (introduced, fixed) of parsed
    versions or None (spec §3)."""
    for introduced, fixed in ranges:
        if (introduced is None or version >= introduced) and (fixed is None or version < fixed):
            return True
    return False


def fix_by(opened_day: int, severity: int) -> int:
    """The fix-by day of an exposure opened on `opened_day` (spec §9)."""
    for floor, days in FIX_BANDS:
        if severity >= floor:
            return opened_day + days
    return opened_day + FIX_BANDS[-1][1]


def weight(criticality: int, severity: int, exploited_day, due: int, day: int) -> int:
    """An open exposure's weight on `day` (spec §11)."""
    exploited = exploited_day is not None and exploited_day <= day
    return (criticality * severity * (EXPLOITED_FACTOR if exploited else 1)
            * (OVERDUE_FACTOR if day > due else 1))
