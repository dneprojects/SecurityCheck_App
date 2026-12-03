"""Matching of devices against the tables of a rule bundle."""

from __future__ import annotations

import re
from typing import Any


def parse_device_version(text: Any, mode: str) -> tuple[int, ...] | None:
    """Comparable form of a firmware string, None if it cannot be read.

    dotted:  first group of numbers joined by dots ("v3.0.0.2356_2306" -> 3.0.0.2356, "8.03" -> 8.3)
    numbers: every number in the text ("DSM 7.2.2-72806 Update 3" -> 7.2.2.72806.3)
    date:    first run of eight digits ("20230913-112003/1.14.0" -> 20230913)
    fritzos: last two numbers of the first dotted group ("154.08.51" with the hardware code and "8.51" -> 8.51)
    """
    if text is None or mode == "none":
        return None
    value = str(text)
    if mode == "numbers":
        parts = re.findall(r"\d+", value)[:6]
        return tuple(int(part) for part in parts) if parts else None
    if mode == "date":
        match = re.search(r"(?<!\d)(\d{8})(?!\d)", value)
        return (int(match.group(1)),) if match else None
    match = re.search(r"\d+(?:\.\d+)+", value) or re.search(r"\d+", value)
    if not match:
        return None
    parts = match.group(0).split(".")
    if mode == "fritzos":
        parts = parts[-2:]
    return tuple(int(part) for part in parts[:6])


def older(version: tuple[int, ...], limit: tuple[int, ...]) -> bool:
    size = max(len(version), len(limit))
    return version + (0,) * (size - len(version)) < limit + (0,) * (size - len(limit))


def _hit(pattern: str | None, *values: Any) -> bool:
    if pattern is None:
        return True
    return any(value and re.search(pattern, str(value)) for value in values)


def device_matches(match: dict[str, Any], device: dict[str, Any]) -> bool:
    """manufacturer must match; model is tried against model and model_id."""
    if not device.get("manufacturer") or not re.search(match["manufacturer"], str(device["manufacturer"])):
        return False
    return _hit(match.get("model"), device.get("model"), device.get("model_id"))


def fixed_versions(match: dict[str, Any]) -> list[str]:
    """sw_version_lt is one version, or one per release line of the vendor."""
    fixed = match.get("sw_version_lt")
    if fixed is None:
        return []
    return list(fixed) if isinstance(fixed, list) else [fixed]


def _against_lines(have: tuple[int, ...], limits: list[tuple[int, ...]]) -> str | None:
    """Several release lines, each with its own fix ("7.2.2-72806-11", "7.3.2-86009-6")."""
    same = [limit for limit in limits if limit[:3] == have[:3]]
    if same:
        return "affected" if older(have, min(same)) else None
    if not older(have, max(limits)):
        return None
    if older(have, min(limits)):
        return "affected"
    line = [limit for limit in limits if limit[:2] == have[:2]]
    if not line:
        return "possible"  # a line the advisory does not name
    # A later release of a fixed line has the fix, an earlier one needs the update.
    return None if any(not older(have, limit) for limit in line) else "affected"


def judge_device(entry: dict[str, Any], device: dict[str, Any]) -> str | None:
    """affected | possible | None (not this device, or already fixed)."""
    match = entry["match"]
    if not device_matches(match, device):
        return None
    unsure = False
    if match.get("hw_version"):
        if device.get("hw_version"):
            if not re.search(match["hw_version"], str(device["hw_version"])):
                return None
        else:
            unsure = True  # the fix depends on the hardware revision, which is unknown
    mode = match.get("version_parse", "none")
    fixed = fixed_versions(match)
    if not fixed:
        return "possible"  # the advisory names no fixed version
    have = parse_device_version(device.get("sw_version"), mode)
    limits = [limit for limit in (parse_device_version(text, mode) for text in fixed) if limit]
    if have is None or not limits:
        return "possible"  # firmware unknown
    if len(limits) == 1:
        verdict = "affected" if older(have, limits[0]) else None
    else:
        verdict = _against_lines(have, limits)
    return "possible" if verdict == "affected" and unsure else verdict


def default_password_hint(entry: dict[str, Any], title: str | None, server: str | None) -> bool:
    match = entry["match"]
    checks = [(match.get("title"), title), (match.get("server"), server)]
    used = [(pattern, value) for pattern, value in checks if pattern]
    return bool(used) and all(value and re.search(pattern, value) for pattern, value in used)
