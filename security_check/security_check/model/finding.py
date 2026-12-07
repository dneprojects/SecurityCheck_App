"""Result of one check."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from ..const import SEVERITIES


@dataclass
class Finding:
    check_id: str
    status: str  # ok | finding | not_checked | not_applicable
    severity: str = "info"
    key: str = ""  # text variant, e.g. "no_mfa"
    title: str = ""
    evidence: str = ""
    risk: str = ""
    recommendation: str = ""
    affected: list[str] = field(default_factory=list)
    reason: str = ""  # for not_checked / not_applicable
    ha_path: str | None = None
    references: list[str] = field(default_factory=list)
    links: list[dict[str, str]] = field(default_factory=list)  # label, href: pages of the affected devices
    accepted: list[str] = field(default_factory=list)  # entries the user marked as harmless; they do not count
    entries: list[dict[str, Any]] = field(default_factory=list)  # id, label, accepted, href: what the user can mark
    # filled by the runner from the catalog
    id: str = ""
    group: str = ""
    side: str = ""  # outside | inside | empty: counts in the total only
    effort: str = ""
    weight: int = 0
    fix: dict[str, Any] = field(default_factory=dict)
    rule_version: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def shift(severity: str, steps: int) -> str:
    """Raise (positive) or lower (negative) a severity, clamped to critical..low."""
    order = SEVERITIES[:4]  # info is not part of the scale
    if severity not in order:
        return severity
    idx = order.index(severity) - steps
    return order[max(0, min(len(order) - 1, idx))]


def worst(severities: list[str]) -> str:
    return min(severities, key=SEVERITIES.index) if severities else "info"
