"""Score and traffic light from the findings."""

from __future__ import annotations

from typing import Any

from .const import SEVERITIES, SIDES
from .model.finding import Finding


def deduction(open_items: list[Finding], budgets: dict[str, int]) -> int:
    """Points lost. Every severity has a budget (50 critical, 30 high, 15 medium, 5 low).

    Each finding costs its weight, a fifth of the budget (10, 6, 3, 1); a severity never costs more than its budget.
    The result depends only on the findings, not on the scope of the run, so two systems can be compared.
    """
    return sum(
        min(budget, sum(finding.weight for finding in open_items if finding.severity == severity))
        for severity, budget in budgets.items()
    )


def _rate(findings: list[Finding], budgets: dict[str, int], green_min: int, yellow_min: int) -> dict[str, Any]:
    """Score, traffic light and counts for a set of results."""
    open_items = [f for f in findings if f.status == "finding"]
    counts = {sev: sum(1 for f in open_items if f.severity == sev) for sev in SEVERITIES}
    score = max(0, 100 - deduction(open_items, budgets))
    if counts["critical"]:
        light, reason = "red", "severity"
    elif score < yellow_min:
        light, reason = "red", "score"
    elif counts["high"]:
        light, reason = "yellow", "severity"
    elif score < green_min:
        light, reason = "yellow", "score"
    else:
        light, reason = "green", "severity"
    return {
        "score": score,
        "light": light,
        "light_reason": reason,
        "counts": counts,
        # info items are notes, not findings
        "findings": sum(counts[s] for s in SEVERITIES[:4]),
    }


def _total(
    open_items: list[Finding],
    outside: dict[str, Any],
    budgets: dict[str, int],
    green_min: int,
    yellow_min: int,
    factors: tuple[float, float],
) -> dict[str, Any]:
    """The whole: outside score as a share, times 100 minus a part of what the rest costs.

    factors: part of the deduction that counts when the outside was checked completely, and when not.
    With a green, complete outside a finding of the rest moves the light one step less.
    """
    rest = [f for f in open_items if f.side != "outside"]
    counts = {sev: sum(1 for f in open_items if f.severity == sev) for sev in SEVERITIES}
    inner = {sev: sum(1 for f in rest if f.severity == sev) for sev in ("critical", "high")}
    factor = factors[0] if outside["complete"] else factors[1]
    score = int(outside["score"] / 100 * (100 - factor * deduction(rest, budgets)) + 0.5)
    calm = outside["light"] == "green" and outside["complete"]
    if outside["counts"]["critical"] or (inner["critical"] and not calm):
        light, reason = "red", "severity"
    elif score < yellow_min:
        light, reason = "red", "score"
    elif inner["critical"]:
        light, reason = "yellow", "relieved"
    elif outside["counts"]["high"] or (inner["high"] and not calm):
        light, reason = "yellow", "severity"
    elif score < green_min:
        light, reason = "yellow", "score"
    else:
        light, reason = "green", "relieved" if inner["high"] else "severity"
    return {
        "score": score,
        "light": light,
        "light_reason": reason,
        "counts": counts,
        "findings": sum(counts[s] for s in SEVERITIES[:4]),
        "inside_factor": factor,
    }


def summarize(
    findings: list[Finding],
    total_checks: int,
    budgets: dict[str, int],
    *,
    green_min: int = 90,
    yellow_min: int = 75,
    inside_factor: float = 0.5,
    inside_factor_open: float = 0.75,
) -> dict[str, Any]:
    """Score and traffic light, for each side and for the whole.

    A side (outside, inside): 100 minus the points lost in each severity. Red: a critical finding or fewer than
    yellow_min points. Yellow: a high finding or fewer than green_min points.
    The whole: see _total.
    """
    open_items = [f for f in findings if f.status == "finding"]
    by_status = {
        status: len({f.check_id for f in findings if f.status == status})
        for status in ("ok", "not_checked", "not_applicable")
    }
    with_finding = len({f.check_id for f in open_items})
    sides = {}
    for side in SIDES:
        own = [f for f in findings if f.side == side]
        open_checks = len({f.check_id for f in own if f.status == "not_checked"})
        sides[side] = {
            **_rate(own, budgets, green_min, yellow_min),
            "checks_total": len({f.check_id for f in own}),
            "checks_not_checked": open_checks,
            # a side is shown green only when all of its checks ran
            "complete": open_checks == 0,
        }
    return {
        **_total(open_items, sides["outside"], budgets, green_min, yellow_min, (inside_factor, inside_factor_open)),
        "sides": sides,
        "checks_total": total_checks,
        "checks_with_finding": with_finding,
        "checks_ok": by_status["ok"],
        "checks_not_checked": by_status["not_checked"],
        "checks_not_applicable": by_status["not_applicable"],
    }
