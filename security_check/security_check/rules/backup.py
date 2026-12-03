"""Backups: BAK-01 .. BAK-04."""

from __future__ import annotations

from datetime import datetime

from ..model.finding import Finding
from . import Ctx, rule


def _day(iso: str | None) -> str:
    return iso[:10] if iso else "-"


@rule("BAK-01")
def backup_encryption(ctx: Ctx) -> list[Finding]:
    backup = ctx.facts.get("backup")
    if backup is None:
        return [ctx.not_checked("BAK-01", "file_missing", file=".storage/backup")]
    if not backup["automatic"]:
        return [ctx.not_applicable("BAK-01", "no_backup_config")]
    if not backup["password_set"]:
        return [ctx.finding("BAK-01", "no_password", "high")]
    agents = backup["agents"]
    open_agents = [a["id"] for a in agents if not a["protected"]]
    if open_agents:
        return [
            ctx.finding(
                "BAK-01",
                "agent_unprotected",
                "medium",
                affected=open_agents,
                agents=", ".join(open_agents),
                n=len(open_agents),
                total=len(agents),
            )
        ]
    return [ctx.ok("BAK-01", n=len(agents))]


@rule("BAK-03")
def backup_age(ctx: Ctx) -> list[Finding]:
    backup = ctx.facts.get("backup")
    if backup is None:
        return [ctx.not_checked("BAK-03", "file_missing", file=".storage/backup")]
    results: list[Finding] = []
    scheduled = backup["automatic"] and backup["schedule_recurrence"] not in (None, "never")
    age = backup["age_days"]
    if age is None:
        results.append(ctx.finding("BAK-03", "never", "high"))
    elif age > ctx.th["backup_max_age_days"]:
        results.append(ctx.finding("BAK-03", "stale", "high", days=age, date=_day(backup["last_completed"])))
    if not scheduled:
        results.append(ctx.finding("BAK-03", "no_schedule", "medium"))
    elif backup["last_attempted"] and backup["last_completed"]:
        gap = datetime.fromisoformat(backup["last_attempted"]) - datetime.fromisoformat(backup["last_completed"])
        if gap.total_seconds() > ctx.th["backup_failed_gap_hours"] * 3600:
            results.append(
                ctx.finding(
                    "BAK-03", "failed", "medium", attempted=_day(backup["last_attempted"]), date=_day(backup["last_completed"])
                )
            )
    copies = backup["retention_copies"]
    if isinstance(copies, int) and copies < ctx.th["backup_min_copies"]:
        results.append(ctx.finding("BAK-03", "few_copies", "low", copies=copies))
    return results or [ctx.ok("BAK-03", days=age, copies=copies if copies is not None else ctx.texts.t("ui.all"))]


@rule("BAK-02")
def backup_targets(ctx: Ctx) -> list[Finding]:
    backup = ctx.facts.get("backup")
    if backup is None:
        return [ctx.not_checked("BAK-02", "file_missing", file=".storage/backup")]
    if not backup["automatic"]:
        return [ctx.not_applicable("BAK-02", "no_backup_config")]
    agents = [a["id"] for a in backup["agents"]]
    listed = ", ".join(agents) or "-"
    if not [a for a in agents if a != "hassio.local"]:
        return [ctx.finding("BAK-02", "local_only", "medium", agents=listed)]
    offsite = set(ctx.rules["backup_offsite_agents"])
    away = [a for a in agents if a.split(".", 1)[0] in offsite]
    if not away:
        return [ctx.finding("BAK-02", "no_offsite", "low", agents=listed, n=len(agents))]
    return [ctx.ok("BAK-02", n=len(agents), away=len(away))]


@rule("BAK-04")
def backup_content(ctx: Ctx) -> list[Finding]:
    backup = ctx.facts.get("backup")
    if backup is None:
        return [ctx.not_checked("BAK-04", "file_missing", file=".storage/backup")]
    if not backup["automatic"]:
        return [ctx.not_applicable("BAK-04", "no_backup_config")]
    included = ctx.texts.t("ui.yes") if backup["include_database"] else ctx.texts.t("ui.no")
    return [ctx.ok("BAK-04", database=included)]
