"""Remote access and cloud services: CLD-01 .. CLD-06."""

from __future__ import annotations

from ..model.finding import Finding, shift
from . import Ctx, rule

_ASSISTANT_NAMES = {"cloud.google_assistant": "Google Assistant", "cloud.alexa": "Alexa"}
_ENABLED_FLAG = {"cloud.google_assistant": "google_enabled", "cloud.alexa": "alexa_enabled"}


def _cloud_active(ctx: Ctx) -> dict | None:
    cloud = ctx.facts.get("cloud")
    if not cloud or cloud.get("logged_in") is False:
        return None
    return cloud


@rule("CLD-01")
def remote_ui(ctx: Ctx) -> list[Finding]:
    cloud = _cloud_active(ctx)
    if cloud is None:
        return [ctx.not_applicable("CLD-01", "no_cloud")]
    if cloud["remote_enabled"]:
        if ctx.answer("remote_access") == "no":
            return [ctx.finding("CLD-01", "remote_not_needed", "low")]
        return [ctx.finding("CLD-01", "remote_on", "info")]
    if cloud["remote_allow_remote_enable"]:
        return [ctx.finding("CLD-01", "remote_enable_allowed", "low")]
    return [ctx.ok("CLD-01")]


@rule("CLD-03")
def cloud_assistants(ctx: Ctx) -> list[Finding]:
    cloud = _cloud_active(ctx)
    if cloud is None:
        return [ctx.not_applicable("CLD-03", "no_cloud")]
    active = [a for a in ctx.rules["cloud_assistants"] if cloud.get(_ENABLED_FLAG[a])]
    if not active:
        return [ctx.not_applicable("CLD-03", "no_assistant")]
    if ctx.facts.get("assistants") is None:
        return [ctx.not_checked("CLD-03", "file_missing", file=".storage/core.entity_registry")]
    stats = {a: ctx.facts["assistants"].get(a, {"exposed": 0, "sensitive": {}}) for a in active}
    total = sum(s["exposed"] for s in stats.values())
    if total == 0:
        return [ctx.ok("CLD-03")]

    names = f" {ctx.texts.t('ui.and')} ".join(_ASSISTANT_NAMES[a] for a in active)
    detail = "; ".join(f"{_ASSISTANT_NAMES[a]}: {s['exposed']}" for a, s in stats.items())
    severity = "low" if total > ctx.th["exposed_many"] else "info"
    if ctx.answer("indoor_cameras") == "yes" and severity == "info":
        severity = "low"
    results = [ctx.finding("CLD-03", "assistant_on", severity, assistants=names, n=total, detail=detail)]

    sensitive: dict[str, int] = {}
    for item in stats.values():
        for domain, count in item["sensitive"].items():
            sensitive[domain] = sensitive.get(domain, 0) + count
    if sensitive:
        listed = ", ".join(f"{count} × {domain}" for domain, count in sorted(sensitive.items()))
        google_locks = stats.get("cloud.google_assistant", {}).get("sensitive", {})
        if not cloud["google_pin_set"] and any(d in google_locks for d in ("lock", "alarm_control_panel")):
            results.append(ctx.finding("CLD-03", "no_pin", "medium", detail=listed))
        else:
            sev = shift("low", 1) if ctx.answer("third_parties") == "yes" else "low"
            results.append(ctx.finding("CLD-03", "sensitive", sev, detail=listed))
    return results


@rule("CLD-02")
def own_external_address(ctx: Ctx) -> list[Finding]:
    urls = ctx.facts.get("urls")
    if urls is None:
        return [ctx.not_checked("CLD-02", "file_missing", file=".storage/core.config")]
    kind = urls["external_url"]
    # an address inside the home network or a VPN opens nothing to the internet
    if kind in ("none", "nabu_casa") or urls["external_host"] == "private":
        return [ctx.ok("CLD-02")]
    scheme = kind if kind in ("http", "https") else "?"
    return [ctx.finding("CLD-02", "own_url", "medium", scheme=scheme)]


@rule("CLD-04")
def ai_services(ctx: Ctx) -> list[Finding]:
    integrations = ctx.facts.get("integrations")
    if integrations is None:
        return [ctx.not_checked("CLD-04", "file_missing", file=".storage/core.config_entries")]
    known = set(ctx.rules["ai_cloud_domains"])
    used = {row["domain"] for row in integrations} | {c["domain"] for c in ctx.facts["custom_components"]}
    found = sorted(used & known)
    if not found:
        return [ctx.ok("CLD-04")]
    assist = (ctx.facts.get("assistants") or {}).get("conversation") or {"exposed": 0, "sensitive": {}}
    exposed = assist["exposed"]
    params = {"services": ", ".join(found), "n": exposed, "sensitive": sum(assist["sensitive"].values())}
    if exposed:
        return [ctx.finding("CLD-04", "with_entities", "low", affected=found, **params)]
    severity = "low" if ctx.answer("indoor_cameras") == "yes" else "info"
    return [ctx.finding("CLD-04", "service", severity, affected=found, **params)]


_ANALYTICS_ORDER = ("base", "usage", "statistics", "diagnostics", "snapshots")


@rule("CLD-05")
def usage_data(ctx: Ctx) -> list[Finding]:
    analytics = ctx.facts.get("analytics")
    if analytics is None:
        return [ctx.not_checked("CLD-05", "file_unreadable", file=".storage/core.analytics")]
    shared = [ctx.texts.t(f"ui.analytics_{kind}") for kind in _ANALYTICS_ORDER if analytics[kind]]
    if not shared:
        return [ctx.ok("CLD-05")]
    return [ctx.finding("CLD-05", "shared", "info", kinds=", ".join(shared))]


@rule("CLD-06")
def linked_instance(ctx: Ctx) -> list[Finding]:
    integrations = ctx.facts.get("integrations")
    if integrations is None:
        return [ctx.not_checked("CLD-06", "file_missing", file=".storage/core.config_entries")]
    domains = set(ctx.rules["instance_link_domains"])
    rows = [row for row in integrations if row["domain"] in domains]
    if not rows:
        return [ctx.not_applicable("CLD-06", "no_instance_link")]
    yes, no = ctx.texts.t("ui.yes"), ctx.texts.t("ui.no")
    plain = any(row["secure_off"] for row in rows)
    unverified = any(row["verify_ssl_off"] for row in rows)
    if plain or unverified:
        return [ctx.finding("CLD-06", "insecure", "medium", tls=no if plain else yes, verify=no if unverified else yes)]
    return [ctx.ok("CLD-06", n=sum(row["entries"] for row in rows))]
