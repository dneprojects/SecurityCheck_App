"""Configuration and secrets: CFG-01 .. CFG-05, CFG-08."""

from __future__ import annotations

from ..model.finding import Finding
from . import Ctx, rule

_MAX_LISTED = 8


def _detail(ctx: Ctx, hits: list[dict]) -> str:
    """File, line, key and length of the first hits; never a value."""
    parts = [ctx.texts.t("ui.yaml_hit", **h) for h in hits[:_MAX_LISTED]]
    if len(hits) > _MAX_LISTED:
        parts.append(ctx.texts.t("ui.and_more", n=len(hits) - _MAX_LISTED))
    return "; ".join(parts)


@rule("CFG-01")
def yaml_secrets(ctx: Ctx) -> list[Finding]:
    info = ctx.facts["yaml"]
    if not info["available"]:
        return [ctx.not_checked("CFG-01", "file_missing", file="configuration.yaml")]
    hits = ctx.facts["yaml_findings"]
    groups = (
        ("plain", "high", [h for h in hits if h["kind"] in ("plain", "token_value")]),
        ("commented", "medium", [h for h in hits if h["kind"] == "commented"]),
        ("contact", "low", [h for h in hits if h["kind"] in ("phone", "email")]),
    )
    results = [
        ctx.finding(
            "CFG-01",
            key,
            severity,
            affected=sorted({h["file"] for h in found}),
            n=len(found),
            detail=_detail(ctx, found),
        )
        for key, severity, found in groups
        if found
    ]
    return results or [ctx.ok("CFG-01", files=info["files_scanned"])]


@rule("CFG-03")
def zha_unsecured_rejoins(ctx: Ctx) -> list[Finding]:
    zigbee = ctx.facts["zigbee"]
    info = ctx.facts["yaml"]
    if info["available"] and not info["parsed"]:
        return [ctx.not_checked("CFG-03", "yaml_error")]
    results = []
    if zigbee["key_in_clear"]:
        results.append(ctx.finding("CFG-03", "key_in_clear", "low", source="configuration.yaml"))
    if zigbee["unsecured_rejoins"]:
        # bellows sets this bit by default from EZSP 8 on: a note, not a weakness
        results.append(ctx.finding("CFG-03", "unsecured_rejoins", "info", source="configuration.yaml"))
    if results:
        return results
    if not zigbee["zha_present"]:
        return [ctx.not_applicable("CFG-03", "no_zha")]
    return [ctx.ok("CFG-03")]


@rule("CFG-02")
def secrets_file(ctx: Ctx) -> list[Finding]:
    info = ctx.facts["yaml"]
    if not info["available"]:
        return [ctx.not_checked("CFG-02", "file_missing", file="configuration.yaml")]
    refs = info["secret_refs"]
    plain = sum(1 for h in ctx.facts["yaml_findings"] if h["kind"] in ("plain", "token_value"))
    if refs and not info["secrets_yaml_exists"]:
        return [ctx.finding("CFG-02", "missing", "info", n=refs)]
    if plain and not refs:
        return [ctx.finding("CFG-02", "unused", "info", n=plain)]
    return [ctx.ok("CFG-02", n=refs)]


@rule("CFG-04")
def proxy_settings(ctx: Ctx) -> list[Finding]:
    http = ctx.facts["http"]
    info = ctx.facts["yaml"]
    if http["source"] == "default" and info["available"] and not info["parsed"]:
        return [ctx.not_checked("CFG-04", "yaml_error")]
    if not http["use_x_forwarded_for"]:
        return [ctx.ok("CFG-04")]
    params = {"n": http["trusted_proxies_count"], "source": http["source"]}
    if http["trusted_proxies_any"]:
        return [ctx.finding("CFG-04", "any_proxy", "critical", **params)]
    if http["trusted_proxies_count"] == 0:
        return [ctx.finding("CFG-04", "no_proxies", "high", **params)]
    if http["trusted_proxies_wide"]:
        return [ctx.finding("CFG-04", "wide_proxy", "medium", wide=http["trusted_proxies_wide"], **params)]
    return [ctx.ok("CFG-04")]


@rule("CFG-05")
def cors_and_frames(ctx: Ctx) -> list[Finding]:
    http = ctx.facts["http"]
    info = ctx.facts["yaml"]
    if http["source"] == "default" and info["available"] and not info["parsed"]:
        return [ctx.not_checked("CFG-05", "yaml_error")]
    results: list[Finding] = []
    if http["cors_any_origin"]:
        results.append(ctx.finding("CFG-05", "cors_any", "medium", source=http["source"]))
    if not http["use_x_frame_options"]:
        results.append(ctx.finding("CFG-05", "no_frame_protection", "low", source=http["source"]))
    return results or [ctx.ok("CFG-05")]


@rule("CFG-08")
def open_repairs(ctx: Ctx) -> list[Finding]:
    repairs = ctx.facts.get("repairs")
    if repairs is None:
        return [ctx.not_checked("CFG-08", "file_unreadable", file=".storage/repairs.issue_registry")]
    keywords = [k.lower() for k in ctx.rules["repair_security_keywords"]]
    security, other = [], []
    for row in repairs["open"]:
        text = f"{row['domain']}: {row['key']}"
        label = f"{text} ({row['count']}×)" if row["count"] > 1 else text
        (security if any(k in text.lower() for k in keywords) else other).append((label, row["count"]))
    results: list[Finding] = []
    if security:
        results.append(
            ctx.finding(
                "CFG-08", "security", "medium", affected=[label for label, _ in security], n=sum(c for _, c in security)
            )
        )
    if other:
        listed = [label for label, _ in other[:_MAX_LISTED]]
        if len(other) > _MAX_LISTED:
            listed.append(ctx.texts.t("ui.and_more", n=len(other) - _MAX_LISTED))
        results.append(ctx.finding("CFG-08", "open", "info", affected=listed, n=sum(c for _, c in other)))
    return results or [ctx.ok("CFG-08", dismissed=repairs["dismissed"])]
