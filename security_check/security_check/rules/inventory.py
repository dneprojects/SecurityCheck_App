"""Checks against the tables of the rule bundle and the size of the system: LAN-04, LAN-05, RTR-03, GEN-01, GEN-02, CFG-06, CFG-07."""

from __future__ import annotations

from datetime import date
from typing import Any

from ..model.finding import Finding, shift
from ..tables import default_password_hint, device_matches, fixed_versions, judge_device, older, parse_device_version
from . import Ctx, Entry, rule


def _device_label(device: dict[str, Any]) -> str:
    text = f"{device['manufacturer']} {device['model'] or device['model_id']}"
    if device["sw_version"]:
        text += f", {device['sw_version']}"
    return f"{text} ({device['count']}×)" if device["count"] > 1 else text


@rule("LAN-04")
def devices_against_cve_table(ctx: Ctx) -> list[Finding]:
    devices = ctx.facts["devices"]
    if devices is None:
        return [ctx.not_checked("LAN-04", "file_missing", file=".storage/core.device_registry")]
    entries = ctx.rules["tables"]["cve"]["devices"]
    if not entries:
        return [ctx.not_checked("LAN-04", "table_empty")]
    results: list[Finding] = []
    merged: dict[tuple[str, str], Finding] = {}  # several lines of the table can describe one vulnerability
    for entry in entries:
        hits: dict[str, list[str]] = {"affected": [], "possible": []}
        for device in devices["models"]:
            verdict = judge_device(entry, device)
            if verdict:
                hits[verdict].append(_device_label(device))
        for verdict, labels in hits.items():
            if not labels:
                continue
            known = merged.get((entry["id"], verdict))
            if known:
                known.affected += [label for label in labels if label not in known.affected]
                continue
            severity = entry["severity"]
            if verdict == "possible":  # unknown firmware: one step lower and never above medium
                severity = shift(severity, -1)
                severity = "medium" if severity in ("critical", "high") else severity
            fixed = " / ".join(fixed_versions(entry["match"]))
            results.append(
                merged.setdefault(
                    (entry["id"], verdict),
                    ctx.table_finding(
                        "LAN-04",
                        verdict,
                        severity,
                        title=ctx.texts.t(f"findings.LAN-04.{verdict}.title", title=entry["title_de"]),
                        evidence=ctx.texts.t(f"findings.LAN-04.{verdict}.evidence", id=entry["id"], fixed=fixed or "?"),
                        risk=ctx.texts.t(f"findings.LAN-04.{verdict}.risk"),
                        recommendation=entry["advice_de"],
                        affected=labels,
                        references=[entry["source"]],
                    ),
                )
            )
    limit = ctx.th["cve_max_findings"]
    if len(results) > limit:  # worst first, the rest is summarised
        order = ["critical", "high", "medium", "low", "info"]
        results.sort(key=lambda f: order.index(f.severity))
        rest = results[limit:]
        results = results[:limit]
        results.append(ctx.finding("LAN-04", "more", "info", n=len(rest)))
    return results or [ctx.ok("LAN-04", n=len(devices["models"]), entries=len(entries))]


@rule("LAN-05")
def default_password_hints(ctx: Ctx) -> list[Finding]:
    entries = ctx.rules["tables"]["defaults"]
    if not entries:
        return [ctx.not_checked("LAN-05", "table_empty")]
    hits: dict[str, list[Entry]] = {}
    pages = 0
    for host in ctx.facts["lan"]["hosts"]:
        seen: set[str] = set()
        for port in host["ports"]:
            http = port["http"]
            if not http:
                continue
            pages += 1
            for entry in entries:
                if entry["device_de"] not in seen and default_password_hint(entry, http["title"], http["server"]):
                    seen.add(entry["device_de"])
                    hits.setdefault(entry["device_de"], []).append(
                        Entry(
                            host["ip"],
                            [port["port"]],
                            ctx.label(host["ip"], None, entry["note_de"]),
                            "info",
                            ctx.link(host["ip"], port["port"]),
                        )
                    )
    if not hits:
        return [ctx.ok("LAN-05", n=pages)]
    open_kinds = sorted(kind for kind, items in hits.items() if not all(ctx.is_accepted("LAN-05", "hint", e) for e in items))
    entries = [item for items in hits.values() for item in items]
    return [ctx.listed("LAN-05", "hint", entries, kinds=", ".join(open_kinds or sorted(hits)))]


def _router_candidates(ctx: Ctx) -> list[dict[str, Any]]:
    """Router model and firmware from the Fritz!Box query, else from the device registry."""
    tr064 = (ctx.facts.get("router") or {}).get("tr064") or {}
    if tr064.get("model") and tr064.get("software_version"):
        return [{"manufacturer": "AVM", "model": tr064["model"], "model_id": None, "sw_version": tr064["software_version"]}]
    return list((ctx.facts["devices"] or {}).get("models") or [])


@rule("RTR-03")
def router_firmware(ctx: Ctx) -> list[Finding]:
    table = ctx.rules["tables"]["cve"]["router_firmware"]
    if not table:
        return [ctx.not_checked("RTR-03", "table_empty")]
    outdated: list[str] = []
    current = 0
    unknown = 0
    for device in _router_candidates(ctx):
        for entry in table:
            if not device_matches(entry["match"], device):
                continue
            mode = entry.get("version_parse", "dotted")
            have = parse_device_version(device.get("sw_version"), mode)
            latest = parse_device_version(entry["latest"], mode)
            if have is None or latest is None:
                unknown += 1
            elif older(have, latest):
                outdated.append(f"{device['model']}: {device['sw_version']} → {entry['latest']}")
            else:
                current += 1
            break
    if outdated:
        return [ctx.finding("RTR-03", "outdated", "medium", affected=sorted(set(outdated)), n=len(set(outdated)))]
    if current:
        return [ctx.ok("RTR-03", n=current)]
    return [ctx.not_checked("RTR-03", "router_unknown" if not unknown else "router_no_version")]


@rule("GEN-02")
def cloud_dependencies(ctx: Ctx) -> list[Finding]:
    integrations = ctx.facts["integrations"]
    if integrations is None:
        return [ctx.not_checked("GEN-02", "file_missing", file=".storage/core.config_entries")]
    vendors = ctx.rules["tables"]["vendors"]
    if not vendors:
        return [ctx.not_checked("GEN-02", "table_empty")]
    used = {row["domain"] for row in integrations} | {c["domain"] for c in ctx.facts["custom_components"]}
    cloud: list[str] = []
    incidents: list[str] = []
    sources: list[str] = []
    for vendor in vendors:
        if not used & set(vendor["domains"]):
            continue
        if vendor["cloud"] == "required":
            cloud.append(f"{vendor['vendor']}: {vendor['note_de']}")
        for incident in vendor.get("incidents", []):
            incidents.append(f"{vendor['vendor']} ({incident['year']}): {incident['text_de']}")
            sources.append(incident["source"])
    results: list[Finding] = []
    if cloud:
        results.append(ctx.finding("GEN-02", "cloud", "info", affected=cloud, n=len(cloud)))
    if incidents:
        finding = ctx.finding("GEN-02", "incidents", "info", affected=incidents, n=len(incidents))
        finding.references = sources[:10]
        results.append(finding)
    return results or [ctx.ok("GEN-02", n=len(used))]


def _months_since(day: str | None, today: date) -> int | None:
    try:
        then = date.fromisoformat(str(day)[:10])
    except ValueError:
        return None
    return (today.year - then.year) * 12 + today.month - then.month - (1 if today.day < then.day else 0)


def _update_open(installed: str | None, latest: str | None) -> bool:
    """A newer version exists. A pre-release ahead of the latest release is not outdated."""
    if not installed or not latest:
        return False
    have = parse_device_version(installed, "dotted")
    newest = parse_device_version(latest, "dotted")
    if have is not None and newest is not None:
        return older(have, newest)
    return installed.strip().lstrip("vV") != latest.strip().lstrip("vV")


@rule("CFG-06")
def custom_components(ctx: Ctx) -> list[Finding]:
    components = ctx.facts["custom_components"]
    if not components:
        return [ctx.not_applicable("CFG-06", "no_custom_components")]
    stale_after = ctx.th["component_stale_months"]
    today = ctx.now.date()
    groups: dict[str, list[str]] = {"critical": [], "outdated": [], "stale": [], "unmanaged": []}
    for item in components:
        online = item["online"] or {}
        latest = item["latest_version"] or online.get("latest_version")
        updated = item["last_updated"] or online.get("published")
        age = _months_since(updated, today)
        if item["critical"]:
            groups["critical"].append(item["domain"])
        elif _update_open(item["version"], latest):
            groups["outdated"].append(f"{item['domain']}: {item['version']} → {latest}")
        elif age is not None and age >= stale_after:
            groups["stale"].append(f"{item['domain']} ({updated})")
        elif not item["repository"] and not item["online"]:
            groups["unmanaged"].append(item["domain"])
    severities = {"critical": "high", "outdated": "medium", "stale": "medium", "unmanaged": "info"}
    results = [
        ctx.finding("CFG-06", key, severities[key], affected=names, n=len(names), months=stale_after)
        for key, names in groups.items()
        if names
    ]
    return results or [ctx.ok("CFG-06", n=len(components))]


@rule("CFG-07")
def unencrypted_integrations(ctx: Ctx) -> list[Finding]:
    integrations = ctx.facts["integrations"]
    if integrations is None:
        return [ctx.not_checked("CFG-07", "file_missing", file=".storage/core.config_entries")]
    results: list[Finding] = []
    esphome = ctx.facts["esphome"] or {"entries": 0, "encrypted": 0}
    plain = esphome["entries"] - esphome["encrypted"]
    if plain > 0:
        results.append(ctx.finding("CFG-07", "esphome_plain", "medium", n=plain, total=esphome["entries"]))
    no_verify = [row["domain"] for row in integrations if row["verify_ssl_off"]]
    if no_verify:
        results.append(ctx.finding("CFG-07", "no_verify", "low", affected=no_verify, n=len(no_verify)))
    return results or [ctx.ok("CFG-07", n=len(integrations))]


@rule("GEN-01")
def size_of_the_system(ctx: Ctx) -> list[Finding]:
    integrations = ctx.facts["integrations"]
    if integrations is None:
        return [ctx.not_checked("GEN-01", "file_missing", file=".storage/core.config_entries")]
    addons = ctx.facts.get("addons")
    params = {
        "integrations": len(integrations),
        "custom": len(ctx.facts["custom_components"]),
        "devices": (ctx.facts.get("devices") or {}).get("total", 0),
        # apps are only known inside the app
        "apps": ctx.texts.t("ui.apps_count", n=len(addons)) if addons is not None else "",
    }
    if params["custom"] > ctx.th["custom_components_many"]:
        return [ctx.finding("GEN-01", "many_custom", "low", limit=ctx.th["custom_components_many"], **params)]
    return [ctx.ok("GEN-01", **params)]
