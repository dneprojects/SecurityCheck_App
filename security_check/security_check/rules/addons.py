"""Host and add-ons: ADD-01 .. ADD-10."""

from __future__ import annotations

from typing import Any

from ..model.finding import Finding, worst
from ..tables import older, parse_device_version
from . import Ctx, rule



def _started(ctx: Ctx, *kinds: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """(installed, running) add-ons of the given kinds."""
    installed = [a for a in ctx.facts["addons"] if a["kind"] in kinds and a["options_summary"] is not None]
    return installed, [a for a in installed if a["state"] == "started"]


def _open_ports(ctx: Ctx) -> list[dict[str, Any]]:
    return ctx.facts["host_ports"]["open"]


def _port_label(entry: dict[str, Any]) -> str:
    title = (entry.get("http") or {}).get("title")
    owner = entry.get("addon_name")
    text = f"{owner}: Port {entry['port']}" if owner else f"Port {entry['port']}"
    return f"{text} ({title})" if title else text


def _host_links(ctx: Ctx, entries: list[dict[str, Any]]) -> list[dict[str, str] | None]:
    """Pages on the Home Assistant host itself."""
    address = (ctx.facts.get("network") or {}).get("address")
    return [ctx.link(address, entry["port"], _port_label(entry)) for entry in entries]


@rule("ADD-01")
def ssh_addon(ctx: Ctx) -> list[Finding]:
    if ctx.facts["addons"] is None:
        return [ctx.not_checked("ADD-01", "endpoint_failed")]
    installed, running = _started(ctx, "ssh", "ssh_community")
    if not installed:
        return [ctx.not_applicable("ADD-01", "no_ssh_addon")]
    results: list[Finding] = []
    for addon in running:
        opts = addon["options_summary"]
        exposed = addon["host_network"] or any(p["host"] for p in addon["ports"] if p["container"] == 22)
        if opts["password_set"]:
            key, severity = ("password", "medium") if exposed else ("password_internal", "low")
            results.append(ctx.finding("ADD-01", key, severity, affected=[addon["name"]], keys=opts["keys"]))
        if opts["tcp_forwarding"]:
            results.append(ctx.finding("ADD-01", "forwarding", "low", affected=[addon["name"]]))
    return results or [ctx.ok("ADD-01", n=len(running))]


@rule("ADD-02")
def developer_ssh(ctx: Ctx) -> list[Finding]:
    if any(p["port"] == 22222 for p in _open_ports(ctx)):
        return [ctx.finding("ADD-02", "open", "medium")]
    return [ctx.ok("ADD-02")]


@rule("ADD-03")
def samba(ctx: Ctx) -> list[Finding]:
    if ctx.facts["addons"] is None:
        return [ctx.not_checked("ADD-03", "endpoint_failed")]
    installed, running = _started(ctx, "samba")
    if not installed:
        return [ctx.not_applicable("ADD-03", "no_samba")]
    if not running:
        return [ctx.not_applicable("ADD-03", "samba_stopped")]
    opts = running[0]["options_summary"]
    results: list[Finding] = []
    if not opts["password_set"]:
        results.append(ctx.finding("ADD-03", "no_password", "critical"))
    if opts["allow_hosts_wide"]:
        shares = opts["shares"]
        weak = not opts["password_set"] or opts["compatibility_mode"]
        results.append(
            ctx.finding(
                "ADD-03",
                "wide_hosts",
                "high" if weak else "medium",  # wide ranges with a password are the factory setting
                wide=opts["allow_hosts_wide"],
                total=opts["allow_hosts"],
                shares=", ".join(shares) if shares else ctx.texts.t("ui.all"),
            )
        )
    if opts["compatibility_mode"]:
        results.append(ctx.finding("ADD-03", "compat", "medium"))
    return results or [ctx.ok("ADD-03")]


@rule("ADD-04")
def observer(ctx: Ctx) -> list[Finding]:
    if any(p["port"] == 4357 for p in _open_ports(ctx)):
        return [ctx.finding("ADD-04", "open", "info")]
    return [ctx.ok("ADD-04")]


@rule("ADD-05")
def addon_rights(ctx: Ctx) -> list[Finding]:
    if ctx.facts["addons"] is None:
        return [ctx.not_checked("ADD-05", "endpoint_failed")]
    running = [a for a in ctx.facts["addons"] if a["state"] == "started"]
    limit = ctx.th["addon_rating_low"]
    severities = {"unprotected": "high", "full_access": "high", "low_rating": "high", "apparmor": "low"}
    groups: dict[str, list[str]] = {key: [] for key in severities}
    for addon in running:
        causes = [
            key
            for key, hit in (
                ("unprotected", not addon["protected"]),
                ("full_access", addon["full_access"] or addon["docker_api"]),
                ("low_rating", addon["rating"] is not None and addon["rating"] <= limit),
                ("apparmor", addon["apparmor"] == "disable"),
            )
            if hit
        ]
        if not causes:
            continue
        # one finding per add-on: the causes follow from each other and must not add up
        label = addon["name"]
        if causes[1:]:
            also = ", ".join(ctx.texts.t(f"ui.right_{key}", rating=addon["rating"]) for key in causes[1:])
            label = f"{label} ({ctx.texts.t('ui.also')}: {also})"
        groups[causes[0]].append(label)
    groups["host_network"] = [a["name"] for a in running if a["host_network"]]
    severities["host_network"] = "info"
    results = [
        ctx.finding("ADD-05", key, severities[key], affected=names, n=len(names), limit=limit)
        for key, names in groups.items()
        if names
    ]
    return results or [ctx.ok("ADD-05", n=len(running))]


@rule("ADD-06")
def updates(ctx: Ctx) -> list[Finding]:
    system = ctx.facts["system"]
    if system is None:
        return [ctx.not_checked("ADD-06", "endpoint_failed")]
    results: list[Finding] = []
    items: list[str] = []
    severities: list[str] = []
    core = system["core"]
    if core["update_available"]:
        behind = core["releases_behind"] or 0
        severities.append("high" if behind >= ctx.th["core_releases_behind_high"] else "medium")
        items.append(f"Core {core['version']} → {core['version_latest']}")
    if system["os"] and system["os"]["update_available"]:
        severities.append("medium")
        items.append(f"OS {system['os']['version']} → {system['os']['version_latest']}")
    if system["supervisor"]["update_available"]:
        severities.append("medium")
        items.append("Supervisor")
    if items:
        results.append(ctx.finding("ADD-06", "system", worst(severities), affected=items, n=len(items)))
    versions = {
        "core": core["version"],
        "os": (system["os"] or {}).get("version"),
        "supervisor": system["supervisor"]["version"],
    }
    known = []
    for entry in ctx.rules["tables"]["cve"]["homeassistant"]:
        have = parse_device_version(versions.get(entry["component"]), "dotted")
        fixed = parse_device_version(entry["fixed_in"], "dotted")
        if have and fixed and older(have, fixed):
            known.append(entry)
    if known:
        finding = ctx.finding(
            "ADD-06",
            "known_vuln",
            worst([entry["severity"] for entry in known]),
            affected=[ctx.texts.t("ui.fixed_in", id=e["id"], title=e["title_de"], version=e["fixed_in"]) for e in known],
            n=len(known),
        )
        finding.references = [entry["source"] for entry in known][:10]
        results.append(finding)
    addons = ctx.facts["addons"] or []
    outdated = [a for a in addons if a["update_available"]]
    if outdated:
        results.append(
            ctx.finding(
                "ADD-06", "addons", "medium", affected=[a["name"] for a in outdated], n=len(outdated), total=len(addons)
            )
        )
    channel = system["supervisor"]["channel"]
    if channel and channel != "stable":
        results.append(ctx.finding("ADD-06", "channel", "low", channel=channel))
    if not system["supervisor"]["auto_update"]:
        results.append(ctx.finding("ADD-06", "auto_update", "low"))
    return results or [ctx.ok("ADD-06", n=len(addons))]


@rule("ADD-07")
def addon_ports_without_login(ctx: Ctx) -> list[Finding]:
    owned = [p for p in _open_ports(ctx) if p["addon"]]
    open_pages = [p for p in owned if p["http"] and p["http"]["auth"] == "none"]
    streams = [p for p in open_pages if p["port"] in ctx.rules["stream_ports"]]
    ingress = [p for p in open_pages if p["ingress"] and p not in streams]
    other = [p for p in open_pages if p not in streams and p not in ingress]
    unclear = [p for p in owned if p["http"] and p["http"]["auth"] == "unclear"]
    results: list[Finding] = []
    for key, severity, group in (
        ("stream", "high", streams),
        ("ingress", "medium", ingress),
        ("open", "medium", other),
        ("unclear", "info", unclear),
    ):
        if group:
            results.append(
                ctx.finding(
                    "ADD-07", key, severity, affected=[_port_label(p) for p in group], links=_host_links(ctx, group), n=len(group)
                )
            )
    return results or [ctx.ok("ADD-07", n=len(owned))]


@rule("ADD-08")
def mqtt_anonymous(ctx: Ctx) -> list[Finding]:
    brokers = [p for p in _open_ports(ctx) if p["kind"] == "mqtt"]
    if not brokers:
        return [ctx.not_applicable("ADD-08", "no_mqtt")]
    anonymous = [p for p in brokers if p["mqtt_anonymous"] is True]
    if anonymous:
        return [ctx.finding("ADD-08", "anonymous", "high", affected=[f"Port {p['port']}" for p in anonymous])]
    if all(p["mqtt_anonymous"] is None for p in brokers):
        return [ctx.not_checked("ADD-08", "probe_unclear")]
    return [ctx.ok("ADD-08")]


@rule("ADD-09")
def mounts(ctx: Ctx) -> list[Finding]:
    listed = ctx.facts["mounts"]
    if listed is None:
        return [ctx.not_checked("ADD-09", "endpoint_failed")]
    if not listed:
        return [ctx.not_applicable("ADD-09", "no_mounts")]
    results: list[Finding] = []
    smb1 = [m for m in listed if m["type"] == "cifs" and m["smb_version"] == "1.0"]
    failed = [m for m in listed if m["state"] not in ("active", "")]
    nfs = [m for m in listed if m["type"] == "nfs"]
    if smb1:
        results.append(ctx.finding("ADD-09", "smb1", "medium", n=len(smb1)))
    if failed:
        results.append(ctx.finding("ADD-09", "failed", "low", n=len(failed), total=len(listed)))
    if nfs:
        results.append(ctx.finding("ADD-09", "nfs", "info", n=len(nfs)))
    return results or [ctx.ok("ADD-09", n=len(listed))]


@rule("ADD-10")
def supervisor_health(ctx: Ctx) -> list[Finding]:
    system = ctx.facts["system"]
    if system is None or system["resolution"] is None:
        return [ctx.not_checked("ADD-10", "endpoint_failed")]
    res = system["resolution"]
    results: list[Finding] = []
    if res["unhealthy"] or not system["supervisor"]["healthy"]:
        results.append(ctx.finding("ADD-10", "unhealthy", "high", reasons=", ".join(res["unhealthy"]) or "-"))
    if res["unsupported"] or not system["supervisor"]["supported"]:
        results.append(ctx.finding("ADD-10", "unsupported", "medium", reasons=", ".join(res["unsupported"]) or "-"))
    if res["issues"]:
        results.append(ctx.finding("ADD-10", "issues", "info", n=res["issues"]))
    return results or [ctx.ok("ADD-10")]
