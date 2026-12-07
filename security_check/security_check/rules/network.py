"""Network: host ports (NET-01..04), home network (LAN-01..03), router (RTR-01, RTR-02)."""

from __future__ import annotations

from typing import Any

from ..model.finding import Finding, shift, worst
from . import Ctx, rule
from .addons import _host_links, _port_label


def _open_ports(ctx: Ctx) -> list[dict[str, Any]]:
    return ctx.facts["host_ports"]["open"]


def _core_port(ctx: Ctx) -> int:
    system = ctx.facts.get("system") or {}
    return (system.get("core") or {}).get("port") or ctx.facts["http"]["server_port"]


def _mappings(ctx: Ctx, part: str | None = None) -> list[dict[str, Any]]:
    """Enabled port mappings from UPnP and/or TR-064."""
    router = ctx.facts.get("router") or {}
    result: list[dict[str, Any]] = []
    for name in (part,) if part else ("igd", "tr064"):
        section = router.get(name) or {}
        result.extend(m for m in section.get("mappings") or [] if m["enabled"])
    return result


def _to_core(ctx: Ctx, mapping: dict[str, Any]) -> bool:
    network = ctx.facts.get("network") or {}
    return mapping["internal_client"] == network.get("address") and mapping["internal_port"] == _core_port(ctx)


@rule("NET-01")
def host_open_ports(ctx: Ctx) -> list[Finding]:
    ports = _open_ports(ctx)
    control = {int(p) for p in ctx.rules["control_ports"]}
    floor = ctx.th["dynamic_port_min"]
    unassigned = [p for p in ports if p["label"] is None and p["addon"] is None]
    unknown = [p for p in unassigned if p["port"] < floor]
    dynamic = [p for p in unassigned if p["port"] >= floor]  # handed out anew at every start
    steering = [p for p in ports if p["port"] in control and p not in unassigned]
    results: list[Finding] = []
    if unknown:
        results.append(
            ctx.finding("NET-01", "unknown", "medium", affected=[f"Port {p['port']}" for p in unknown], n=len(unknown), total=len(ports))
        )
    if steering:
        severity = "high" if ctx.answer("third_parties") == "yes" else "medium"
        results.append(ctx.finding("NET-01", "control", severity, affected=[_port_label(p) for p in steering], n=len(steering)))
    if dynamic:
        results.append(
            ctx.finding("NET-01", "dynamic", "info", affected=[f"Port {p['port']}" for p in dynamic], n=len(dynamic), limit=floor)
        )
    return results or [ctx.ok("NET-01", n=len(ports))]


@rule("NET-02")
def host_web_without_login(ctx: Ctx) -> list[Finding]:
    pages = [p for p in _open_ports(ctx) if p["http"] and not p["addon"]]
    open_pages = [p for p in pages if p["http"]["auth"] == "none"]
    unclear = [p for p in pages if p["http"]["auth"] == "unclear"]
    results: list[Finding] = []
    if open_pages:
        streams = any(p["port"] in ctx.rules["stream_ports"] for p in open_pages)
        results.append(
            ctx.finding(
                "NET-02",
                "open",
                "high" if streams else "medium",
                affected=[_port_label(p) for p in open_pages],
                links=_host_links(ctx, open_pages),
                n=len(open_pages),
            )
        )
    if unclear:
        results.append(
            ctx.finding(
                "NET-02", "unclear", "info", affected=[_port_label(p) for p in unclear], links=_host_links(ctx, unclear), n=len(unclear)
            )
        )
    return results or [ctx.ok("NET-02", n=len(pages))]


@rule("NET-03")
def plain_http_from_outside(ctx: Ctx) -> list[Finding]:
    urls = ctx.facts.get("urls")
    system = ctx.facts.get("system")
    if urls is None:
        return [ctx.not_checked("NET-03", "file_missing", file=".storage/core.config")]
    if system is None:
        return [ctx.not_checked("NET-03", "endpoint_failed")]
    forwarded = any(_to_core(ctx, m) for m in _mappings(ctx))
    if forwarded and not system["core"]["ssl"]:
        return [ctx.finding("NET-03", "forward_plain", "critical", port=_core_port(ctx))]
    if urls["external_url"] == "http":
        return [ctx.finding("NET-03", "http_external", "high")]
    return [ctx.ok("NET-03")]


@rule("NET-04")
def flat_network(ctx: Ctx) -> list[Finding]:
    network, lan = ctx.facts["network"], ctx.facts["lan"]
    if network is None:
        return [ctx.not_checked("NET-04", "endpoint_failed")]
    others = [h for h in lan["hosts"] if not h["is_gateway"]]
    if len(others) < ctx.th["flat_network_hosts"]:
        return [ctx.ok("NET-04", n=len(others))]
    steps = int(ctx.answer("shared_network") == "yes") + int(network["prefix"] < 24)
    return [
        ctx.finding(
            "NET-04",
            "flat",
            shift("medium", steps),
            n=len(others),
            subnet=network["subnet"],
            shared=ctx.texts.t("ui." + ctx.answer("shared_network")),
        )
    ]


def _host_label(ctx: Ctx, host: dict[str, Any], port: dict[str, Any] | None = None, note: str | None = None) -> str:
    extra = note or (port and (port.get("http") or {}).get("title")) or None
    return ctx.label(host["ip"], None if port is None else f"{host['ip']}:{port['port']}", extra)


@rule("LAN-01")
def lan_inventory(ctx: Ctx) -> list[Finding]:
    hosts = [h for h in ctx.facts["lan"]["hosts"] if not h["is_gateway"]]
    unknown = [h for h in hosts if not h["known"]]
    if not unknown:
        return [ctx.ok("LAN-01", n=len(hosts))]
    return [ctx.finding("LAN-01", "unknown", "info", n=len(hosts), unknown=len(unknown))]


@rule("LAN-02")
def lan_web_without_login(ctx: Ctx) -> list[Finding]:
    keywords = ctx.rules["control_title_keywords"]
    streams = ctx.rules["stream_ports"]
    plain: list[str] = []
    sensitive: list[str] = []
    unclear: list[str] = []
    rated: list[str] = []
    links: dict[int, list[dict[str, str] | None]] = {}  # per list above
    base = "critical" if ctx.answer("third_parties") == "yes" else "high"
    pages = 0
    for host in ctx.facts["lan"]["hosts"]:
        web = [p for p in host["ports"] if p["http"]]
        pages += len(web)
        # one line per device, even if it answers on several ports
        for auth, fallback in (("none", plain), ("unclear", unclear)):
            hits = [p for p in web if p["http"]["auth"] == auth]
            if not hits:
                continue
            titles = [p["http"]["title"] for p in hits if p["http"]["title"]]
            text = " ".join(titles).lower()
            risky = auth == "none" and (any(p["port"] in streams for p in hits) or any(k in text for k in keywords))
            label = ctx.label(host["ip"], f"{host['ip']}:{'/'.join(str(p['port']) for p in hits)}", titles[0] if titles else None)
            target = sensitive if risky else fallback
            target.append(label)
            links.setdefault(id(target), []).append(ctx.link(host["ip"], hits[0]["port"]))
            if risky:
                rated.append(ctx.rated(base, host["ip"]))
            break  # a device with an open page is not listed again as unclear
    results: list[Finding] = []
    if sensitive:
        results.append(
            ctx.finding("LAN-02", "sensitive", worst(rated), affected=sensitive, links=links.get(id(sensitive)), n=len(sensitive))
        )
    if plain:
        results.append(ctx.finding("LAN-02", "open", "medium", affected=plain, links=links.get(id(plain)), n=len(plain)))
    if unclear:
        results.append(ctx.finding("LAN-02", "unclear", "info", affected=unclear, links=links.get(id(unclear)), n=len(unclear)))
    return results or [ctx.ok("LAN-02", n=pages)]


_NEEDS_PROOF = {"ebus", "habitron"}  # other services use these ports too


def _proven(ctx: Ctx, host: dict[str, Any], port: dict[str, Any], name: str) -> bool:
    """The scan heard the protocol, or Home Assistant has the device set up as such."""
    return port["kind"] == name or any(name in domain for domain in (ctx.ha.get(host["ip"]) or {}).get("domains") or [])


@rule("LAN-03")
def lan_control_ports(ctx: Ctx) -> list[Finding]:
    tables = {
        "insecure": {int(p): name for p, name in ctx.rules["insecure_ports"].items()},
        "control": {int(p): name for p, name in ctx.rules["control_ports"].items()},
        "remote_desktop": {int(p): name for p, name in ctx.rules["remote_desktop_ports"].items()},
    }
    lower = set(ctx.rules["control_ports_lower"])  # reaching these takes special knowledge, many only report values
    hits: dict[str, list[str]] = {"insecure": [], "control": [], "fieldbus": [], "remote_desktop": [], "mqtt": []}
    owners: dict[str, list[str]] = {key: [] for key in hits}
    for host in ctx.facts["lan"]["hosts"]:
        for port in host["ports"]:
            for key, table in tables.items():
                if port["port"] in table:
                    if table[port["port"]] in _NEEDS_PROOF and not _proven(ctx, host, port, table[port["port"]]):
                        continue
                    target = "fieldbus" if key == "control" and port["port"] in lower else key
                    hits[target].append(_host_label(ctx, host, port, ctx.texts.t(f"ports.{table[port['port']]}")))
                    owners[target].append(host["ip"])
            if port["mqtt_anonymous"] is True:
                hits["mqtt"].append(_host_label(ctx, host, port))
                owners["mqtt"].append(host["ip"])
    severities = {
        "insecure": "high",
        "control": "critical" if ctx.answer("third_parties") == "yes" else "high",
        "fieldbus": "high" if ctx.answer("third_parties") == "yes" else "medium",
        "mqtt": "high",
        "remote_desktop": "medium",
    }
    results = [
        ctx.finding("LAN-03", key, worst([ctx.rated(severities[key], ip) for ip in owners[key]]), affected=items, n=len(items))
        for key, items in hits.items()
        if items
    ]
    return results or [ctx.ok("LAN-03", n=len(ctx.facts["lan"]["hosts"]))]


def _judge_mappings(ctx: Ctx, check_id: str, mappings: list[dict[str, Any]], **params: Any) -> list[Finding]:
    sensitive_ports = set(ctx.rules["router_sensitive_ports"])
    own = (ctx.facts.get("network") or {}).get("address")
    groups: dict[str, list[str]] = {"ha_exposed": [], "sensitive": [], "forward": []}
    for item in mappings:
        target = ctx.label(item["internal_client"], f"{item['internal_client']}:{item['internal_port']}", item["description"] or None)
        label = f"{item['protocol']} {item['external_port']} → {target}"
        if _to_core(ctx, item):
            groups["ha_exposed"].append(label)
        elif item["internal_port"] in sensitive_ports or item["internal_client"] == own:
            groups["sensitive"].append(label)
        else:
            groups["forward"].append(label)
    severities = {"ha_exposed": "critical", "sensitive": "high", "forward": "medium"}
    results = [
        ctx.finding(check_id, key, severities[key], affected=items, n=len(items)) for key, items in groups.items() if items
    ]
    return results or [ctx.ok(check_id, **params)]


def _mapping_key(mapping: dict[str, Any]) -> tuple[Any, ...]:
    return mapping["protocol"], mapping["external_port"], mapping["internal_client"], mapping["internal_port"]


@rule("RTR-01")
def router_upnp(ctx: Ctx) -> list[Finding]:
    igd = (ctx.facts.get("router") or {}).get("igd")
    if igd is None:
        return [ctx.not_checked("RTR-01", "needs_router")]
    if igd["mappings"] is None:
        return [ctx.not_checked("RTR-01", "igd_error" if igd["found"] else "no_igd")]
    mappings = _mappings(ctx, "igd")
    if (ctx.facts["router"] or {}).get("tr064"):
        # the login query lists the same entries; judge them once, under RTR-02
        seen = {_mapping_key(m) for m in _mappings(ctx, "tr064")}
        rest = [m for m in mappings if _mapping_key(m) not in seen]
        if mappings and not rest:
            return [ctx.not_applicable("RTR-01", "covered_by_tr064")]
        mappings = rest
    return _judge_mappings(ctx, "RTR-01", mappings, model=igd["model"] or "Router")


@rule("RTR-02")
def router_tr064(ctx: Ctx) -> list[Finding]:
    data = (ctx.facts.get("router") or {}).get("tr064")
    if data is None:
        return [ctx.not_checked("RTR-02", "needs_tr064")]
    return _judge_mappings(ctx, "RTR-02", _mappings(ctx, "tr064"), model=data["model"] or "Router", n=len(data["mappings"]))
