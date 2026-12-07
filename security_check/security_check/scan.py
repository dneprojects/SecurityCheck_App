"""One scan run inside the add-on: config files, Supervisor, host ports, LAN, router."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from .collectors import collect
from .collectors import storage as st_mod
from .collectors.netscan import ScanScopeError, scan_host, scan_lan
from .collectors.online import GITHUB_API, lookup_components
from .collectors.router import RouterError, collect_igd, collect_tr064
from .collectors.supervisor import SupervisorClient, collect_supervisor
from .i18n import Texts
from .model.finding import Finding
from .redact import mask_name
from .report.render import build_report, render_html
from .rules import run

_LOGGER = logging.getLogger(__name__)

Progress = Callable[[str, float], None]
_OPTIONAL_SOURCES = ("supervisor", "host_net", "lan", "router", "online")


@dataclass
class ScanOptions:
    answers: dict[str, str] = field(default_factory=dict)
    anonymize: bool = False
    host_ports: bool = True  # needs host networking, so only inside the add-on
    lan: bool = False  # explicit consent per run
    router: bool = False  # explicit consent per run
    online: bool = False  # add-on option online_checks
    accepted: list[str] = field(default_factory=list)  # entries of findings the user marked as harmless
    # test hooks: fixed network instead of the Supervisor's answer
    network: dict[str, Any] | None = None
    host_port_list: list[int] | None = None
    allow_loopback: bool = False
    igd_locations: list[str] | None = None
    # router login from the settings: TR-064 runs with the router query
    router_login: tuple[str, str] | None = None
    tr064_target: tuple[str, int | None] | None = None
    router_error: str = ""  # set by the run: why TR-064 failed
    router_error_detail: str = ""  # technical note to it
    github_api: str = GITHUB_API


def _noop(step: str, fraction: float) -> None:
    return None


async def run_scan(
    config_dir: Path,
    rules: dict[str, Any],
    *,
    now: datetime,
    options: ScanOptions,
    supervisor: SupervisorClient | None = None,
    progress: Progress = _noop,
) -> dict[str, Any]:
    """Collect all facts the options allow. Missing parts are listed, never guessed."""
    progress("config", 0.0)
    facts = await asyncio.to_thread(
        collect, config_dir, rules, now=now, answers=options.answers, anonymize=options.anonymize
    )
    facts["accepted"] = sorted(set(options.accepted))
    sources = set(facts["sources"])
    reasons = {name: "offline" for name in _OPTIONAL_SOURCES}
    reasons["online"] = "option_off"

    if supervisor is not None and supervisor.available:
        progress("supervisor", 0.0)
        async with supervisor:
            data = await collect_supervisor(supervisor, rules)
        facts["supervisor_status"] = data.pop("supervisor_status")
        if data["system"] is not None or data["addons"] is not None:
            facts.update(data)
            sources.add("supervisor")
            facts["mode"] = "addon"
            core = (data["system"] or {}).get("core") or {}
            facts["instance"]["core_version"] = facts["instance"]["core_version"] or core.get("version")
        else:
            reasons["supervisor"] = "unreachable"
    if options.network is not None:
        facts["network"] = options.network
    network = facts["network"]

    if not options.host_ports:
        reasons["host_net"] = "offline"
    elif not network:
        reasons["host_net"] = "no_network"
    else:
        progress("host_ports", 0.0)
        core_port = ((facts["system"] or {}).get("core") or {}).get("port") or facts["http"]["server_port"]
        facts["host_ports"] = await scan_host(
            network["address"],
            rules,
            addons=facts["addons"],
            core_port=core_port,
            ports=options.host_port_list,
            progress=progress,
        )
        sources.add("host_net")

    if not options.lan:
        reasons["lan"] = "no_consent"
    elif not network:
        reasons["lan"] = "no_network"
    else:
        progress("lan_sweep", 0.0)
        macs, hosts = await asyncio.to_thread(st_mod.known_network_ids, st_mod.Storage(config_dir))
        ha_hosts = await asyncio.to_thread(st_mod.ha_hosts, st_mod.Storage(config_dir))
        try:
            facts["lan"] = await scan_lan(
                network["subnet"],
                rules,
                own_ip=network["address"],
                gateway=network["gateway"],
                known_macs=macs,
                known_hosts=hosts,
                ha_hosts=ha_hosts,
                anonymize=options.anonymize,
                allow_loopback=options.allow_loopback,
                progress=progress,
            )
            sources.add("lan")
        except ScanScopeError as err:
            _LOGGER.warning("LAN scan refused: %s", err)
            reasons["lan"] = "scope"
        del macs, hosts

    if not options.router:
        reasons["router"] = "no_consent"
    elif not network:
        reasons["router"] = "no_network"
    else:
        progress("router", 0.0)
        igd = await collect_igd(
            network["subnet"],
            network["gateway"],
            None if options.allow_loopback else network["address"],
            rules["thresholds"]["router_max_mappings"],
            locations=options.igd_locations,
        )
        facts["router"] = {"igd": igd, "tr064": None}
        sources.add("router")
        if options.router_login:
            progress("router", 0.6)
            host, port = options.tr064_target or (network["gateway"], None)
            try:
                if not host or not (options.allow_loopback or ipaddress.ip_address(host).is_private):
                    raise RouterError("no_router")
                data = await collect_tr064(
                    host, *options.router_login, rules["thresholds"]["router_max_mappings"], **({"port": port} if port else {})
                )
                facts["router"]["tr064"] = _mask_hosts(facts, data)
            except (RouterError, ValueError) as err:
                options.router_error = str(err) if isinstance(err, RouterError) else "no_router"
                options.router_error_detail = getattr(err, "detail", "")
                _LOGGER.warning("TR-064 query failed: %s", options.router_error)

    if options.online:
        progress("online", 0.0)
        facts["online"] = await lookup_components(
            facts["custom_components"], rules["thresholds"]["online_max_lookups"], api=options.github_api
        )
        sources.add("online")

    facts["sources"] = sorted(sources)
    facts["not_available"] = [
        {"collector": name, "reason": reasons[name]} for name in _OPTIONAL_SOURCES if name not in sources
    ]
    progress("rules", 0.0)
    return facts


def _mask_hosts(facts: dict[str, Any], data: dict[str, Any]) -> dict[str, Any]:
    if facts.get("anonymized"):
        for host in data.get("hosts") or []:
            host["name"] = mask_name(host["name"])
    return data


def add_tr064(facts: dict[str, Any], data: dict[str, Any]) -> None:
    """Merge the result of the separate Fritz!Box step into existing facts."""
    router = facts.get("router") or {"igd": None, "tr064": None}
    router["tr064"] = _mask_hosts(facts, data)
    facts["router"] = router
    if "router" not in facts["sources"]:
        facts["sources"] = sorted([*facts["sources"], "router"])
        facts["not_available"] = [n for n in facts["not_available"] if n["collector"] != "router"]


def evaluate(
    facts: dict[str, Any], rules: dict[str, Any], texts: Texts, now: datetime
) -> tuple[list[Finding], dict[str, Any], str]:
    """Rules, report document and standalone HTML for a facts document."""
    findings = run(facts, rules, texts, now)
    report = build_report(facts, findings, rules)
    return findings, report, render_html(report, facts, texts)
