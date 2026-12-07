"""Rule registry and runner. A rule is a pure function over the facts."""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from ..i18n import Texts
from ..const import SEVERITIES
from ..model.finding import Finding, worst

_LOGGER = logging.getLogger(__name__)

RuleFunc = Callable[["Ctx"], list[Finding]]
_REGISTRY: dict[str, RuleFunc] = {}

# Order of preference when a required source is missing.
_SOURCE_REASONS = (
    ("supervisor", "needs_supervisor"),
    ("host_net", "needs_host_net"),
    ("lan", "needs_lan"),
    ("router", "needs_router"),
    ("online", "needs_online"),
)


def rule(check_id: str) -> Callable[[RuleFunc], RuleFunc]:
    def register(func: RuleFunc) -> RuleFunc:
        _REGISTRY[check_id] = func
        return func

    return register


def load_rules(data_dir: Path | None = None) -> dict[str, Any]:
    """Rules and tables: an installed, verified update from data_dir if there is one, else the built-in bundle."""
    from ..bundle import load_active

    return load_active(data_dir)


def device_names(facts: dict[str, Any]) -> dict[str, str]:
    """Address -> name: from the scan of the home network, the router's list wins."""
    names = {h["ip"]: h["name"] for h in (facts.get("lan") or {}).get("hosts") or [] if h.get("name")}
    names.update({h["ip"]: h["name"] for h in ((facts.get("router") or {}).get("tr064") or {}).get("hosts") or []})
    return names


def ha_devices(facts: dict[str, Any]) -> dict[str, dict[str, list[str]]]:
    """Address -> what Home Assistant has there: integrations and kinds of entities."""
    found = {ip: dict(info) for ip, info in (facts.get("ha_hosts") or {}).items()}
    for host in (facts.get("lan") or {}).get("hosts") or []:
        if host.get("domains") or host.get("entities"):  # the scan also matched by MAC
            found[host["ip"]] = {"domains": host.get("domains") or [], "entities": host.get("entities") or []}
    return found


_BUILDING_ENTITIES = {"climate", "water_heater", "lock", "alarm_control_panel", "cover", "valve"}
_BUILDING_DOMAINS = ("ebus", "habitron", "modbus")
_MEDIA_ENTITIES = {"media_player", "remote"}


def device_kind(info: dict[str, list[str]] | None) -> str | None:
    """building | camera | media, from what Home Assistant has for the device."""
    if not info:
        return None
    entities = set(info.get("entities") or [])
    if entities & _BUILDING_ENTITIES or any(key in d for d in info.get("domains") or [] for key in _BUILDING_DOMAINS):
        return "building"
    if "camera" in entities:
        return "camera"
    return "media" if entities & _MEDIA_ENTITIES else None


@dataclass
class Entry:
    """One device in a finding. The user can mark it as harmless."""

    ip: str
    ports: list[int]
    label: str
    severity: str
    link: dict[str, str] | None = None


def entry_tokens(entry_id: str) -> list[str]:
    """One token per port: check.variant:address:port. An entry is marked when all of its tokens are."""
    head, _, ports = entry_id.rpartition(":")
    return [f"{head}:{port}" for port in ports.split("/") if port]


@dataclass
class Ctx:
    """What a rule may use: facts, thresholds, texts."""

    facts: dict[str, Any]
    rules: dict[str, Any]
    texts: Texts
    now: datetime
    names: dict[str, str] = field(default_factory=dict)
    ha: dict[str, dict[str, list[str]]] = field(default_factory=dict)

    def kind(self, ip: str) -> str | None:
        return device_kind(self.ha.get(ip))

    def label(self, ip: str, text: str | None = None, note: str | None = None) -> str:
        """Address, name, and in brackets a note and what Home Assistant has the device as."""
        kind = self.kind(ip)
        notes = [n for n in (note, self.texts.t(f"ui.kind_{kind}") if kind else None) if n]
        base = self.named(ip, text)
        return f"{base} ({', '.join(notes)})" if notes else base

    def rated(self, severity: str, ip: str) -> str:
        """A TV or speaker is no building technology: at most low."""
        if self.kind(ip) == "media" and SEVERITIES.index(severity) < SEVERITIES.index("low"):
            return "low"
        return severity

    def named(self, ip: str, text: str | None = None) -> str:
        """Address (or text with it) followed by the name of the device, when known."""
        name = self.names.get(ip)
        return f"{text or ip} · {name}" if name else (text or ip)

    def link(self, ip: str | None, port: int, label: str | None = None) -> dict[str, str] | None:
        """Page of a device or service, for the guide. None with shortened names or without an address."""
        if not ip or self.facts.get("anonymized"):
            return None
        scheme = "https" if port in self.rules.get("http_ports_tls", ()) else "http"
        host = ip if port == (443 if scheme == "https" else 80) else f"{ip}:{port}"
        return {"label": label or self.named(ip, f"{ip}:{port}"), "href": f"{scheme}://{host}"}

    @property
    def th(self) -> dict[str, Any]:
        return self.rules["thresholds"]

    def answer(self, key: str) -> str:
        return self.facts["questionnaire"].get(key, "unknown")

    def finding(
        self,
        check_id: str,
        key: str,
        severity: str,
        *,
        affected: list[str] | None = None,
        links: list[dict[str, str] | None] | None = None,
        **params: Any,
    ) -> Finding:
        base = f"findings.{check_id}.{key}"
        seen: set[str] = set()
        pages = [link for link in links or [] if link and not (link["href"] in seen or seen.add(link["href"]))]
        return Finding(
            check_id=check_id,
            status="finding",
            severity=severity,
            key=key,
            title=self.texts.t(f"{base}.title", **params),
            evidence=self.texts.t(f"{base}.evidence", **params),
            risk=self.texts.t(f"{base}.risk", **params),
            recommendation=self.texts.t(f"{base}.recommendation", **params),
            affected=affected or [],
            links=pages,
        )

    def is_accepted(self, check_id: str, key: str, entry: Entry) -> bool:
        marked = set(self.facts.get("accepted") or [])
        return all(token in marked for token in entry_tokens(self._entry_id(check_id, key, entry)))

    @staticmethod
    def _entry_id(check_id: str, key: str, entry: Entry) -> str:
        return f"{check_id}.{key}:{entry.ip}:{'/'.join(str(port) for port in entry.ports)}"

    def listed(self, check_id: str, key: str, entries: list[Entry], **params: Any) -> Finding:
        """Finding over single devices. Marked entries do not count; with all of them marked it is a note."""
        marks = [self.is_accepted(check_id, key, entry) for entry in entries]
        active = [entry for entry, marked in zip(entries, marks) if not marked]
        finding = self.finding(
            check_id,
            key,
            worst([entry.severity for entry in active]),
            affected=[entry.label for entry in active],
            links=[entry.link for entry in active],
            n=len(active),
            **params,
        )
        finding.accepted = [entry.label for entry, marked in zip(entries, marks) if marked]
        finding.entries = [
            {
                "id": self._entry_id(check_id, key, entry),
                "label": entry.label,
                "accepted": marked,
                **({"href": entry.link["href"]} if entry.link else {}),
            }
            for entry, marked in zip(entries, marks)
        ]
        if not active:
            finding.evidence = self.texts.t("ui.all_accepted")
        return finding

    def table_finding(self, check_id: str, key: str, severity: str, **fields: Any) -> Finding:
        """Finding whose texts come from a table entry instead of the text file."""
        return Finding(check_id=check_id, status="finding", severity=severity, key=key, **fields)

    def ok(self, check_id: str, **params: Any) -> Finding:
        return Finding(
            check_id=check_id, status="ok", key="ok", evidence=self.texts.t(f"findings.{check_id}.ok", **params)
        )

    def not_checked(self, check_id: str, reason: str, **params: Any) -> Finding:
        return Finding(
            check_id=check_id, status="not_checked", key=reason, reason=self.texts.t(f"reasons.{reason}", **params)
        )

    def not_applicable(self, check_id: str, reason: str, **params: Any) -> Finding:
        return Finding(
            check_id=check_id, status="not_applicable", key=reason, reason=self.texts.t(f"reasons.{reason}", **params)
        )


def run(facts: dict[str, Any], rules: dict[str, Any], texts: Texts, now: datetime) -> list[Finding]:
    """Evaluate the whole catalog; every check yields at least one result."""
    from . import accounts, addons, backup, cloud, config, inventory, network  # noqa: F401 - registers rules

    ctx = Ctx(facts=facts, rules=rules, texts=texts, now=now, names=device_names(facts), ha=ha_devices(facts))
    available = set(facts.get("sources", []))
    results: list[Finding] = []
    for check in rules["checks"]:
        check_id = check["id"]
        func = _REGISTRY.get(check_id)
        missing = [reason for source, reason in _SOURCE_REASONS if source in check["needs"] and source not in available]
        if func is None or missing:
            found = [ctx.not_checked(check_id, missing[0] if missing else "not_implemented")]
        else:
            try:
                found = func(ctx) or [ctx.ok(check_id)]
            except Exception as err:  # a broken rule must not hide the others
                _LOGGER.exception("rule %s failed", check_id)
                found = [ctx.not_checked(check_id, "error", detail=type(err).__name__)]
        for item in found:
            item.group = check["group"]
            item.side = check.get("side", "")
            item.effort = check["effort"]
            item.rule_version = rules["version"]
            if item.status == "finding":
                item.weight = rules["weights"][item.severity]
                item.fix = {"mode": check["fix"], "fix_id": f"FIX-{check_id}" if check["fix"] in ("auto", "guided") else None}
            results.append(item)
    for number, item in enumerate(results, 1):
        item.id = f"F-{number:04d}"
    return results
