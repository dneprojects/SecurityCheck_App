"""Fix mode: change single settings after a report, one confirmed step at a time.

Nothing here runs during a scan. A fix reads the live state, shows what it would
change and writes only after the user confirmed that one change.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from ..i18n import Texts
from ..redact import redact
from .clients import CoreClient, FixError, SupervisorAdmin

__all__ = ["CoreClient", "Env", "Fix", "FixError", "FixLog", "Outcome", "Plan", "SupervisorAdmin", "find", "guide"]

KEEP_ENTRIES = 200
OFFLINE_SOURCES = frozenset({"storage", "yaml", "files"})


@dataclass
class Env:
    """What a fix may use."""

    texts: Texts
    rules: dict[str, Any]
    core: Callable[[], CoreClient]
    supervisor: Callable[[], SupervisorAdmin]
    user_id: str | None = None  # account that uses the UI; never changed by a fix
    network: dict[str, Any] | None = None  # home network from the report
    anonymize: bool = False


@dataclass
class Plan:
    """Preview of one fix, built from the live state."""

    possible: bool = True
    reason: str = ""  # text key under fixes.reasons
    rows: list[dict[str, str]] = field(default_factory=list)  # label, before, after
    choices: list[dict[str, str]] = field(default_factory=list)  # id, label, before, after: the user picks
    inputs: list[dict[str, Any]] = field(default_factory=list)  # name, type, label, value, hint
    warnings: list[str] = field(default_factory=list)


@dataclass
class Outcome:
    state: str  # applied | pending_confirm | undone | reverted
    changes: list[dict[str, str]] = field(default_factory=list)
    undo: dict[str, Any] | None = None  # what is needed to take the change back; never a secret
    expect: dict[str, Any] | None = None  # for fixes that are confirmed in a second step
    message: str = ""  # text key under fixes.messages


class Fix:
    """One automatic fix. Subclasses live in catalog.py."""

    fix_id = ""
    keys: tuple[str, ...] = ()  # finding variants the fix can handle

    def t(self, env: Env, name: str, **params: Any) -> str:
        return env.texts.t(f"fixes.{self.fix_id}.{name}", **params)

    async def plan(self, env: Env) -> Plan:
        raise NotImplementedError

    async def apply(self, env: Env, form: dict[str, Any]) -> Outcome:
        raise NotImplementedError

    async def undo(self, env: Env, entry: dict[str, Any]) -> Outcome:
        raise FixError("no_undo")

    async def confirm(self, env: Env, entry: dict[str, Any]) -> Outcome:
        raise FixError("no_confirm")


def blocked(reason: str) -> Plan:
    return Plan(possible=False, reason=reason)


def find(finding: dict[str, Any]) -> Fix | None:
    """The automatic fix for a finding of a report, if there is one for this variant."""
    from .catalog import REGISTRY

    fix = REGISTRY.get((finding.get("fix") or {}).get("fix_id") or "")
    if fix is None or finding.get("status") != "finding" or finding.get("key") not in fix.keys:
        return None
    return fix


def guide(
    finding: dict[str, Any], texts: Texts, rules: dict[str, Any], facts: dict[str, Any] | None = None
) -> dict[str, Any] | None:
    """Step list for a finding the user has to fix by hand, if the texts hold one for this variant.

    facts: of the report, for the links to the router and to the affected devices.
    """
    if finding.get("status") != "finding":
        return None
    fix_id = f"FIX-{finding['check_id']}"
    node = texts.get(f"fixes.{fix_id}")
    if not isinstance(node, dict):
        return None
    keys = node.get("keys")  # optional: the steps fit only these variants
    if isinstance(keys, list) and finding.get("key") not in keys:
        return None
    if isinstance(node.get("same_as"), str):  # several checks share one text
        node = texts.get(f"fixes.{node['same_as']}") or {}
    if not isinstance(node.get("steps"), list):
        return None
    check = next((c for c in rules["checks"] if c["id"] == finding["check_id"]), None)
    return {
        "fix_id": fix_id,
        "title": node["title"],
        "steps": node["steps"],
        "links": _links(node, finding, texts, facts or {}),
        # a new look at the files is enough for these checks
        "recheck": bool(check) and set(check["needs"]) <= OFFLINE_SOURCES,
    }


def _links(node: dict[str, Any], finding: dict[str, Any], texts: Texts, facts: dict[str, Any]) -> list[dict[str, str]]:
    """Buttons of a guide: pages of Home Assistant, the router, the affected devices."""
    result: list[dict[str, str]] = []
    for entry in node.get("links") or []:
        if entry.get("kind") == "devices":
            if finding.get("entries"):
                continue  # every device has its own line with the link
            for link in finding.get("links") or []:
                if str(link.get("href", "")).startswith(("http://", "https://")):
                    label = texts.t("web.open_device", name=link.get("label", ""))
                    result.append({"href": link["href"], "label": label, "target": "_blank"})
        elif entry.get("kind") == "router":
            gateway = (facts.get("network") or {}).get("gateway")
            if gateway and not facts.get("anonymized"):
                result.append({"href": f"http://{gateway}", "label": texts.t("web.open_router"), "target": "_blank"})
        elif entry.get("href"):
            result.append({"href": entry["href"], "label": entry["label"], "target": "_top"})  # page of Home Assistant
    return result


class FixLog:
    """fixlog.json in the data folder of the app: what was changed, when, and how to take it back."""

    def __init__(self, data_dir: Path) -> None:
        self.path = data_dir / "fixlog.json"

    def entries(self) -> list[dict[str, Any]]:
        try:
            doc = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        return [e for e in doc if isinstance(e, dict)] if isinstance(doc, list) else []

    def _write(self, entries: list[dict[str, Any]]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        text = json.dumps(redact(entries[-KEEP_ENTRIES:]), ensure_ascii=False, indent=2)
        self.path.write_text(text, encoding="utf-8", newline="\n")

    def add(self, now: datetime, fix_id: str, finding: dict[str, Any], report_id: str, outcome: Outcome) -> dict[str, Any]:
        entries = self.entries()
        stamp = now.strftime("%Y%m%d-%H%M%S")
        entry = {
            "id": f"{stamp}-{len([e for e in entries if str(e.get('id', '')).startswith(stamp)]) + 1}",
            "time": now.isoformat(timespec="seconds"),
            "fix_id": fix_id,
            "check_id": finding["check_id"],
            "report_id": report_id,
            "finding_id": finding["id"],
            "title": finding["title"],
            "state": outcome.state,
            "changes": outcome.changes,
            "undo": outcome.undo,
            "expect": outcome.expect,
        }
        self._write([*entries, entry])
        return entry

    def get(self, entry_id: str) -> dict[str, Any] | None:
        return next((e for e in self.entries() if e.get("id") == entry_id), None)

    def set_state(self, entry_id: str, state: str, now: datetime) -> None:
        entries = self.entries()
        for entry in entries:
            if entry.get("id") == entry_id:
                entry["state"] = state
                entry["changed"] = now.isoformat(timespec="seconds")
        self._write(entries)
