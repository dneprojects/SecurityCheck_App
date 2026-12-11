"""Watcher: keeps the known state of the system and reports what is new between two runs. It never blocks anything."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import secrets
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

LEVELS = ("critical", "high", "medium", "info")
NOTIFY_FROM = ("critical", "high", "medium")  # choices for the lowest level shown as notification in Home Assistant
QUICK_MINUTES = 15
ROUND_HOURS = (2, 5)  # the round over ports, router and home network starts in these hours
KEEP_EVENTS = 500
KEEP_DAYS = 90
SCORE_DAYS = 7  # an open event counts for the live score so long
FORGET_DAYS = 30  # a device, port or mapping not seen in the runs of so many days is new again
DEVICE_RUNS = 2  # a device is reported once it was seen in so many runs
SETTING_KEYS = ("on", "lan", "router")
DEFAULT_NOTIFY = "high"
# parts of the known state; a run fills only the parts it has read
STATE_PARTS = ("accounts", "tokens", "apps")  # replaced by every run
SEEN_PARTS = ("devices", "host_ports", "device_ports", "forwards")  # grow, entries age out
_RIGHTS = ("host_network", "full_access", "docker_api")


def _digest(*parts: str) -> str:
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:16]


def _random_mac(mac: str) -> bool:
    """Locally administered address, as phones use per network."""
    return len(mac) > 1 and mac[1] in "26ae"


def snapshot(facts: dict[str, Any], arp: dict[str, str] | None, salt: str) -> dict[str, Any]:
    """What one run saw, per part. None: the run did not read that part."""
    out: dict[str, Any] = dict.fromkeys((*STATE_PARTS, *SEEN_PARTS))
    if "storage" in (facts.get("sources") or []):
        out["accounts"] = {
            a["id"]: {"name": a["name"], "admin": bool(a["is_admin"] or a["is_owner"]), "mfa": bool(a["mfa"]), "active": bool(a["is_active"])}
            for a in facts.get("accounts") or []
        }
        out["tokens"] = {
            _digest(salt, str(t.get("user")), str(t.get("client_name")), str(t.get("created_at"))): {
                "user": str(t.get("user") or ""),
                "client": str(t.get("client_name") or ""),
            }
            for t in (facts.get("tokens") or {}).get("long_lived_details") or []
        }
    if facts.get("addons") is not None:
        out["apps"] = {
            a["slug"]: {
                "name": a["name"],
                "rights": sorted([key for key in _RIGHTS if a.get(key)] + list(a.get("privileged") or [])),
                "protected": bool(a.get("protected", True)),
            }
            for a in facts["addons"]
            if a.get("slug") and not a.get("is_self")
        }

    network = facts.get("network") or {}
    lan = facts.get("lan")
    names = {h["ip"]: h["name"] for h in ((facts.get("router") or {}).get("tr064") or {}).get("hosts") or []}
    if arp is not None and network.get("subnet"):
        subnet = ipaddress.ip_network(network["subnet"])
        devices: dict[str, Any] = {}
        ids: dict[str, str] = {}
        for ip, mac in sorted(arp.items()):
            try:
                inside = ipaddress.ip_address(ip) in subnet
            except ValueError:
                continue
            if not inside or ip == network.get("address"):
                continue
            ids[ip] = _digest(salt, mac)
            devices[ids[ip]] = {"ip": ip, "oui": mac[:8], "name": names.get(ip, ""), "random": _random_mac(mac)}
        for host in (lan or {}).get("hosts") or []:
            if host["ip"] in ids and host.get("name") and not devices[ids[host["ip"]]]["name"]:
                devices[ids[host["ip"]]]["name"] = host["name"]
        out["devices"] = devices
        if lan is not None:
            out["device_ports"] = {
                f"{ids[h['ip']]}/{p['port']}": {"ip": h["ip"], "port": p["port"], "name": devices[ids[h["ip"]]]["name"]}
                for h in lan["hosts"]
                if h["ip"] in ids
                for p in h.get("ports") or []
            }
    if facts.get("host_ports") is not None:
        out["host_ports"] = {str(p["port"]): {"port": p["port"], "label": p.get("label") or ""} for p in facts["host_ports"]["open"]}
    router = facts.get("router")
    if router is not None:
        lists = [(router.get(source) or {}).get("mappings") for source in ("igd", "tr064")]
        if any(rows is not None for rows in lists):
            out["forwards"] = {
                f"{m['protocol']}/{m['external_port']}/{m['internal_client']}/{m['internal_port']}": {
                    "protocol": m["protocol"],
                    "external": m["external_port"],
                    "target": m["internal_client"],
                    "internal": m["internal_port"],
                }
                for rows in lists
                for m in rows or []
                if m.get("enabled", True)
            }
    return out


def compare(state: dict[str, Any], seen: dict[str, Any], rules: dict[str, Any], now: datetime) -> list[dict[str, Any]]:
    """Take what a run saw into the known state and return what is new. A part seen for the first time is only learned."""
    known: dict[str, Any] = state.setdefault("known", {})
    pending: dict[str, int] = state.setdefault("pending", {})
    runs: dict[str, str] = state.setdefault("runs", {})
    names: dict[str, str] = state.setdefault("names", {})
    today = now.date().isoformat()
    events: list[dict[str, Any]] = []

    def report(kind: str, level: str, **params: Any) -> None:
        events.append({"kind": kind, "level": level, "params": params})

    accounts = seen.get("accounts")
    if accounts is not None:
        before = known.get("accounts")
        if before is not None:
            for key, item in accounts.items():
                old = before.get(key)
                if old is None:
                    report("admin_new" if item["admin"] else "account_new", "high" if item["admin"] else "medium", name=item["name"])
                    continue
                if item["admin"] and not old["admin"]:
                    report("admin_new", "high", name=item["name"])
                if old["mfa"] and not item["mfa"]:
                    report("mfa_removed", "high", name=item["name"])
                if item["active"] and not old["active"]:
                    report("account_enabled", "medium", name=item["name"])
        known["accounts"] = accounts

    tokens = seen.get("tokens")
    if tokens is not None:
        before = known.get("tokens")
        if before is not None:
            for key, item in tokens.items():
                if key not in before:
                    report("token_new", "medium", user=item["user"], client=item["client"])
        known["tokens"] = tokens

    apps = seen.get("apps")
    if apps is not None:
        before = known.get("apps")
        if before is not None:
            for key, item in apps.items():
                old = before.get(key)
                gained = sorted(set(item["rights"]) - set((old or {}).get("rights") or []))
                if old is None:
                    risky = bool(item["rights"]) or not item["protected"]
                    report("app_new", "high" if risky else "info", name=item["name"], rights=", ".join(item["rights"]))
                    continue
                if gained:
                    report("app_rights", "high", name=item["name"], rights=", ".join(gained))
                if old["protected"] and not item["protected"]:
                    report("app_unprotected", "high", name=item["name"])
        known["apps"] = apps

    sensitive = set(rules.get("router_sensitive_ports") or [])

    def current(part: str) -> dict[str, Any]:
        """Known entries of a part without those its runs have not seen for long. Days without a run do not count."""
        last_run = _time(runs.get(part)) or now
        runs[part] = today
        oldest = (last_run - timedelta(days=FORGET_DAYS)).date().isoformat()
        return {key: item for key, item in (known.get(part) or {}).items() if item.get("seen", today) >= oldest}

    def grow(part: str, new_entry: Any) -> None:
        """Entries stay known while they are seen now and then; new_entry(key, item) reports a new one."""
        found = seen.get(part)
        if found is None:
            return
        before = known.get(part)
        merged = current(part)
        for key, item in found.items():
            if before is not None and key not in merged:
                new_entry(key, item)
            merged[key] = {**item, "seen": today}
        known[part] = merged

    devices = seen.get("devices")
    if devices is not None:
        before = known.get("devices")
        merged = current("devices")
        waiting: dict[str, int] = {}
        named: dict[str, str] = {}
        for key, item in devices.items():
            if before is None or key in merged:
                old = merged.get(key) or {}
                merged[key] = {**item, "name": item["name"] or old.get("name", ""), "seen": today}
                if old.get("fresh"):
                    merged[key]["fresh"] = True
                continue
            name = item["name"] or names.get(key, "")
            times = pending.get(key, 0) + 1
            if times < DEVICE_RUNS:
                waiting[key] = times
                if name:
                    named[key] = name
                continue
            merged[key] = {**item, "name": name, "seen": today, "fresh": True}
            report("device_roaming" if item["random"] else "device_new", "info", ip=item["ip"], name=name, oui=item["oui"])
        known["devices"] = merged
        pending.clear()
        pending.update(waiting)
        names.clear()
        names.update(named)

    # ports of a device that is new itself are learned without an event
    fresh = set(pending) | {key for key, item in (known.get("devices") or {}).items() if item.get("fresh")}

    def new_device_port(key: str, item: dict[str, Any]) -> None:
        if key.split("/")[0] not in fresh:
            report("device_port_new", "medium", ip=item["ip"], port=item["port"], name=item["name"])

    grow("host_ports", lambda key, item: report("host_port_new", "medium", port=item["port"], label=item["label"]))
    grow("device_ports", new_device_port)
    if seen.get("device_ports") is not None:
        for key in devices or {}:  # this run has looked at the ports of these devices
            known["devices"].get(key, {}).pop("fresh", None)
    grow(
        "forwards",
        lambda key, item: report(
            "forward_new",
            "critical" if {item["external"], item["internal"]} & sensitive else "high",
            protocol=item["protocol"],
            external=item["external"],
            target=item["target"],
            internal=item["internal"],
        ),
    )
    return events


def counts(state: dict[str, Any]) -> dict[str, int]:
    known = state.get("known") or {}
    return {part: len(known.get(part) or {}) for part in (*STATE_PARTS, *SEEN_PARTS)}


def rate(events: list[dict[str, Any]], rules: dict[str, Any], now: datetime) -> dict[str, Any]:
    """Live score from the open events of the last days, counted like the findings of a check. Info events cost nothing."""
    weights, budgets, limits = rules["weights"], rules["score_budgets"], rules["thresholds"]
    oldest = (now - timedelta(days=SCORE_DAYS)).isoformat(timespec="seconds")
    fresh = [e for e in events if not e.get("ack") and str(e.get("time", "")) >= oldest]
    counts = {level: sum(1 for e in fresh if e.get("level") == level) for level in LEVELS}
    score = max(0, 100 - sum(min(budgets[level], counts[level] * weights[level]) for level in LEVELS if level in budgets))
    if counts["critical"]:
        light, reason = "red", "severity"
    elif score < limits["light_yellow_min"]:
        light, reason = "red", "score"
    elif counts["high"]:
        light, reason = "yellow", "severity"
    elif score < limits["light_green_min"]:
        light, reason = "yellow", "score"
    else:
        light, reason = "green", "severity" if fresh else "none"
    return {"score": score, "light": light, "light_reason": reason, "counts": counts}


def round_due(state: dict[str, Any], now: datetime) -> bool:
    """One round a night. A round missed for more than a day and a half is made up at once."""
    last = _time(state.get("last_round"))
    if last is None:
        return True
    age = now - last
    if age >= timedelta(hours=36):
        return True
    return age >= timedelta(hours=12) and ROUND_HOURS[0] <= now.hour < ROUND_HOURS[1]


def _time(value: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value))
    except ValueError:
        return None


def _settings(raw: dict[str, Any]) -> dict[str, Any]:
    notify = raw.get("notify")
    return {**{key: raw.get(key) is True for key in SETTING_KEYS}, "notify": notify if notify in NOTIFY_FROM else DEFAULT_NOTIFY}


def notify_levels(settings: dict[str, Any]) -> tuple[str, ...]:
    """Levels that reach the notifications of Home Assistant."""
    return LEVELS[: LEVELS.index(settings["notify"]) + 1]


class Watch:
    """watch.json (settings and known state) and watch-events.json in the data folder."""

    def __init__(self, data_dir: Path) -> None:
        self.path = data_dir / "watch.json"
        self.events_path = data_dir / "watch-events.json"

    def load(self) -> dict[str, Any]:
        try:
            doc = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            doc = {}
        doc = doc if isinstance(doc, dict) else {}
        settings = doc.get("settings") if isinstance(doc.get("settings"), dict) else {}
        return {
            "settings": _settings(settings),
            "salt": doc["salt"] if isinstance(doc.get("salt"), str) and doc["salt"] else secrets.token_hex(8),
            "known": doc.get("known") if isinstance(doc.get("known"), dict) else {},
            "pending": doc.get("pending") if isinstance(doc.get("pending"), dict) else {},
            "names": doc.get("names") if isinstance(doc.get("names"), dict) else {},
            "runs": doc.get("runs") if isinstance(doc.get("runs"), dict) else {},
            "last_quick": doc.get("last_quick"),
            "last_round": doc.get("last_round"),
        }

    def save(self, state: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(state, ensure_ascii=False, indent=1), encoding="utf-8", newline="\n")

    def settings(self) -> dict[str, Any]:
        return self.load()["settings"]

    def save_settings(self, settings: dict[str, Any]) -> None:
        state = self.load()
        state["settings"] = _settings({key: (bool(value) if key in SETTING_KEYS else value) for key, value in settings.items()})
        self.save(state)

    def events(self) -> list[dict[str, Any]]:
        try:
            rows = json.loads(self.events_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        return [row for row in rows if isinstance(row, dict) and isinstance(row.get("id"), str)] if isinstance(rows, list) else []

    def _write_events(self, rows: list[dict[str, Any]]) -> None:
        self.events_path.parent.mkdir(parents=True, exist_ok=True)
        self.events_path.write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8", newline="\n")

    def add_events(self, new: list[dict[str, Any]], now: datetime) -> list[dict[str, Any]]:
        """Store new events, newest last, and drop what is too old. Returns them with id and time."""
        oldest = (now - timedelta(days=KEEP_DAYS)).isoformat(timespec="seconds")
        rows = [row for row in self.events() if str(row.get("time", "")) >= oldest]
        stamp = now.strftime("%Y%m%d-%H%M%S")
        added = [
            {"id": f"{stamp}-{index}", "time": now.isoformat(timespec="seconds"), **event, "ack": False}
            for index, event in enumerate(new, start=1)
        ]
        self._write_events((rows + added)[-KEEP_EVENTS:])
        return added

    def acknowledge(self, ids: set[str] | None) -> None:
        """Mark these events as known; None: all of them."""
        rows = self.events()
        for row in rows:
            if ids is None or row["id"] in ids:
                row["ack"] = True
        self._write_events(rows)


def details(texts: Any, event: dict[str, Any]) -> list[tuple[str, str]]:
    """What an event names, as label and value."""
    rows = []
    for key, value in (event.get("params") or {}).items():
        label = texts.get(f"watch.params.{key}")
        if isinstance(label, str) and value not in (None, ""):
            rows.append((label, str(value)))
    return rows


def about(texts: Any, event: dict[str, Any]) -> str:
    """What an event means, in a sentence or two."""
    line = texts.get(f"watch.about.{event.get('kind')}")
    return line if isinstance(line, str) else ""


def text(texts: Any, event: dict[str, Any]) -> str:
    """One line for an event, in the language of the app."""
    params = {key: ("" if value is None else value) for key, value in (event.get("params") or {}).items()}
    key = f"watch.events.{event.get('kind')}"
    if params.get("name") and isinstance(texts.get(f"{key}_named"), str):
        key += "_named"  # the name stands for address and vendor part
    line = texts.t(key, **params)
    # an empty name or label leaves "()" or a doubled blank behind
    return " ".join(line.replace("()", "").split()).replace(" :", ":").replace(" ,", ",")
