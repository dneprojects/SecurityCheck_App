"""Reads .storage files. Only allow-listed, derived values leave this module."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from ..const import ADMIN_GROUP
from ..redact import mask_agent_id, mask_name


def short_id(raw: str, prefix: str) -> str:
    """Stable short reference for an id without exposing it."""
    return f"{prefix}_{hashlib.sha256(raw.encode()).hexdigest()[:6]}"


class Storage:
    """Access to <config>/.storage with a record of what was available."""

    def __init__(self, config_dir: Path) -> None:
        self.dir = config_dir / ".storage"
        self.status: dict[str, str] = {}

    def load(self, key: str) -> Any:
        """Return the 'data' part of a store file or None."""
        path = self.dir / key
        if not path.is_file():
            self.status[key] = "missing"
            return None
        try:
            with path.open(encoding="utf-8") as fh:
                doc = json.load(fh)
        except (OSError, ValueError):
            self.status[key] = "error"
            return None
        self.status[key] = "ok"
        return doc.get("data") if isinstance(doc, dict) else None


def collect_accounts(st: Storage, anonymize: bool, service_accounts: dict[str, str] | None = None) -> dict[str, Any]:
    """Accounts, token counts and used auth providers from 'auth' and the MFA stores.

    service_accounts: login name -> role, for the accounts of vendor and installer.
    """
    out: dict[str, Any] = {"accounts": None, "tokens": None, "providers_used": None}
    auth = st.load("auth")
    if not isinstance(auth, dict):
        return out

    mfa_users: set[str] = set()
    for key in ("auth_module.totp", "auth_module.notify"):
        data = st.load(key)
        if isinstance(data, dict) and isinstance(data.get("users"), dict):
            mfa_users.update(data["users"].keys())  # keys only, secrets are dropped
        del data

    roles = {str(login).casefold(): role for login, role in (service_accounts or {}).items()}
    providers: dict[str, list[str]] = {}
    logins: dict[str, list[str]] = {}
    for cred in auth.get("credentials", []):
        providers.setdefault(cred.get("user_id", ""), []).append(cred.get("auth_provider_type", ""))
        login = cred.get("data", {}).get("username") if isinstance(cred.get("data"), dict) else None
        if isinstance(login, str):
            logins.setdefault(cred.get("user_id", ""), []).append(login)

    accounts = []
    names: dict[str, str] = {}
    for user in auth.get("users", []):
        uid = user.get("id", "")
        name = user.get("name") or ""
        names[uid] = mask_name(name) if anonymize else name
        if user.get("system_generated"):
            continue
        accounts.append(
            {
                "id": short_id(uid, "u"),
                "name": names[uid],
                "is_owner": bool(user.get("is_owner")),
                "is_active": bool(user.get("is_active", True)),
                "is_admin": ADMIN_GROUP in (user.get("group_ids") or []),
                "local_only": bool(user.get("local_only")),
                "providers": sorted(set(providers.get(uid, []))),
                "mfa": uid in mfa_users,
                # only the role is kept, never the login name
                "service": next(
                    (roles[n.strip().casefold()] for n in (*logins.get(uid, []), name) if n.strip().casefold() in roles),
                    None,
                ),
            }
        )

    tokens = auth.get("refresh_tokens", [])
    counts = Counter(t.get("token_type", "") for t in tokens)
    long_lived = [
        {
            "user": names.get(t.get("user_id", ""), ""),
            # free text chosen by the user: shortened in anonymized reports
            "client_name": (mask_name(t.get("client_name")) if anonymize else str(t.get("client_name") or ""))[:60],
            "created_at": t.get("created_at"),
            "last_used_at": t.get("last_used_at"),
        }
        for t in tokens
        if t.get("token_type") == "long_lived_access_token"
    ]
    out["accounts"] = accounts
    out["tokens"] = {
        "normal": counts.get("normal", 0),
        "long_lived": counts.get("long_lived_access_token", 0),
        "system": counts.get("system", 0),
        "long_lived_details": long_lived,
    }
    out["providers_used"] = sorted({p for plist in providers.values() for p in plist if p})
    del auth, tokens
    return out


_WIDE_PROXY_ADDRESSES = 256


def proxy_flags(raw: Any) -> dict[str, Any]:
    """Count trusted proxies; flag an entry that covers every address and entries wider than one /24."""
    entries = raw if isinstance(raw, list) else ([raw] if raw else [])
    result = {"count": len(entries), "any": False, "wide": 0}
    for entry in entries:
        try:
            net = ipaddress.ip_network(str(entry), strict=False)
        except ValueError:
            continue
        if net.prefixlen == 0:
            result["any"] = True
        elif net.num_addresses > _WIDE_PROXY_ADDRESSES:
            result["wide"] += 1
    return result


def collect_http(st: Storage) -> dict[str, Any] | None:
    """HTTP settings from the store; None if the store does not exist."""
    data = st.load("http")
    if not isinstance(data, dict):
        return None
    stable = data.get("stable") if isinstance(data.get("stable"), dict) else data
    cors = stable.get("cors_allowed_origins") or []
    proxies = proxy_flags(stable.get("trusted_proxies"))
    return {
        "source": ".storage/http",
        "login_attempts_threshold": stable.get("login_attempts_threshold", -1),
        "ip_ban_enabled": stable.get("ip_ban_enabled", True),
        "ssl_profile": stable.get("ssl_profile"),
        "server_port": stable.get("server_port", 8123),
        "cors_any_origin": "*" in cors,
        "cors_allowed_origins_count": len(cors),
        "use_x_frame_options": stable.get("use_x_frame_options", True),
        "use_x_forwarded_for": bool(stable.get("use_x_forwarded_for", False)),
        "trusted_proxies_count": proxies["count"],
        "trusted_proxies_any": proxies["any"],
        "trusted_proxies_wide": proxies["wide"],
        "pending_change": data.get("pending") is not None,
    }


def collect_cloud(st: Storage, config_dir: Path) -> dict[str, Any] | None:
    data = st.load("cloud")
    if not isinstance(data, dict):
        return None
    # Token file of the cloud login; only its existence is used.
    logged_in = (config_dir / ".cloud" / "production_auth.json").is_file()
    return {
        "logged_in": logged_in,
        "remote_enabled": bool(data.get("remote_enabled")),
        "remote_allow_remote_enable": bool(data.get("remote_allow_remote_enable")),
        "google_enabled": bool(data.get("google_enabled")),
        "alexa_enabled": bool(data.get("alexa_enabled")),
        "google_pin_set": bool(data.get("google_secure_devices_pin")),
        "cloudhooks_count": len(data.get("cloudhooks") or {}),
    }


# home networks, link-local, loopback and the range VPN services hand out
_HOME_NETS = [
    ipaddress.ip_network(net)
    for net in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8",
        "fc00::/7", "fe80::/10", "::1/128",
    )
]


def _reach(host: str | None) -> str:
    """Whether a host is an address inside home or VPN ranges, another address or a name."""
    if not host:
        return "none"
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return "name"
    return "private" if any(address in net for net in _HOME_NETS if net.version == address.version) else "public"


def collect_urls(st: Storage, nabu_domains: list[str]) -> dict[str, Any] | None:
    data = st.load("core.config")
    if not isinstance(data, dict):
        return None

    def kind(url: str | None) -> str:
        if not url:
            return "none"
        parsed = urlparse(url)
        host = parsed.hostname or ""
        if any(host.endswith(d) for d in nabu_domains):
            return "nabu_casa"
        return parsed.scheme if parsed.scheme in ("http", "https") else "other"

    return {
        "external_url": kind(data.get("external_url")),
        "internal_url": kind(data.get("internal_url")),
        # private address, public address or a name; the address itself stays out
        "external_host": _reach(urlparse(data.get("external_url") or "").hostname),
    }


def collect_assistants(st: Storage, rules: dict[str, Any]) -> dict[str, Any] | None:
    """Count entities exposed to each assistant, with sensitive kinds."""
    exposed = st.load("homeassistant.exposed_entities")
    registry = st.load("core.entity_registry")
    if not isinstance(exposed, dict) and not isinstance(registry, dict):
        return None
    sensitive_domains = set(rules["sensitive_domains"])
    cover_classes = set(rules["sensitive_cover_classes"])
    result: dict[str, dict[str, Any]] = {}

    def entry(assistant: str) -> dict[str, Any]:
        return result.setdefault(assistant, {"exposed": 0, "expose_new": None, "sensitive": {}})

    def count(assistant: str, entity_id: str, device_class: str | None) -> None:
        item = entry(assistant)
        item["exposed"] += 1
        domain = entity_id.split(".", 1)[0]
        if domain in sensitive_domains or (domain == "cover" and device_class in cover_classes):
            item["sensitive"][domain] = item["sensitive"].get(domain, 0) + 1

    if isinstance(exposed, dict):
        for assistant, settings in (exposed.get("assistants") or {}).items():
            entry(assistant)["expose_new"] = (settings or {}).get("expose_new")
        for entity_id, item in (exposed.get("exposed_entities") or {}).items():
            for assistant, opts in ((item or {}).get("assistants") or {}).items():
                if (opts or {}).get("should_expose"):
                    count(assistant, entity_id, None)
    if isinstance(registry, dict):
        for ent in registry.get("entities", []):
            for assistant, opts in (ent.get("options") or {}).items():
                if isinstance(opts, dict) and opts.get("should_expose"):
                    device_class = ent.get("device_class") or ent.get("original_device_class")
                    count(assistant, ent.get("entity_id", ""), device_class)
    del exposed, registry
    return result


def _parse_dt(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def collect_backup(st: Storage, now: datetime) -> dict[str, Any] | None:
    data = st.load("backup")
    if not isinstance(data, dict) or not isinstance(data.get("config"), dict):
        return None
    cfg = data["config"]
    create = cfg.get("create_backup") or {}
    agent_cfg = cfg.get("agents") or {}
    agents = [
        {
            "id": mask_agent_id(agent_id),
            # copies are encrypted unless the agent is explicitly unprotected
            "protected": bool((agent_cfg.get(agent_id) or {}).get("protected", True)),
        }
        for agent_id in create.get("agent_ids") or []
    ]
    schedule = cfg.get("schedule") or {}
    retention = cfg.get("retention") or {}
    completed = _parse_dt(cfg.get("last_completed_automatic_backup"))
    attempted = _parse_dt(cfg.get("last_attempted_automatic_backup"))
    age_days = None
    if completed is not None:
        ref = now if completed.tzinfo else now.replace(tzinfo=None)
        age_days = max(0, (ref - completed).days)
    return {
        "automatic": bool(cfg.get("automatic_backups_configured")),
        "password_set": bool(create.get("password")),
        "agents": agents,
        "include_database": bool(create.get("include_database", True)),
        "schedule_recurrence": schedule.get("recurrence", "never"),
        "schedule_days": list(schedule.get("days") or []),
        "retention_copies": retention.get("copies"),
        "retention_days": retention.get("days"),
        "last_completed": completed.isoformat() if completed else None,
        "last_attempted": attempted.isoformat() if attempted else None,
        "age_days": age_days,
        "backups_count": len(data.get("backups") or []),
    }


_MAX_MODELS = 600
_SECRET_HINT = ("password", "token", "secret", "api_key", "apikey", "psk", "auth_key", "key")


def _host_kind(host: Any) -> str:
    if not isinstance(host, str) or not host:
        return "none"
    try:
        return "private" if ipaddress.ip_address(host).is_private else "public"
    except ValueError:
        return "name"


def collect_integrations(st: Storage) -> list[dict[str, Any]] | None:
    """One row per integration domain with flags, never with values."""
    data = st.load("core.config_entries")
    if not isinstance(data, dict):
        return None
    rows: dict[str, dict[str, Any]] = {}
    for item in data.get("entries", []):
        domain = item.get("domain", "")
        row = rows.setdefault(
            domain,
            {
                "domain": domain,
                "entries": 0,
                "has_credentials": False,
                "verify_ssl_off": False,
                "secure_off": False,
                "hosts": [],
            },
        )
        row["entries"] += 1
        cfg = item.get("data") or {}
        if any(any(h in str(k).lower() for h in _SECRET_HINT) and v for k, v in cfg.items()):
            row["has_credentials"] = True
        if cfg.get("verify_ssl") is False:
            row["verify_ssl_off"] = True
        if cfg.get("secure") is False:
            row["secure_off"] = True
        kind = _host_kind(cfg.get("host"))
        if kind != "none" and kind not in row["hosts"]:
            row["hosts"].append(kind)
    del data
    return sorted(rows.values(), key=lambda r: r["domain"])


def collect_devices(st: Storage, top: int = 15) -> dict[str, Any] | None:
    data = st.load("core.device_registry")
    if not isinstance(data, dict):
        return None
    devices = data.get("devices", [])
    counts = Counter((d.get("manufacturer") or "").strip() or "?" for d in devices)
    ranked = counts.most_common()

    def text(value: Any) -> str | None:
        value = str(value).strip()[:80] if value is not None else ""
        return value or None

    by_id = {d.get("id"): d for d in devices if d.get("id")}

    def firmware(device: dict[str, Any]) -> tuple[Any, Any]:
        """Channels, phases, volumes and drives are devices of their own: they carry the firmware of the device they belong to.

        Their own entry is empty or stays at the version of the day they were created.
        """
        parent = by_id.get(device.get("via_device_id"))
        same = parent and (parent.get("manufacturer"), parent.get("model")) == (device.get("manufacturer"), device.get("model"))
        if same:
            return parent.get("sw_version") or device.get("sw_version"), device.get("hw_version") or parent.get("hw_version")
        return device.get("sw_version"), device.get("hw_version")

    # one row per distinct model and firmware; names, ids and addresses of devices stay out
    models = Counter(
        (text(d.get("manufacturer")), text(d.get("model")), text(d.get("model_id")), *(text(value) for value in firmware(d)))
        for d in devices
        if d.get("manufacturer") and (d.get("model") or d.get("model_id")) and not d.get("disabled_by")
    )
    rows = [
        {"manufacturer": m, "model": model, "model_id": model_id, "sw_version": sw, "hw_version": hw, "count": count}
        for (m, model, model_id, sw, hw), count in models.most_common(_MAX_MODELS)
    ]
    return {
        "total": len(devices),
        "by_manufacturer": [{"manufacturer": m, "count": c} for m, c in ranked[:top]],
        "other_manufacturers": max(0, len(ranked) - top),
        "models": rows,
        "models_truncated": len(models) > _MAX_MODELS,
    }


def collect_store(st: Storage) -> dict[str, Any] | None:
    """Installed entries of the component store (HACS; some systems name it marketplace)."""
    for name in ("hacs", "marketplace"):
        data = st.load(f"{name}.repositories")
        if isinstance(data, dict):
            break
        st.status.pop(f"{name}.repositories", None)  # absence of a store is not an error
    else:
        return None
    flagged = st.load(f"{name}.critical")
    if not isinstance(flagged, list):
        st.status.pop(f"{name}.critical", None)
        flagged = []
    critical = {str(item.get("repository", "")).lower() for item in flagged if isinstance(item, dict)}
    installed = []
    for item in data.values():
        if not isinstance(item, dict) or not item.get("installed"):
            continue
        repo = str(item.get("full_name") or "")
        installed.append(
            {
                "repository": repo[:120],
                "category": str(item.get("category") or ""),
                "domain": str(item.get("domain") or "") or None,
                "installed_version": str(item.get("version_installed") or item.get("installed_commit") or "") or None,
                "latest_version": str(item.get("last_version") or item.get("last_commit") or "") or None,
                "last_updated": str(item.get("last_updated") or "")[:10] or None,
                "critical": repo.lower() in critical,
            }
        )
    del data
    return {"name": name, "installed": sorted(installed, key=lambda r: r["repository"].lower())}


def collect_esphome(st: Storage) -> dict[str, Any] | None:
    """How many ESPHome devices talk to Home Assistant with an encryption key. The key is never read out."""
    data = st.load("core.config_entries")
    if not isinstance(data, dict):
        return None
    entries = [e for e in data.get("entries", []) if e.get("domain") == "esphome" and not e.get("disabled_by")]
    encrypted = sum(1 for e in entries if (e.get("data") or {}).get("noise_psk"))
    del data
    return {"entries": len(entries), "encrypted": encrypted}


def known_network_ids(st: Storage) -> tuple[set[str], set[str]]:
    """MAC addresses and host addresses HA already knows. For matching only, never stored."""
    macs: set[str] = set()
    hosts: set[str] = set()
    registry = st.load("core.device_registry")
    for device in (registry or {}).get("devices", []) if isinstance(registry, dict) else []:
        for kind, value in device.get("connections") or []:
            if kind == "mac" and isinstance(value, str):
                macs.add(value.lower())
    entries = st.load("core.config_entries")
    for item in (entries or {}).get("entries", []) if isinstance(entries, dict) else []:
        cfg = item.get("data") or {}
        for key in ("host", "ip_address", "ip", "address"):
            value = cfg.get(key)
            if isinstance(value, str):
                try:
                    hosts.add(str(ipaddress.ip_address(value)))
                except ValueError:
                    continue
    return macs, hosts


def _address(value: Any) -> str | None:
    try:
        return str(ipaddress.ip_address(value)) if isinstance(value, str) else None
    except ValueError:
        return None


def ha_hosts(st: Storage) -> tuple[dict[str, dict[str, list[str]]], dict[str, dict[str, list[str]]]]:
    """What Home Assistant has at an address and at a MAC: integrations and kinds of entities. MACs are for matching only."""

    def items(key: str, name: str) -> list[dict[str, Any]]:
        data = st.load(key)
        rows = data.get(name, []) if isinstance(data, dict) else []
        return [row for row in rows if isinstance(row, dict)]

    entry_domain: dict[str, str] = {}
    entry_hosts: dict[str, set[str]] = {}
    for number, item in enumerate(items("core.config_entries", "entries")):
        if not isinstance(item.get("domain"), str):
            continue
        key = item["entry_id"] if isinstance(item.get("entry_id"), str) else f"#{number}"
        entry_domain[key] = item["domain"][:40]
        cfg = item.get("data") or {}
        for name in ("host", "ip_address", "ip", "address"):
            address = _address(cfg.get(name))
            if address:
                entry_hosts.setdefault(key, set()).add(address)
    by_entry: dict[str, set[str]] = {}
    by_device: dict[str, set[str]] = {}
    for item in items("core.entity_registry", "entities"):
        entity_id = item.get("entity_id")
        if not isinstance(entity_id, str) or "." not in entity_id:
            continue
        for owner, target in ((item.get("config_entry_id"), by_entry), (item.get("device_id"), by_device)):
            if isinstance(owner, str):
                target.setdefault(owner, set()).add(entity_id.split(".", 1)[0])

    by_ip: dict[str, tuple[set[str], set[str]]] = {}
    by_mac: dict[str, tuple[set[str], set[str]]] = {}

    def add(target: dict[str, tuple[set[str], set[str]]], key: str, domains: set[str], kinds: set[str]) -> None:
        slot = target.setdefault(key, (set(), set()))
        slot[0].update(domains)
        slot[1].update(kinds)

    for key, hosts in entry_hosts.items():
        for address in hosts:
            add(by_ip, address, {entry_domain[key]}, by_entry.get(key, set()))
    for device in items("core.device_registry", "devices"):
        domains = {entry_domain[e] for e in device.get("config_entries") or [] if e in entry_domain}
        kinds = by_device.get(device["id"], set()) if isinstance(device.get("id"), str) else set()
        for pair in device.get("connections") or []:
            if len(pair) == 2 and pair[0] == "mac" and isinstance(pair[1], str):
                add(by_mac, pair[1].lower(), domains, kinds)
        url = device.get("configuration_url")
        address = _address(urlparse(url).hostname) if isinstance(url, str) else None
        if address:
            add(by_ip, address, domains, kinds)

    def plain(found: dict[str, tuple[set[str], set[str]]]) -> dict[str, dict[str, list[str]]]:
        return {key: {"domains": sorted(d), "entities": sorted(e)} for key, (d, e) in found.items()}

    return plain(by_ip), plain(by_mac)


def collect_onboarding(st: Storage) -> dict[str, Any] | None:
    """Finished steps of the first-time setup."""
    data = st.load("onboarding")
    if not isinstance(data, dict):
        return None
    done = data.get("done")
    return {"done": sorted(str(step)[:40] for step in done) if isinstance(done, list) else []}


_ANALYTICS_KINDS = ("base", "diagnostics", "usage", "statistics", "snapshots")


def collect_analytics(st: Storage) -> dict[str, Any] | None:
    """Which kinds of usage data the instance shares. The instance id is never read out."""
    data = st.load("core.analytics")
    if st.status.get("core.analytics") == "missing":
        st.status.pop("core.analytics")  # without the file nothing is shared
        data = {}
    if not isinstance(data, dict):
        return None
    prefs = data.get("preferences") if isinstance(data.get("preferences"), dict) else {}
    return {kind: bool(prefs.get(kind)) for kind in _ANALYTICS_KINDS}


_MAX_REPAIRS = 200
# hex ids and ULIDs inside issue ids
_ID_PART = re.compile(r"[0-9a-fA-F]{8,}|[0-9A-HJKMNP-TV-Z]{26}")


def collect_repairs(st: Storage) -> dict[str, Any] | None:
    """Open entries of the repairs list: integration and kind, without ids of entries or devices."""
    data = st.load("repairs.issue_registry")
    if st.status.get("repairs.issue_registry") == "missing":
        st.status.pop("repairs.issue_registry")  # no file, no entries
        data = {}
    if not isinstance(data, dict):
        return None
    issues = [item for item in data.get("issues") or [] if isinstance(item, dict)]
    open_items: Counter[tuple[str, str, str | None]] = Counter()
    for item in issues:
        if item.get("dismissed_version"):
            continue
        key = str(item.get("translation_key") or item.get("issue_id") or "")
        key = _ID_PART.sub("", key).strip("_-. ")[:60] or "?"
        severity = item.get("severity") if item.get("severity") in ("error", "warning", "critical") else None
        domain = str(item.get("issue_domain") or item.get("domain") or "?")[:40]
        open_items[(domain, key, severity)] += 1
    rows = [
        {"domain": domain, "key": key, "severity": severity, "count": count}
        for (domain, key, severity), count in sorted(open_items.items(), key=lambda kv: (kv[0][0], kv[0][1]))
    ]
    return {
        "open": rows[:_MAX_REPAIRS],
        "open_total": sum(open_items.values()),
        "dismissed": sum(1 for item in issues if item.get("dismissed_version")),
    }
