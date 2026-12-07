"""Collectors turn an installation into a facts document without secrets."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from ..const import SCHEMA_VERSION, SOURCES_OFFLINE, VERSION
from . import storage as st_mod
from .yaml_config import collect_yaml

QUESTION_KEYS = ("third_parties", "indoor_cameras", "remote_access", "shared_network")


def normalize_answers(answers: dict[str, str] | None) -> dict[str, str]:
    """Questionnaire with 'unknown' as the conservative default."""
    answers = answers or {}
    result = {key: answers.get(key, "unknown") for key in QUESTION_KEYS}
    for key, value in result.items():
        if value not in ("yes", "no", "unknown"):
            raise ValueError(f"answer {key} must be yes, no or unknown")
    audience = answers.get("audience", "owner")
    if audience not in ("owner", "installer"):
        raise ValueError("answer audience must be owner or installer")
    result["audience"] = audience
    return result


def _custom_components(config_dir: Path, store: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    managed = {
        row["domain"]: row for row in (store or {}).get("installed", []) if row["category"] == "integration" and row["domain"]
    }
    result = []
    base = config_dir / "custom_components"
    if not base.is_dir():
        return result
    for manifest in sorted(base.glob("*/manifest.json")):
        try:
            doc = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        domain = str(doc.get("domain") or manifest.parent.name)
        row = managed.get(domain)
        result.append(
            {
                "domain": domain,
                "version": str(doc.get("version") or ""),
                "documentation": str(doc.get("documentation") or ""),
                # from the component store, if it manages this component
                "repository": row["repository"] if row else None,
                "latest_version": row["latest_version"] if row else None,
                "last_updated": row["last_updated"] if row else None,
                "critical": bool(row and row["critical"]),
                # filled by the online lookup, only with consent
                "online": None,
            }
        )
    return result


def _core_version(config_dir: Path) -> str | None:
    path = config_dir / ".HA_VERSION"
    try:
        return path.read_text(encoding="utf-8").strip() or None
    except OSError:
        return None


def collect(
    config_dir: Path,
    rules: dict[str, Any],
    *,
    now: datetime,
    answers: dict[str, str] | None = None,
    anonymize: bool = False,
) -> dict[str, Any]:
    """Offline collection from a config directory (M2). Supervisor and network come later."""
    store = st_mod.Storage(config_dir)
    auth = st_mod.collect_accounts(store, anonymize, rules.get("service_accounts"))
    yaml_facts = collect_yaml(config_dir, rules)
    integrations = st_mod.collect_integrations(store)
    domains = {row["domain"] for row in integrations or []}

    component_store = st_mod.collect_store(store)
    bundle = rules.get("bundle") or {}

    http = st_mod.collect_http(store)
    if http is None:
        fallback = yaml_facts["http_yaml"]
        http = {
            "source": "configuration.yaml" if fallback else "default",
            "login_attempts_threshold": (fallback or {}).get("login_attempts_threshold", -1),
            "ip_ban_enabled": (fallback or {}).get("ip_ban_enabled", True),
            "ssl_profile": None,
            "server_port": (fallback or {}).get("server_port", 8123),
            "cors_any_origin": (fallback or {}).get("cors_any_origin", False),
            "cors_allowed_origins_count": 0,
            "use_x_frame_options": (fallback or {}).get("use_x_frame_options", True),
            "use_x_forwarded_for": (fallback or {}).get("use_x_forwarded_for", False),
            "trusted_proxies_count": (fallback or {}).get("trusted_proxies_count", 0),
            "trusted_proxies_any": (fallback or {}).get("trusted_proxies_any", False),
            "trusted_proxies_wide": (fallback or {}).get("trusted_proxies_wide", 0),
            "pending_change": False,
        }

    facts: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "scan_id": now.isoformat(timespec="seconds"),
        "scanner": {
            "version": VERSION,
            "rules_version": rules["version"],
            "rules_source": bundle.get("source", "image"),
            "rules_created": bundle.get("created"),
        },
        "mode": "offline",
        "sources": sorted(SOURCES_OFFLINE),
        "anonymized": anonymize,
        "instance": {
            "core_version": _core_version(config_dir),
            "config_entries": sum(row["entries"] for row in integrations or []),
            "integrations": len(domains),
        },
        "accounts": auth["accounts"],
        "tokens": auth["tokens"],
        "auth_providers": {
            "used": auth["providers_used"],
            "configured": yaml_facts["auth_providers_configured"],
            "mfa_modules_configured": yaml_facts["mfa_modules_configured"],
        },
        "http": http,
        "cloud": st_mod.collect_cloud(store, config_dir),
        "urls": st_mod.collect_urls(store, rules["nabu_casa_domains"]),
        "assistants": st_mod.collect_assistants(store, rules),
        "backup": st_mod.collect_backup(store, now),
        "onboarding": st_mod.collect_onboarding(store),
        "analytics": st_mod.collect_analytics(store),
        "repairs": st_mod.collect_repairs(store),
        "ha_hosts": st_mod.ha_hosts(store)[0],
        "integrations": integrations,
        "custom_components": _custom_components(config_dir, component_store),
        "component_store": (
            {"name": component_store["name"], "installed": len(component_store["installed"])} if component_store else None
        ),
        "devices": st_mod.collect_devices(store),
        "esphome": st_mod.collect_esphome(store),
        "yaml": yaml_facts["yaml"],
        "yaml_findings": yaml_facts["yaml_findings"],
        "zigbee": {
            "zha_present": "zha" in domains,
            "unsecured_rejoins": yaml_facts["unsecured_rejoins"],
            "key_in_clear": yaml_facts["key_in_clear"],
        },
        # filled by the add-on run (scan.py); None means not collected
        "system": None,
        "addons": None,
        "mounts": None,
        "network": None,
        "host_ports": None,
        "lan": None,
        "router": None,
        "supervisor_status": {},
        "questionnaire": normalize_answers(answers),
        "storage_status": dict(sorted(store.status.items())),
        "not_available": [
            {"collector": name, "reason": "offline"}
            for name in ("supervisor", "host_net", "lan", "router", "online")
        ],
    }
    return facts
