"""Synthetic Home Assistant config directory. All values are invented."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

import pytest

from security_check.collectors import collect
from security_check.i18n import Texts
from security_check.rules import load_rules, run

NOW = datetime(2026, 12, 2, 10, 0, tzinfo=timezone.utc)

# Strings that must never show up in any output.
SECRETS = {
    "refresh_token": "REFRESHTOKEN-9f1c2b7e-never-in-report",
    "jwt_key": "JWTKEY-5a5a5a5a-never-in-report",
    "totp": "TOTPSECRETJBSWY3DPEHPK3PXP",
    "client_secret": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "supla_token": "MzFhYTNiZTAwNDk0Y2M0ZTBiNGI5NTU1ZDk2YjQ2.aHR0cHM6Ly9zdnIxLnN1cGxhLm9yZw",
    "backup_password": "BACKUP-PASS-never-in-report",
    "cloudhook": "https://hooks.nabu.casa/gAAAAA-never-in-report",
    "entry_password": "ENTRY-PASS-never-in-report",
    "serial": "2060QWRRQ7FS9",
    "phone": "+4915112345678",
    "email": "owner@example.org",
    "secrets_yaml": "SECRETS-YAML-VALUE-never-in-report",
    "last_ip": "203.0.113.77",
    "latitude": "48.123456",
}

CONFIGURATION_YAML = f"""
default_config:

notify:
  - name: signal
    platform: signal_messenger
    url: "http://127.0.0.1:8080"
    number: "{SECRETS['phone']}"
    recipients:
      - "{SECRETS['email']}"

home_connect_alt:
  client_id: 0A1B2C3D4E5F
  client_secret: {SECRETS['client_secret']}

mqtt_thing:
  password: !secret mqtt_password
  api_key: "{{{{ states('input_text.key') }}}}"

# supla:
#   servers:
#     - server: svr1.supla.org
#       access_token: {SECRETS['supla_token']}

zha:
  zigpy_config:
    ezsp_policies:
      TRUST_CENTER_POLICY: 0x0002 # ALLOW_UNSECURED_REJOINS

automation: !include automations.yaml
"""

AUTOMATIONS_YAML = """
- id: '1700000000000'
  alias: Test
  trigger:
    - platform: device
      device_id: 0123456789abcdef0123456789abcdef
      entity_id: fedcba9876543210fedcba9876543210
      type: turned_on
  action:
    - service: light.turn_on
      target:
        device_id:
          - 0123456789abcdef0123456789abcdef
"""


def _user(uid: str, name: str, *, owner=False, admin=False, system=False, local_only=False, active=True) -> dict:
    return {
        "id": uid,
        "group_ids": ["system-admin" if admin else "system-users"],
        "is_owner": owner,
        "is_active": active,
        "name": name,
        "system_generated": system,
        "local_only": local_only,
    }


def _token(uid: str, kind: str = "normal", client_name: str | None = None) -> dict:
    return {
        "id": f"tok-{uid}-{kind}",
        "user_id": uid,
        "client_id": "https://home-assistant.io/android",
        "client_name": client_name,
        "client_icon": None,
        "token_type": kind,
        "created_at": "2026-09-07T08:39:41.417857+00:00",
        "access_token_expiration": 1800.0,
        "token": SECRETS["refresh_token"],
        "jwt_key": SECRETS["jwt_key"],
        "last_used_at": "2026-12-01T08:00:00+00:00",
        "last_used_ip": SECRETS["last_ip"],
        "expire_at": None,
        "credential_id": f"cred-{uid}",
        "version": "2026.11.1",
    }


USERS = [
    _user("aaaa0001", "Anna Beispiel", owner=True, admin=True),
    _user("aaaa0002", "Tom", admin=True),
    _user("aaaa0003", "gast"),
    _user("aaaa0004", "Service Admin", admin=True),
    _user("aaaa0005", "Bea"),
    _user("ffff0001", "Supervisor", admin=True, system=True),
    _user("ffff0002", "Home Assistant Content", system=True, local_only=True),
]
HUMANS = [u["id"] for u in USERS if not u["system_generated"]]


def _stores() -> dict[str, Any]:
    entities = [
        {"entity_id": f"light.lamp_{i}", "device_class": None, "original_device_class": None,
         "options": {"cloud.google_assistant": {"should_expose": i < 14}, "conversation": {"should_expose": True}}}
        for i in range(20)
    ]
    entities.append(
        {"entity_id": "lock.front_door", "device_class": None, "original_device_class": None,
         "options": {"cloud.google_assistant": {"should_expose": False}, "conversation": {"should_expose": True}}}
    )
    return {
        "auth": {
            "users": USERS,
            "groups": [{"id": "system-admin", "name": "Administrators"}, {"id": "system-users", "name": "Users"}],
            "credentials": [
                {"id": f"cred-{uid}", "user_id": uid, "auth_provider_type": "homeassistant", "auth_provider_id": None,
                 "data": {"username": f"user{n}"}}
                for n, uid in enumerate(HUMANS)
            ],
            "refresh_tokens": [_token(uid) for uid in HUMANS]
            + [_token("aaaa0004", "long_lived_access_token", "Testrig"), _token("ffff0001", "system")],
        },
        "http": {
            "stable": {
                "ssl_profile": "intermediate_v6", "ip_ban_enabled": True, "use_x_frame_options": True,
                "server_port": 8123, "cors_allowed_origins": ["https://cast.home-assistant.io"],
                "login_attempts_threshold": -1, "created_at": "2026-08-01T00:00:00+00:00",
                "error": None, "error_message": None,
            },
            "pending": None,
            "yaml_migration_done": True,
        },
        "cloud": {
            "alexa_enabled": False, "google_enabled": True, "remote_enabled": True,
            "remote_allow_remote_enable": True, "google_secure_devices_pin": None,
            "cloud_user": "aaaa0099", "username": SECRETS["email"], "instance_id": "inst-never",
            "remote_domain": "abcdefnever.ui.nabu.casa",
            "cloudhooks": {"hook1": {"webhook_id": "wh1", "cloudhook_id": "ch1", "cloudhook_url": SECRETS["cloudhook"], "managed": True}},
        },
        "core.config": {
            "latitude": float(SECRETS["latitude"]), "longitude": 9.654321, "elevation": 400,
            "location_name": "Musterhaus", "external_url": None, "internal_url": None, "country": "DE",
        },
        "backup": {
            "backups": [{"backup_id": "b1", "failed_addons": [], "failed_agent_ids": [], "failed_folders": []}],
            "config": {
                "agents": {f"synology_dsm.{SECRETS['serial']}": {"protected": False, "retention": None}},
                "automatic_backups_configured": True,
                "create_backup": {
                    "agent_ids": ["hassio.local", "cloud.cloud", f"synology_dsm.{SECRETS['serial']}"],
                    "include_addons": [], "include_all_addons": True, "include_database": True,
                    "include_folders": None, "name": None, "password": SECRETS["backup_password"],
                },
                "last_attempted_automatic_backup": (NOW - timedelta(hours=5)).isoformat(),
                "last_completed_automatic_backup": (NOW - timedelta(hours=4)).isoformat(),
                "last_completed_automatic_backup_size": 2290698240,
                "retention": {"copies": 5, "days": None},
                "schedule": {"days": ["mon", "wed", "fri", "sun"], "recurrence": "custom_days", "time": None},
            },
        },
        "core.config_entries": {
            "entries": [
                {"domain": "zha", "data": {"radio_type": "ezsp", "device": {"path": "/dev/ttyUSB0"}}, "options": {}},
                {"domain": "cloud", "data": {}, "options": {}},
                {"domain": "synology_dsm", "data": {"host": "192.168.1.20", "username": "backup", "password": SECRETS["entry_password"], "verify_ssl": False}, "options": {}},
                {"domain": "shelly", "data": {"host": "192.168.1.30"}, "options": {}},
                {"domain": "shelly", "data": {"host": "192.168.1.31"}, "options": {}},
            ]
        },
        "core.device_registry": {
            "devices": [
                {"manufacturer": "Shelly", "model": "Plus 1", "sw_version": "1.4.4", "serial_number": SECRETS["serial"],
                 "connections": [["mac", "aa:bb:cc:dd:ee:01"]]},
                {"manufacturer": "Shelly", "model": "Plus 1", "sw_version": "1.4.4", "connections": []},
                {"manufacturer": "Reolink", "model": "E1 Zoom", "sw_version": "v3.0.0.2356", "connections": []},
            ]
        },
        "core.entity_registry": {"entities": entities},
        "homeassistant.exposed_entities": {
            "assistants": {"cloud.google_assistant": {"expose_new": False}, "conversation": {"expose_new": True}},
            "exposed_entities": {"sensor.legacy": {"assistants": {"conversation": {"should_expose": True}}}},
        },
    }


def write_store(config: Path, key: str, data: Any) -> None:
    doc = {"version": 1, "minor_version": 1, "key": key, "data": data}
    (config / ".storage" / key).write_text(json.dumps(doc), encoding="utf-8")


def edit_store(config: Path, key: str, change: Callable[[Any], None]) -> None:
    path = config / ".storage" / key
    doc = json.loads(path.read_text(encoding="utf-8"))
    change(doc["data"])
    path.write_text(json.dumps(doc), encoding="utf-8")


@pytest.fixture
def config(tmp_path: Path) -> Path:
    """Instance with the weaknesses found in the manual analysis."""
    root = tmp_path / "config"
    (root / ".storage").mkdir(parents=True)
    (root / ".cloud").mkdir()
    (root / ".cloud" / "production_auth.json").write_text("{}", encoding="utf-8")
    (root / ".HA_VERSION").write_text("2026.11.3", encoding="utf-8")
    for key, data in _stores().items():
        write_store(root, key, data)
    (root / "configuration.yaml").write_text(CONFIGURATION_YAML, encoding="utf-8")
    (root / "automations.yaml").write_text(AUTOMATIONS_YAML, encoding="utf-8")
    (root / "secrets.yaml").write_text(f"mqtt_password: {SECRETS['secrets_yaml']}\n", encoding="utf-8")
    cc = root / "custom_components" / "habitron"
    cc.mkdir(parents=True)
    (cc / "manifest.json").write_text(
        json.dumps({"domain": "habitron", "version": "3.4.8", "documentation": "https://github.com/dneprojects/habitron"}),
        encoding="utf-8",
    )
    return root


@pytest.fixture
def hardened(config: Path) -> Path:
    """Same instance with every M2 finding fixed."""
    write_store(config, "auth_module.totp", {"users": {uid: SECRETS["totp"] for uid in HUMANS}})

    def one_admin(data: Any) -> None:
        for user in data["users"]:
            if not user["is_owner"] and not user["system_generated"]:
                user["group_ids"] = ["system-users"]

    edit_store(config, "auth", one_admin)
    edit_store(config, "http", lambda d: d["stable"].update(login_attempts_threshold=5))
    edit_store(config, "cloud", lambda d: d.update(remote_enabled=False, remote_allow_remote_enable=False, google_enabled=False))
    edit_store(config, "backup", lambda d: d["config"].update(agents={}))

    def verify_tls(data: Any) -> None:
        for entry in data["entries"]:
            if "verify_ssl" in entry["data"]:
                entry["data"]["verify_ssl"] = True

    edit_store(config, "core.config_entries", verify_tls)
    (config / "configuration.yaml").write_text("default_config:\n\nautomation: !include automations.yaml\n", encoding="utf-8")
    return config


@pytest.fixture(scope="session")
def rules() -> dict[str, Any]:
    """Built-in rules with empty tables, so results do not move when table entries are added."""
    loaded = load_rules()
    loaded["tables"] = {"cve": {"devices": [], "homeassistant": [], "router_firmware": []}, "vendors": [], "defaults": []}
    return loaded


class Result:
    def __init__(self, facts: dict[str, Any], findings: list) -> None:
        self.facts = facts
        self.findings = findings

    def of(self, check_id: str) -> list:
        return [f for f in self.findings if f.check_id == check_id]

    def keys(self, check_id: str) -> dict[str, str]:
        """key -> severity for one check."""
        return {f.key: f.severity for f in self.of(check_id)}

    def status(self, check_id: str) -> str:
        found = self.of(check_id)
        assert len({f.status for f in found}) == 1
        return found[0].status


@pytest.fixture
def scan(rules: dict[str, Any]) -> Callable[..., Result]:
    def _scan(config_dir: Path, answers: dict[str, str] | None = None, anonymize: bool = False) -> Result:
        facts = collect(config_dir, rules, now=NOW, answers=answers, anonymize=anonymize)
        return Result(facts, run(facts, rules, Texts("de"), NOW))

    return _scan
