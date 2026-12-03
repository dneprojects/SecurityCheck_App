"""The fourteen checks added with 0.4.0, each against a variant of the synthetic instance."""

from __future__ import annotations

from datetime import timedelta

import pytest
from conftest import NOW, SECRETS, _token, edit_store, write_store

NEW_CHECKS = (
    "ACC-05", "ACC-06", "ACC-07", "CLD-02", "CLD-04", "CLD-05", "CLD-06",
    "CFG-02", "CFG-04", "CFG-05", "CFG-08", "BAK-02", "BAK-04", "GEN-01",
)


def test_weak_instance_has_no_finding_from_the_new_checks(config, scan):
    result = scan(config)
    for check_id in NEW_CHECKS:
        assert result.status(check_id) in ("ok", "not_applicable"), check_id
    assert result.status("CLD-06") == "not_applicable"
    assert "3 Backup-Ziele, davon 1" in result.of("BAK-02")[0].evidence
    assert result.of("CFG-02")[0].evidence == "Verweise auf secrets.yaml: 1."
    assert result.of("GEN-01")[0].evidence == "4 Integrationen eingerichtet, 1 eigene installiert. 3 Geräte."


# --- ACC-05 -----------------------------------------------------------------

def _old_token(name: str, days: int, *, used: bool = True) -> dict:
    token = _token("aaaa0004", "long_lived_access_token", name)
    token["id"] = f"tok-{name}"
    stamp = (NOW - timedelta(days=days)).isoformat()
    token["created_at"] = stamp
    token["last_used_at"] = stamp if used else None
    return token


def test_unused_long_lived_tokens(config, scan):
    edit_store(
        config,
        "auth",
        lambda d: d["refresh_tokens"].extend([_old_token("Alter Dienst", 200), _old_token("Nie benutzt", 400, used=False), _old_token("Frisch", 179)]),
    )
    result = scan(config)
    assert result.keys("ACC-05") == {"unused": "low"}
    finding = result.of("ACC-05")[0]
    assert finding.title == "Langlebige Zugriffstoken ohne Nutzung" and finding.evidence.startswith("2 von 4 Token")
    assert finding.affected == ["Alter Dienst (Service Admin, 200 Tage)", "Nie benutzt (Service Admin, 400 Tage)"]
    assert finding.fix == {"mode": "guided", "fix_id": "FIX-ACC-05"}
    # neither the token nor its key reaches the facts
    assert SECRETS["refresh_token"] not in str(result.facts) and SECRETS["jwt_key"] not in str(result.facts)


def test_many_long_lived_tokens(config, scan):
    edit_store(config, "auth", lambda d: d["refresh_tokens"].extend(_old_token(f"Dienst {i}", 1) for i in range(10)))
    assert scan(config).keys("ACC-05") == {"many": "medium"}


def test_token_names_are_shortened_in_anonymized_reports(config, scan):
    edit_store(config, "auth", lambda d: d["refresh_tokens"].append(_old_token("Wallbox Garage", 300)))
    finding = scan(config, anonymize=True).of("ACC-05")[0]
    assert finding.affected == ["Wal*** (Ser***, 300 Tage)"]


# --- ACC-06, ACC-07 ---------------------------------------------------------

def test_inactive_accounts_and_accounts_without_login(config, scan):
    def change(data):
        data["users"][2]["is_active"] = False
        data["credentials"] = [c for c in data["credentials"] if c["user_id"] != "aaaa0005"]

    edit_store(config, "auth", change)
    result = scan(config)
    assert result.keys("ACC-06") == {"inactive": "info", "no_login": "info"}
    assert [f.affected for f in result.of("ACC-06")] == [["gast"], ["Bea"]]


def test_setup_without_owner_is_critical(config, scan):
    def no_owner(data):
        for user in data["users"]:
            user["is_owner"] = False

    edit_store(config, "auth", no_owner)
    assert scan(config).keys("ACC-07") == {"no_owner": "critical"}
    # a finished first step counts, as it does for Home Assistant
    write_store(config, "onboarding", {"done": ["user", "core_config"]})
    result = scan(config)
    assert result.status("ACC-07") == "ok"
    assert result.facts["onboarding"] == {"done": ["core_config", "user"]}


# --- CLD-02 -----------------------------------------------------------------

@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://haus.example.org:8443", {"own_url": "medium"}),
        ("http://203.0.113.9:8123", {"own_url": "medium"}),
        ("https://abcdefnever.ui.nabu.casa", None),
        ("http://192.168.1.5:8123", None),
        ("http://100.101.102.103:8123", None),
        (None, None),
    ],
)
def test_own_external_address(config, scan, url, expected):
    edit_store(config, "core.config", lambda d: d.update(external_url=url))
    result = scan(config)
    if expected is None:
        assert result.status("CLD-02") == "ok"
    else:
        assert result.keys("CLD-02") == expected
    assert "example.org" not in str(result.facts) and "203.0.113.9" not in str(result.facts)


# --- CLD-04, CLD-05, CLD-06 -------------------------------------------------

def test_ai_service_with_exposed_entities(config, scan):
    edit_store(config, "core.config_entries", lambda d: d["entries"].append({"domain": "openai_conversation", "data": {"api_key": SECRETS["entry_password"]}}))
    finding = scan(config).of("CLD-04")[0]
    assert (finding.key, finding.severity) == ("with_entities", "low")
    assert "freigegeben: 22 Entitäten, davon sensibel: 1" in finding.evidence
    assert SECRETS["entry_password"] not in finding.evidence


def test_ai_service_without_exposed_entities(config, scan):
    edit_store(config, "core.config_entries", lambda d: d["entries"].append({"domain": "anthropic", "data": {}}))
    edit_store(config, "homeassistant.exposed_entities", lambda d: d.update(exposed_entities={}))

    def hide(data):
        for entity in data["entities"]:
            entity["options"]["conversation"]["should_expose"] = False

    edit_store(config, "core.entity_registry", hide)
    assert scan(config).keys("CLD-04") == {"service": "info"}
    assert scan(config, answers={"indoor_cameras": "yes"}).keys("CLD-04") == {"service": "low"}


def test_shared_usage_data(config, scan):
    write_store(
        config,
        "core.analytics",
        {"onboarded": True, "uuid": "0123456789abcdef0123456789abcdef", "preferences": {"base": True, "diagnostics": True, "usage": False}},
    )
    result = scan(config)
    finding = result.of("CLD-05")[0]
    assert (finding.key, finding.severity) == ("shared", "info")
    assert finding.evidence == "Eingeschaltet: Basisdaten, Diagnose und Absturzberichte."
    assert "0123456789abcdef" not in str(result.facts)
    write_store(config, "core.analytics", {"preferences": {}})
    assert scan(config).status("CLD-05") == "ok"


def test_unreadable_store_is_not_checked(config, scan):
    (config / ".storage" / "core.analytics").write_text("{broken", encoding="utf-8")
    (config / ".storage" / "repairs.issue_registry").write_text("{broken", encoding="utf-8")
    result = scan(config)
    assert result.of("CLD-05")[0].key == result.of("CFG-08")[0].key == "file_unreadable"
    assert result.status("CLD-05") == result.status("CFG-08") == "not_checked"


def test_linked_instance(config, scan):
    entry = {"domain": "remote_homeassistant", "data": {"host": "192.168.1.9", "access_token": SECRETS["entry_password"], "secure": False, "verify_ssl": False}}
    edit_store(config, "core.config_entries", lambda d: d["entries"].append(entry))
    finding = scan(config).of("CLD-06")[0]
    assert (finding.key, finding.severity) == ("insecure", "medium")
    assert finding.evidence == "Verschlüsselung: nein. Zertifikatsprüfung: nein."
    edit_store(config, "core.config_entries", lambda d: d["entries"][-1]["data"].update(secure=True, verify_ssl=True))
    assert scan(config).status("CLD-06") == "ok"


# --- CFG-02 -----------------------------------------------------------------

def test_secret_references_without_file(config, scan):
    (config / "secrets.yaml").unlink()
    finding = scan(config).of("CFG-02")[0]
    assert (finding.key, finding.severity) == ("missing", "info")


def test_secrets_file_unused(config, scan):
    text = (config / "configuration.yaml").read_text(encoding="utf-8").replace("!secret mqtt_password", "abc")
    (config / "configuration.yaml").write_text(text + "\n# password: !secret old\n", encoding="utf-8")
    result = scan(config)
    assert result.facts["yaml"]["secret_refs"] == 0  # a commented line is no reference
    assert result.keys("CFG-02") == {"unused": "info"}


def test_secrets_file_is_never_opened(config, scan, monkeypatch):
    from pathlib import Path

    opened: list[str] = []
    real_open, real_read = Path.open, Path.read_text

    def spy_open(self, *args, **kwargs):
        opened.append(self.name)
        return real_open(self, *args, **kwargs)

    def spy_read(self, *args, **kwargs):
        opened.append(self.name)
        return real_read(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", spy_open)
    monkeypatch.setattr(Path, "read_text", spy_read)
    scan(config)
    assert "configuration.yaml" in opened and "secrets.yaml" not in opened


# --- CFG-04, CFG-05 ---------------------------------------------------------

@pytest.mark.parametrize(
    ("proxies", "expected"),
    [
        (["0.0.0.0/0"], {"any_proxy": "critical"}),
        ([], {"no_proxies": "high"}),
        (["172.30.33.0/24", "10.0.0.0/8"], {"wide_proxy": "medium"}),
        (["172.30.33.2", "192.168.1.0/24"], None),
    ],
)
def test_proxy_settings(config, scan, proxies, expected):
    edit_store(config, "http", lambda d: d["stable"].update(use_x_forwarded_for=True, trusted_proxies=proxies))
    result = scan(config)
    if expected is None:
        assert result.status("CFG-04") == "ok"
    else:
        assert result.keys("CFG-04") == expected
    assert "172.30.33" not in str(result.facts)


def test_trusted_proxies_without_forwarding_are_ignored(config, scan):
    edit_store(config, "http", lambda d: d["stable"].update(trusted_proxies=["0.0.0.0/0"]))
    assert scan(config).status("CFG-04") == "ok"


def test_proxy_settings_from_yaml(config, scan):
    (config / ".storage" / "http").unlink()
    text = "http:\n  use_x_forwarded_for: true\n  trusted_proxies:\n    - 0.0.0.0/0\n  use_x_frame_options: false\n  cors_allowed_origins:\n    - '*'\n"
    (config / "configuration.yaml").write_text(text, encoding="utf-8")
    result = scan(config)
    assert result.keys("CFG-04") == {"any_proxy": "critical"}
    assert result.keys("CFG-05") == {"cors_any": "medium", "no_frame_protection": "low"}
    assert "configuration.yaml" in result.of("CFG-04")[0].evidence


def test_cors_and_frame_protection(config, scan):
    edit_store(config, "http", lambda d: d["stable"].update(cors_allowed_origins=["*"], use_x_frame_options=False))
    assert scan(config).keys("CFG-05") == {"cors_any": "medium", "no_frame_protection": "low"}


# --- CFG-08 -----------------------------------------------------------------

def _issue(domain: str, issue_id: str, *, key: str | None = None, dismissed: str | None = None) -> dict:
    return {
        "created": "2026-11-01T00:00:00+00:00", "dismissed_version": dismissed, "domain": domain, "issue_id": issue_id,
        "is_persistent": key is not None, "translation_key": key, "severity": "warning" if key else None,
        "issue_domain": None, "data": {"entry_id": "0123456789abcdef0123456789abcdef"},
    }


def test_open_repairs(config, scan):
    issues = [
        _issue("homeassistant", "config_entry_reauth_shelly_01JABCDEFGHJKMNPQRSTVWXYZ0", key="config_entry_reauth"),
        _issue("homeassistant", "config_entry_reauth_shelly_01JABCDEFGHJKMNPQRSTVWXYZ1", key="config_entry_reauth"),
        _issue("esphome", "api_password_deprecated-0123456789abcdef"),
        _issue("backup", "automatic_backup_failed", key="automatic_backup_failed", dismissed="2026.11.1"),
    ]
    write_store(config, "repairs.issue_registry", {"issues": issues})
    result = scan(config)
    assert result.keys("CFG-08") == {"security": "medium", "open": "info"}
    security, other = result.of("CFG-08")
    assert security.affected == ["esphome: api_password_deprecated"]
    assert other.affected == ["homeassistant: config_entry_reauth (2×)"] and other.title == "Offene Reparaturen"
    assert result.facts["repairs"]["dismissed"] == 1
    assert "0123456789abcdef" not in str(result.facts) and "01JABCDEFGH" not in str(result.facts)


def test_dismissed_repairs_are_ok(config, scan):
    write_store(config, "repairs.issue_registry", {"issues": [_issue("backup", "x", key="x", dismissed="2026.11.1")]})
    finding = scan(config).of("CFG-08")[0]
    assert (finding.status, finding.evidence) == ("ok", "Keine offenen Reparaturen. Ausgeblendet: 1.")


# --- BAK-02, BAK-04 ---------------------------------------------------------

@pytest.mark.parametrize(
    ("agents", "expected"),
    [
        (["hassio.local"], {"local_only": "medium"}),
        ([], {"local_only": "medium"}),
        (["hassio.local", f"synology_dsm.{SECRETS['serial']}"], {"no_offsite": "low"}),
        (["hassio.local", "google_drive.abcdef"], None),
    ],
)
def test_backup_targets(config, scan, agents, expected):
    edit_store(config, "backup", lambda d: d["config"]["create_backup"].update(agent_ids=agents))
    result = scan(config)
    if expected is None:
        assert result.status("BAK-02") == "ok"
    else:
        assert result.keys("BAK-02") == expected
        assert SECRETS["serial"] not in result.of("BAK-02")[0].evidence


def test_backup_content_note(config, scan):
    edit_store(config, "backup", lambda d: d["config"]["create_backup"].update(include_database=False))
    finding = scan(config).of("BAK-04")[0]
    assert finding.status == "ok" and "Datenbank enthalten: nein" in finding.evidence
    edit_store(config, "backup", lambda d: d["config"].update(automatic_backups_configured=False))
    result = scan(config)
    assert result.status("BAK-02") == result.status("BAK-04") == "not_applicable"


# --- GEN-01 -----------------------------------------------------------------

def test_many_custom_components(config, scan):
    import json

    for index in range(16):
        folder = config / "custom_components" / f"extra_{index}"
        folder.mkdir()
        (folder / "manifest.json").write_text(json.dumps({"domain": f"extra_{index}", "version": "1.0.0"}), encoding="utf-8")
    finding = scan(config).of("GEN-01")[0]
    assert (finding.key, finding.severity) == ("many_custom", "low")
    assert finding.title == "Viele eigene Integrationen" and "17 eigene" in finding.evidence
