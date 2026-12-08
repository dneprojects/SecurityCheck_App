"""Accounts of vendor and installer: ACC-08, ACC-09 and their part in ACC-01 and ACC-02."""

from __future__ import annotations

from conftest import HUMANS, SECRETS, _user, edit_store, write_store

from security_check import fixes
from security_check.i18n import Texts

VENDOR, INSTALLER = "bbbb0001", "bbbb0002"


def _add(config, *users, login=None):
    def change(data):
        for user in users:
            data["users"].append(user)
            data["credentials"].append(
                {"id": f"cred-{user['id']}", "user_id": user["id"], "auth_provider_type": "homeassistant",
                 "auth_provider_id": None, "data": {"username": login or user["name"]}}
            )

    edit_store(config, "auth", change)


def _mfa(config, *uids):
    write_store(config, "auth_module.totp", {"users": {uid: SECRETS["totp"] for uid in uids}})


def test_without_the_accounts_both_checks_do_not_apply(config, scan):
    result = scan(config)
    assert result.status("ACC-08") == result.status("ACC-09") == "not_applicable"
    assert all(a["service"] is None for a in result.facts["accounts"])


def test_vendor_account_is_rated_on_its_own(config, scan):
    _add(config, _user(VENDOR, "habitron_admin", admin=True))
    _mfa(config, *HUMANS)
    result = scan(config)
    assert result.keys("ACC-09") == {"remote": "critical"}
    assert result.of("ACC-09")[0].affected == ["habitron_admin"]
    assert result.status("ACC-01") == "ok"  # counted once
    # without remote access the password is reachable from the home network only
    edit_store(config, "cloud", lambda d: d.update(remote_enabled=False))
    assert scan(config).keys("ACC-09") == {"remote": "high"}


def test_vendor_account_with_second_factor_or_local_only_is_fine(config, scan):
    _add(config, _user(VENDOR, "habitron_admin", admin=True))
    _mfa(config, VENDOR)
    assert scan(config).status("ACC-09") == "ok"
    _mfa(config)
    edit_store(config, "auth", lambda d: d["users"][-1].update(local_only=True))
    result = scan(config)
    assert result.status("ACC-09") == "ok"
    assert "habitron_admin" not in [n for f in result.of("ACC-01") for n in f.affected]


def test_vendor_account_does_not_count_as_administrator(config, scan):
    def demote(data):
        for index in (1, 3):
            data["users"][index]["group_ids"] = ["system-users"]

    edit_store(config, "auth", demote)
    _add(config, _user(VENDOR, "habitron_admin", admin=True))
    finding = scan(config).of("ACC-02")[0]
    assert finding.status == "ok" and finding.evidence.endswith("Nicht mitgezählt: habitron_admin.")
    _add(config, _user(INSTALLER, "habitron_installer", admin=True))
    finding = scan(config).of("ACC-02")[0]
    assert (finding.key, finding.severity) == ("many_admins", "medium")
    assert finding.affected == ["Anna Beispiel", "habitron_installer"]
    assert finding.evidence == "2 von 6 Konten sind Administrator. Nicht mitgezählt: habitron_admin."


def test_installer_account_is_a_note_while_it_may_log_in_from_outside(config, scan):
    _add(config, _user(INSTALLER, "habitron_installer", admin=True))
    finding = scan(config).of("ACC-08")[0]
    assert (finding.key, finding.severity, finding.affected) == ("active", "info", ["habitron_installer"])
    assert "Administrator: ja. Zweiter Faktor: nein." in finding.evidence
    edit_store(config, "auth", lambda d: d["users"][-1].update(local_only=True))
    assert scan(config).status("ACC-08") == "ok"
    edit_store(config, "auth", lambda d: d["users"][-1].update(local_only=False, is_active=False))
    assert scan(config).status("ACC-08") == "ok"


def test_accounts_are_found_by_login_name_and_keep_no_login_name(config, scan):
    _add(config, _user(VENDOR, "Service", admin=True), login="Habitron_Admin ")
    result = scan(config, anonymize=True)
    account = result.facts["accounts"][-1]
    assert account["service"] == "vendor" and account["name"] == "Ser***"
    assert result.of("ACC-09")[0].affected == ["Ser***"]
    assert "abitron_" not in str(result.facts["accounts"])


def test_vendor_finding_has_a_guide_and_installer_finding_a_fix(config, scan, rules):
    _add(config, _user(VENDOR, "habitron_admin", admin=True), _user(INSTALLER, "habitron_installer"))
    result = scan(config)
    texts = Texts("de")
    guide = fixes.guide(result.of("ACC-09")[0].to_dict(), texts, rules)
    assert guide["title"] == "Konto des Herstellers absichern" and guide["recheck"] is True
    assert guide["links"] == [{"href": "/config/users", "label": "Benutzer öffnen", "target": "_top"}]
    installer = result.of("ACC-08")[0].to_dict()
    assert fixes.find(installer).fix_id == "FIX-ACC-08" and fixes.guide(installer, texts, rules) is None
