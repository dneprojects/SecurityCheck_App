"""The ten M2 checks against the synthetic instance and its variants."""

from __future__ import annotations

from datetime import timedelta

from conftest import HUMANS, NOW, SECRETS, edit_store, write_store

from security_check.scoring import summarize


def test_weak_instance_reproduces_manual_findings(config, scan, rules):
    result = scan(config)
    assert result.keys("ACC-01") == {"no_mfa": "critical"}
    assert result.keys("ACC-02") == {"many_admins": "high"}
    assert result.keys("ACC-03") == {"no_threshold": "medium"}
    assert result.status("ACC-04") == "ok"
    assert result.keys("CLD-01") == {"remote_on": "info"}
    assert result.keys("CLD-03") == {"assistant_on": "info"}
    assert result.keys("CFG-01") == {"plain": "high", "commented": "medium", "contact": "low"}
    assert result.keys("CFG-03") == {"unsecured_rejoins": "info"}
    assert result.keys("BAK-01") == {"agent_unprotected": "medium"}
    assert result.status("BAK-03") == "ok"

    summary = summarize(result.findings, len(rules["checks"]), rules["score_budgets"])
    assert summary["light"] == "red"
    assert result.keys("CFG-06") == {"unmanaged": "info"}
    assert result.keys("CFG-07") == {"no_verify": "low"}
    assert summary["counts"] == {"critical": 1, "high": 2, "medium": 3, "low": 2, "info": summary["counts"]["info"]}
    # outside 100, but not checked completely: three quarters of the 33 points count
    assert (summary["score"], summary["inside_factor"]) == (75, 0.75)
    assert summary["checks_not_checked"] == 23
    assert summary["checks_total"] == 51


def test_each_side_has_its_own_score_and_light(rules):
    from security_check.model.finding import Finding

    def item(check_id, severity, side, status="finding"):
        return Finding(check_id=check_id, status=status, severity=severity, side=side, weight=rules["weights"][severity])

    found = [
        item("ACC-01", "critical", "inside"),
        item("RTR-01", "high", "outside"),
        item("RTR-02", "info", "outside", status="not_checked"),
        item("BAK-01", "medium", ""),
    ]
    summary = summarize(found, 49, rules["score_budgets"])
    assert (summary["score"], summary["light"], summary["findings"]) == (85, "red", 3)  # 94 % of 100 - 0.75 * 13
    outside, inside = summary["sides"]["outside"], summary["sides"]["inside"]
    assert (outside["score"], outside["light"], outside["findings"]) == (94, "yellow", 1)
    assert (outside["checks_total"], outside["checks_not_checked"], outside["complete"], inside["complete"]) == (2, 1, False, True)
    assert (inside["score"], inside["light"], inside["checks_total"]) == (90, "red", 1)
    # the backup counts in the total only
    assert outside["counts"]["medium"] == inside["counts"]["medium"] == 0


def test_catalog_assigns_every_check_to_a_side_or_to_none(config, scan):
    from security_check.rules import load_rules

    sides = {c["id"]: c.get("side") for c in load_rules()["checks"]}
    assert {i for i, s in sides.items() if s == "outside"} == {
        "CLD-01", "CLD-02", "CLD-03", "CLD-04", "CLD-06", "CFG-04", "CFG-05", "NET-03", "RTR-01", "RTR-02", "RTR-03", "GEN-02",
    }
    assert {i for i, s in sides.items() if s is None} == {"BAK-01", "BAK-02", "BAK-03", "BAK-04", "CLD-05", "GEN-01"}
    # accounts and login count inside only
    assert {s for i, s in sides.items() if i.startswith("ACC-")} == {"inside"}
    assert set(sides.values()) == {"outside", "inside", None}
    result = scan(config)
    assert all(f.side == (sides[f.check_id] or "") for f in result.findings)


def test_score_uses_a_budget_per_severity(rules):
    from security_check.model.finding import Finding
    from security_check.scoring import deduction

    budgets = rules["score_budgets"]
    assert budgets == {"critical": 50, "high": 30, "medium": 15, "low": 5}

    def findings(**counts):
        items = []
        for severity, count in counts.items():
            for _ in range(count):
                item = Finding.__new__(Finding)
                item.severity, item.weight, item.status, item.check_id = severity, rules["weights"][severity], "finding", "X"
                item.side = "outside"  # one side alone: the total is the score of that side
                items.append(item)
        return items

    def score(**counts):
        return summarize(findings(**counts), 49, budgets)["score"]

    # each finding costs a fifth of the budget of its severity
    assert rules["weights"] == {"critical": 10, "high": 6, "medium": 3, "low": 1, "info": 0}
    assert (score(), score(critical=1), score(high=1), score(medium=1), score(low=1), score(info=5)) == (100, 90, 94, 97, 99, 100)
    assert (score(critical=2), score(critical=4), score(high=3, low=2)) == (80, 60, 80)
    # after five findings the budget of a severity is used up
    assert deduction(findings(critical=5), budgets) == deduction(findings(critical=40), budgets) == 50
    assert score(critical=40) == 50 and score(low=99) == 95 and score(high=40, medium=40) == 55
    assert score(critical=9, high=9, medium=9, low=9) == 0
    # the first run on a real system and two steps of repair
    assert (score(critical=3, high=5, medium=15, low=4), score(critical=2, high=5, medium=15, low=4), score(high=5, medium=15, low=4)) == (21, 31, 51)
    # traffic light: red with a critical finding or below 75, yellow with a high finding or below 90
    def light(**counts):
        result = summarize(findings(**counts), 49, budgets)
        return result["light"], result["light_reason"]

    assert light() == ("green", "severity") and light(medium=3, low=1) == ("green", "severity")  # 90 points
    assert light(medium=3, low=2) == ("yellow", "score") and light(medium=5, low=5) == ("yellow", "score")  # 89 and 80
    assert light(high=1) == ("yellow", "severity") and light(high=4) == ("yellow", "severity")  # 94 and 76
    assert light(high=4, low=2) == ("red", "score") and light(high=5) == ("red", "score")  # 74 and 70
    assert light(critical=1) == ("red", "severity")  # 90 points, still red
    # the scope of the run does not matter, only the findings
    assert summarize(findings(high=2), 10, budgets)["score"] == summarize(findings(high=2), 49, budgets)["score"]


def test_total_is_outside_times_the_relieved_rest(rules):
    from security_check.model.finding import Finding

    def item(severity, side, status="finding", check_id="X"):
        return Finding(check_id=check_id, status=status, severity=severity, side=side, weight=rules["weights"][severity])

    def total(*items):
        result = summarize(list(items), 51, rules["score_budgets"])
        return result["score"], result["light"], result["light_reason"], result["inside_factor"]

    def many(count, severity, side):
        return [item(severity, side) for _ in range(count)]

    inside = many(1, "critical", "inside") + many(2, "high", "inside") + many(5, "medium", "inside") + many(2, "low", "inside")  # 61
    outside = many(2, "low", "outside")  # 98
    open_check = item("info", "outside", status="not_checked", check_id="RTR-02")
    # outside 98 and green: half of the 39 points count, the critical finding inside makes yellow
    assert total(*inside, *outside) == (79, "yellow", "relieved", 0.5)
    # a backup counts like the inside
    assert total(*inside, *outside, item("low", ""))[0] == 78
    # outside not checked completely: three quarters count and the light is as strict as before
    assert total(*inside, *outside, open_check) == (69, "red", "severity", 0.75)
    # two weak sides: 50 % of 100 - 40 / 2
    assert total(*many(5, "critical", "outside"), *many(4, "critical", "inside")) == (40, "red", "severity", 0.5)
    # a high finding inside alone leaves a safe outside green
    assert total(item("high", "inside")) == (97, "green", "relieved", 0.5)
    assert total(item("high", "inside"), open_check) == (96, "yellow", "severity", 0.75)
    # findings outside count as before
    assert total(item("high", "outside")) == (94, "yellow", "severity", 0.5)
    assert total(item("high", "outside"), item("critical", "inside")) == (89, "red", "severity", 0.5)
    assert total(item("critical", "outside")) == (90, "red", "severity", 0.5)
    assert total() == (100, "green", "severity", 0.5)


def test_hardened_instance_is_green(hardened, scan, rules):
    result = scan(hardened)
    for check_id in ("ACC-01", "ACC-02", "ACC-03", "ACC-04", "CLD-01", "CFG-01", "BAK-01", "BAK-03"):
        assert result.status(check_id) == "ok", check_id
    assert result.status("CLD-03") == "not_applicable"
    assert result.status("CFG-03") == "ok"
    summary = summarize(result.findings, len(rules["checks"]), rules["score_budgets"])
    assert (summary["light"], summary["score"], summary["findings"]) == ("green", 100, 0)


def test_every_catalog_check_has_a_result(config, scan, rules):
    result = scan(config)
    assert {f.check_id for f in result.findings} == {c["id"] for c in rules["checks"]}
    for finding in result.findings:
        if finding.status in ("not_checked", "not_applicable"):
            assert finding.reason
        if finding.status == "finding":
            assert finding.title and finding.risk and finding.recommendation and finding.effort
            assert "{" not in finding.title + finding.evidence + finding.recommendation
    reasons = {f.check_id: f.key for f in result.findings if f.status == "not_checked"}
    assert reasons["ADD-03"] == "needs_supervisor"
    assert reasons["ADD-02"] == "needs_host_net"
    assert reasons["LAN-02"] == "needs_lan"
    assert reasons["RTR-01"] == "needs_router"
    assert "not_implemented" not in reasons.values()


# --- ACC-01 -----------------------------------------------------------------

def test_mfa_partial_and_names(config, scan):
    write_store(config, "auth_module.totp", {"users": {HUMANS[0]: SECRETS["totp"], HUMANS[1]: SECRETS["totp"]}})
    finding = scan(config).of("ACC-01")[0]
    assert finding.title == "Konten ohne 2FA" and finding.evidence.startswith("3 von 5")
    assert finding.affected == ["gast", "Service Admin", "Bea"]


def test_mfa_without_remote_access_is_high(config, scan):
    edit_store(config, "cloud", lambda d: d.update(remote_enabled=False))
    assert scan(config).keys("ACC-01") == {"no_mfa": "high"}


def test_mfa_external_url_counts_as_remote(config, scan):
    edit_store(config, "cloud", lambda d: d.update(remote_enabled=False))
    edit_store(config, "core.config", lambda d: d.update(external_url="https://ha.example.org"))
    assert scan(config).keys("ACC-01") == {"no_mfa": "critical"}


def test_mfa_local_only_account_is_medium(hardened, scan):
    def add_local(data):
        data["users"].append(
            {"id": "aaaa0009", "group_ids": ["system-users"], "is_owner": False, "is_active": True,
             "name": "Tablet", "system_generated": False, "local_only": True}
        )
        data["credentials"].append({"id": "c9", "user_id": "aaaa0009", "auth_provider_type": "homeassistant", "data": {}})

    edit_store(hardened, "auth", add_local)
    assert scan(hardened).keys("ACC-01") == {"no_mfa_local": "medium"}


def test_mfa_notify_module_counts(config, scan):
    write_store(config, "auth_module.notify", {"users": {uid: {"notify_service": "x", "target": None} for uid in HUMANS}})
    assert scan(config).status("ACC-01") == "ok"


def test_mfa_inactive_account_ignored(config, scan):
    def deactivate(data):
        data["users"][2]["is_active"] = False

    edit_store(config, "auth", deactivate)
    assert scan(config).of("ACC-01")[0].evidence.startswith("4 von 4")


def test_missing_auth_store_is_not_checked(config, scan):
    (config / ".storage" / "auth").unlink()
    result = scan(config)
    assert result.status("ACC-01") == "not_checked"
    assert result.status("ACC-02") == "not_checked"


def test_anonymize_masks_names(config, scan):
    result = scan(config, anonymize=True)
    assert result.of("ACC-01")[0].affected[0] == "Ann***"
    assert all("Beispiel" not in a["name"] for a in result.facts["accounts"])


# --- ACC-02 / ACC-03 / ACC-04 ----------------------------------------------

def test_two_admins_is_medium(config, scan):
    def demote(data):
        data["users"][3]["group_ids"] = ["system-users"]

    edit_store(config, "auth", demote)
    assert scan(config).keys("ACC-02") == {"many_admins": "medium"}


def test_threshold_set_but_ban_off(config, scan):
    edit_store(config, "http", lambda d: d["stable"].update(login_attempts_threshold=5, ip_ban_enabled=False))
    assert scan(config).keys("ACC-03") == {"ban_off": "medium"}


def test_threshold_from_yaml_when_store_missing(config, scan):
    (config / ".storage" / "http").unlink()
    (config / "configuration.yaml").write_text("http:\n  login_attempts_threshold: 5\n", encoding="utf-8")
    result = scan(config)
    assert result.facts["http"]["source"] == "configuration.yaml"
    assert result.status("ACC-03") == "ok"


def test_threshold_default_is_a_finding(config, scan):
    (config / ".storage" / "http").unlink()
    (config / "configuration.yaml").write_text("default_config:\n", encoding="utf-8")
    result = scan(config)
    assert result.facts["http"]["source"] == "default"
    assert result.keys("ACC-03") == {"no_threshold": "medium"}


def test_old_http_store_layout(config, scan):
    write_store(config, "http", {"login_attempts_threshold": 3, "ip_ban_enabled": True})
    assert scan(config).status("ACC-03") == "ok"


def _providers(config, body: str) -> None:
    (config / "configuration.yaml").write_text("homeassistant:\n  auth_providers:\n" + body, encoding="utf-8")


def test_trusted_networks_subnet_is_high(config, scan):
    _providers(config, "    - type: homeassistant\n    - type: trusted_networks\n      trusted_networks:\n        - 192.168.1.0/24\n")
    assert scan(config).keys("ACC-04") == {"trusted_networks": "high"}


def test_trusted_networks_single_host_is_medium(config, scan):
    _providers(config, "    - type: trusted_networks\n      trusted_networks:\n        - 192.168.1.10\n")
    assert scan(config).keys("ACC-04") == {"trusted_networks": "medium"}


def test_trusted_networks_bypass_is_critical(config, scan):
    _providers(config, "    - type: trusted_networks\n      trusted_networks:\n        - 192.168.1.0/24\n      allow_bypass_login: true\n")
    assert scan(config).keys("ACC-04") == {"bypass": "critical"}


def test_trusted_networks_public_is_critical(config, scan):
    _providers(config, "    - type: trusted_networks\n      trusted_networks:\n        - 0.0.0.0/0\n")
    assert scan(config).keys("ACC-04") == {"public": "critical"}


def test_legacy_provider(config, scan):
    _providers(config, "    - type: legacy_api_password\n      api_password: !secret pw\n")
    assert scan(config).keys("ACC-04") == {"legacy": "high"}


def test_broken_yaml_is_not_checked(config, scan):
    (config / "configuration.yaml").write_text("homeassistant:\n  auth_providers: [\n", encoding="utf-8")
    result = scan(config)
    assert result.status("ACC-04") == "not_checked"
    assert result.status("CFG-03") == "not_checked"
    # the line scan still works
    assert result.status("CFG-01") == "ok"


def test_empty_mfa_modules_is_reported(config, scan):
    (config / "configuration.yaml").write_text("homeassistant:\n  auth_mfa_modules: []\n", encoding="utf-8")
    assert "mfa_disabled" in scan(config).keys("ACC-01")


# --- CLD-01 / CLD-03 --------------------------------------------------------

def test_remote_not_needed(config, scan):
    assert scan(config, {"remote_access": "no"}).keys("CLD-01") == {"remote_not_needed": "low"}


def test_remote_off_but_enable_allowed(config, scan):
    edit_store(config, "cloud", lambda d: d.update(remote_enabled=False))
    assert scan(config).keys("CLD-01") == {"remote_enable_allowed": "low"}


def test_no_cloud_is_not_applicable(config, scan):
    (config / ".storage" / "cloud").unlink()
    result = scan(config)
    assert result.status("CLD-01") == "not_applicable"
    assert result.status("CLD-03") == "not_applicable"


def test_cloud_logged_out_is_not_applicable(config, scan):
    (config / ".cloud" / "production_auth.json").unlink()
    assert scan(config).status("CLD-01") == "not_applicable"


def test_assistant_counts_only_enabled_assistants(config, scan):
    finding = scan(config).of("CLD-03")[0]
    assert finding.evidence == "Freigegebene Entitäten: Google Assistant: 14."


def test_assistant_indoor_cameras_raises_to_low(config, scan):
    assert scan(config, {"indoor_cameras": "yes"}).keys("CLD-03") == {"assistant_on": "low"}


def test_lock_exposed_to_google_without_pin(config, scan):
    def expose(data):
        data["entities"][-1]["options"]["cloud.google_assistant"]["should_expose"] = True

    edit_store(config, "core.entity_registry", expose)
    assert scan(config).keys("CLD-03") == {"assistant_on": "info", "no_pin": "medium"}
    edit_store(config, "cloud", lambda d: d.update(google_secure_devices_pin="1234"))
    assert scan(config).keys("CLD-03") == {"assistant_on": "info", "sensitive": "low"}


def test_garage_cover_is_sensitive(config, scan):
    def add_cover(data):
        data["entities"].append(
            {"entity_id": "cover.garage", "device_class": None, "original_device_class": "garage",
             "options": {"cloud.google_assistant": {"should_expose": True}}}
        )

    edit_store(config, "core.entity_registry", add_cover)
    assert scan(config, {"third_parties": "yes"}).keys("CLD-03")["sensitive"] == "medium"


# --- CFG-03 -----------------------------------------------------------------

def _zha(config, value: str) -> None:
    (config / "configuration.yaml").write_text(
        f"zha:\n  zigpy_config:\n    ezsp_policies:\n      TRUST_CENTER_POLICY: {value}\n", encoding="utf-8"
    )


def test_zha_policy_variants(config, scan):
    _zha(config, "0x0001")
    assert scan(config).status("CFG-03") == "ok"
    _zha(config, "3")
    assert scan(config).status("CFG-03") == "finding"
    _zha(config, "ALLOW_JOINS | ALLOW_UNSECURED_REJOINS")
    assert scan(config).keys("CFG-03") == {"unsecured_rejoins": "info"}
    # the default of the radio library is a note, the network key in the clear is a finding
    _zha(config, "0x0004")
    assert scan(config).keys("CFG-03") == {"key_in_clear": "low"}
    _zha(config, "ALLOW_JOINS | ALLOW_UNSECURED_REJOINS | SEND_KEY_IN_CLEAR")
    assert scan(config).keys("CFG-03") == {"key_in_clear": "low", "unsecured_rejoins": "info"}


def test_zha_policy_in_package(config, scan):
    (config / "packages").mkdir()
    (config / "packages" / "zigbee.yaml").write_text(
        "zha:\n  zigpy_config:\n    ezsp_policies:\n      TRUST_CENTER_POLICY: 2\n", encoding="utf-8"
    )
    (config / "configuration.yaml").write_text("homeassistant:\n  packages: !include_dir_named packages\n", encoding="utf-8")
    assert scan(config).status("CFG-03") == "finding"


def test_no_zha_is_not_applicable(config, scan):
    (config / "configuration.yaml").write_text("default_config:\n", encoding="utf-8")
    edit_store(config, "core.config_entries", lambda d: d.update(entries=[e for e in d["entries"] if e["domain"] != "zha"]))
    assert scan(config).status("CFG-03") == "not_applicable"


# --- BAK-01 / BAK-03 --------------------------------------------------------

def test_backup_without_password(config, scan):
    edit_store(config, "backup", lambda d: d["config"]["create_backup"].update(password=None))
    assert scan(config).keys("BAK-01") == {"no_password": "high"}


def test_backup_agent_id_is_masked(config, scan):
    result = scan(config)
    assert result.of("BAK-01")[0].affected == ["synology_dsm"]
    assert [a["id"] for a in result.facts["backup"]["agents"]] == ["hassio.local", "cloud.cloud", "synology_dsm"]


def test_backup_not_configured(config, scan):
    def off(data):
        data["config"].update(automatic_backups_configured=False, last_completed_automatic_backup=None, last_attempted_automatic_backup=None)
        data["config"]["schedule"]["recurrence"] = "never"

    edit_store(config, "backup", off)
    result = scan(config)
    assert result.status("BAK-01") == "not_applicable"
    assert result.keys("BAK-03") == {"never": "high", "no_schedule": "medium"}


def test_backup_stale(config, scan):
    old = (NOW - timedelta(days=20)).isoformat()
    edit_store(config, "backup", lambda d: d["config"].update(last_completed_automatic_backup=old, last_attempted_automatic_backup=old))
    result = scan(config)
    assert result.keys("BAK-03") == {"stale": "high"}
    assert "20 Tagen" in result.of("BAK-03")[0].evidence


def test_backup_failed_attempt(config, scan):
    done = (NOW - timedelta(days=5)).isoformat()
    tried = (NOW - timedelta(days=1)).isoformat()
    edit_store(config, "backup", lambda d: d["config"].update(last_completed_automatic_backup=done, last_attempted_automatic_backup=tried))
    assert scan(config).keys("BAK-03") == {"failed": "medium"}


def test_backup_few_copies(config, scan):
    edit_store(config, "backup", lambda d: d["config"]["retention"].update(copies=1))
    assert scan(config).keys("BAK-03") == {"few_copies": "low"}


def test_missing_backup_store(config, scan):
    (config / ".storage" / "backup").unlink()
    result = scan(config)
    assert result.status("BAK-01") == "not_checked"
    assert result.status("BAK-03") == "not_checked"


def test_findings_name_the_device_next_to_its_address():
    from security_check.rules import Ctx, device_names
    from security_check.scan import add_tr064

    facts = {"lan": {"hosts": [{"ip": "10.0.0.5", "name": "drucker"}, {"ip": "10.0.0.6", "name": None}, {"ip": "10.0.0.7", "name": "x"}]},
             "router": None, "sources": [], "not_available": [], "anonymized": False}
    assert device_names(facts) == {"10.0.0.5": "drucker", "10.0.0.7": "x"}
    add_tr064(facts, {"model": None, "software_version": None, "mappings": [], "hosts": [{"ip": "10.0.0.7", "name": "kamera-flur"}]})
    names = device_names(facts)
    assert names == {"10.0.0.5": "drucker", "10.0.0.7": "kamera-flur"}  # the router's list wins
    ctx = Ctx(facts=facts, rules={}, texts=None, now=None, names=names)
    assert ctx.named("10.0.0.7", "10.0.0.7:80") == "10.0.0.7:80 · kamera-flur"
    assert ctx.named("10.0.0.5") == "10.0.0.5 · drucker" and ctx.named("10.0.0.9") == "10.0.0.9"
    # an anonymised report shortens the names from the router as well
    facts["anonymized"] = True
    add_tr064(facts, {"model": None, "software_version": None, "mappings": [], "hosts": [{"ip": "10.0.0.7", "name": "kamera-flur"}]})
    assert device_names(facts)["10.0.0.7"] == "kam***"
