"""Table-driven checks: device vulnerabilities, factory passwords, router firmware, vendor clouds, components."""

from __future__ import annotations

import asyncio
import copy
import json

import jsonschema
import pytest
from aiohttp import web
from conftest import NOW, SECRETS, edit_store, write_store
from fakes import serve
from test_scan_web import _keys, _network_facts, _schema

from security_check.collectors import collect
from security_check.collectors.online import github_repo, lookup_components
from security_check.i18n import Texts
from security_check.rules import load_rules, run
from security_check.scan import add_tr064
from security_check.tables import default_password_hint, device_matches, judge_device, older, parse_device_version

TABLES = {
    "cve": {
        "devices": [
            {"id": "CVE-2099-0001", "match": {"manufacturer": "(?i)^reolink", "model": "(?i)e1 zoom", "sw_version_lt": "3.1.0.100", "version_parse": "dotted"},
             "severity": "high", "cvss": 8.1, "title_de": "Testkamera: Anmeldung umgehbar", "advice_de": "Firmware 3.1.0.100 einspielen.",
             "source": "https://example.org/a", "published": "2099-01-01"},
            {"id": "CVE-2099-0002", "match": {"manufacturer": "(?i)^shelly", "model": None, "sw_version_lt": None, "version_parse": "none"},
             "severity": "medium", "cvss": None, "title_de": "Testschalter: Lücke ohne Korrektur", "advice_de": "Gerät in ein eigenes Netz legen.",
             "source": "https://example.org/b", "published": None},
            {"id": "CVE-2099-0003", "match": {"manufacturer": "(?i)^shelly", "model": "(?i)plus 1", "sw_version_lt": "1.4.4", "version_parse": "dotted"},
             "severity": "critical", "cvss": 9.8, "title_de": "Schon behoben", "advice_de": "x", "source": "https://example.org/c", "published": None},
        ],
        "homeassistant": [
            {"id": "CVE-2099-1000", "component": "core", "fixed_in": "2026.12.1", "severity": "high", "cvss": 8.0,
             "title_de": "Testlücke im Core", "advice_de": "Aktualisieren.", "source": "https://example.org/core", "published": "2099-01-01"},
            {"id": "CVE-2099-1001", "component": "core", "fixed_in": "2026.1.0", "severity": "critical", "cvss": 9.9,
             "title_de": "Alt", "advice_de": "x", "source": "https://example.org/old", "published": None},
        ],
        "router_firmware": [
            {"match": {"manufacturer": "(?i)^(avm|fritz)", "model": "(?i)testbox 1000$"}, "latest": "8.20", "version_parse": "fritzos",
             "source": "https://example.org/fw", "checked": "2026-12-02"},
        ],
    },
    "vendors": [
        {"vendor": "Synology", "domains": ["synology_dsm"], "cloud": "none", "country": "TW", "note_de": "Lokal.", "advice_de": None,
         "incidents": [{"year": 2099, "text_de": "Testvorfall", "source": "https://example.org/incident"}]},
        {"vendor": "Testcloud", "domains": ["habitron", "unused"], "cloud": "required", "country": "DE", "note_de": "Steuerung über die Cloud.",
         "advice_de": "Konto sichern.", "incidents": []},
        {"vendor": "Nicht genutzt", "domains": ["tuya"], "cloud": "required", "country": "CN", "note_de": "x", "advice_de": None, "incidents": []},
    ],
    "defaults": [
        {"match": {"title": "(?i)^drucker", "server": None}, "device_de": "Testdrucker", "note_de": "Werkskonto bekannt", "source": "https://example.org/d"},
        {"match": {"title": "(?i)nas", "server": "(?i)nginx"}, "device_de": "NAS", "note_de": "x", "source": "https://example.org/e"},
    ],
}


@pytest.fixture
def table_rules(rules):
    local = copy.deepcopy(rules)
    local["tables"] = copy.deepcopy(TABLES)
    return local


def test_version_parsing_and_order():
    assert parse_device_version("v3.0.0.2356_23062000", "dotted") == (3, 0, 0, 2356)
    assert parse_device_version("20230913-112003/1.14.0-gcb84623", "dotted") == (1, 14, 0)
    assert parse_device_version("20230913-112003/1.14.0-gcb84623", "date") == (20230913,)
    assert parse_device_version("8.03", "dotted") == (8, 3)
    assert parse_device_version("154.08.20", "dotted") == (154, 8, 20)
    assert parse_device_version("unknown", "dotted") is None and parse_device_version("1.2", "none") is None
    assert parse_device_version(None, "dotted") is None
    assert parse_device_version("DSM 7.2.2-72806 Update 3", "numbers") == (7, 2, 2, 72806, 3)
    assert parse_device_version("7.2.2-72806-11", "numbers") == (7, 2, 2, 72806, 11)
    assert parse_device_version("154.08.51", "fritzos") == (8, 51) == parse_device_version("8.51", "fritzos")
    assert parse_device_version("FRITZ!OS 08.51", "fritzos") == (8, 51) and parse_device_version("neu", "fritzos") is None
    assert older((8, 3), (8, 20)) and not older((8, 20), (8, 20)) and older((1, 4), (1, 4, 1)) and not older((2,), (1, 9, 9))


def test_device_judgement():
    entry = TABLES["cve"]["devices"][0]

    def device(**extra):
        return {"manufacturer": "Reolink", "model": "E1 Zoom", "model_id": None, "sw_version": "v3.0.0.2356", "hw_version": None, "count": 1, **extra}

    assert judge_device(entry, device()) == "affected"
    assert judge_device(entry, device(sw_version="v3.1.0.100_24")) is None  # fixed
    assert judge_device(entry, device(sw_version=None)) == "possible"  # firmware unknown
    assert judge_device(entry, device(sw_version="beta")) == "possible"
    assert judge_device(entry, device(model="RLC-810A")) is None
    assert judge_device(entry, device(model=None, model_id="E1 Zoom")) == "affected"  # model_id counts as well
    assert judge_device(entry, device(manufacturer="Reolinker Ltd")) == "affected"
    assert judge_device(entry, device(manufacturer="Not Reolink")) is None
    assert judge_device(TABLES["cve"]["devices"][1], device(manufacturer="Shelly", model="Pro 3EM")) == "possible"


def test_fix_per_release_line():
    entry = {"match": {"manufacturer": "(?i)^synology", "model": None, "version_parse": "numbers",
                       "sw_version_lt": ["7.2.2-72806-11", "7.3.2-86009-6", "7.4.1-90080-2"]}}

    def verdict(version):
        return judge_device(entry, {"manufacturer": "Synology", "model": "DS920+", "model_id": None, "sw_version": version})

    assert verdict("DSM 7.2.2-72806 Update 3") == "affected"
    assert verdict("DSM 7.2.2-72806 Update 11") is None and verdict("DSM 7.2.2-72806 Update 12") is None
    assert verdict("DSM 7.2.1-69057 Update 8") == "affected"  # older line, below every fix
    assert verdict("DSM 7.3.1-81180") == "affected"  # earlier release of a line that got the fix later
    assert verdict("DSM 7.3.2-86009 Update 6") is None
    assert verdict("DSM 7.3.3-87000") is None  # later release of a fixed line
    assert verdict("DSM 7.4.1-90080 Update 1") == "affected" and verdict("DSM 7.4.1-90080 Update 2") is None
    assert verdict("DSM 7.5-95000") is None and verdict(None) == "possible"
    entry["match"]["sw_version_lt"] = ["7.2.2-72806-11", "7.4.1-90080-2"]
    assert verdict("DSM 7.3.2-86009") == "possible"  # a line the advisory does not name


def test_fix_depends_on_hardware_revision():
    entry = {"match": {"manufacturer": "(?i)^tp-?link", "model": "(?i)^c200", "hw_version": "(?i)^(v(er)?[. ]?)?5([.]|$)",
                       "sw_version_lt": "1.4.6", "version_parse": "dotted"}}

    def verdict(hw, version="1.4.2 Build 260101 Rel.1n"):
        return judge_device(entry, {"manufacturer": "TP-Link", "model": "C200", "model_id": None, "sw_version": version, "hw_version": hw})

    assert verdict("5.0") == "affected" and verdict("V5") == "affected" and verdict("5.0", "1.4.6 Build 260709") is None
    assert verdict("3.0") is None and verdict("15.0") is None
    assert verdict(None) == "possible" and verdict(None, "1.4.6") is None


def test_shipped_tables_match_typical_devices(rules):
    """The patterns of the shipped tables against names as Home Assistant reports them."""
    from security_check import bundle

    tables = bundle.load_image()["tables"]

    def hits(manufacturer, model, version, hw=None):
        device = {"manufacturer": manufacturer, "model": model, "model_id": None, "sw_version": version, "hw_version": hw}
        return {entry["id"]: judge_device(entry, device) for entry in tables["cve"]["devices"] if judge_device(entry, device)}

    assert hits("Reolink", "Reolink Home Hub", "v3.3.0.389_25010101") == {"CVE-2026-57473": "affected"}
    assert hits("Reolink", "Reolink Home Hub", "v3.3.0.456_26031911") == {}
    assert hits("Shelly", "Shelly Pro 4PM", "20250101-101010/1.4.4-g6d2a586") == {"CVE-2025-11243": "affected"}
    assert hits("Shelly", "Shelly Pro 4PM", "20260101-101010/1.6.1-g6d2a586") == {} == hits("Shelly", "Shelly Plus 1PM", "1.0.0")
    assert set(hits("Synology", "DS920+", "DSM 7.2.2-72806 Update 3")) == {"CVE-2026-76954", "CVE-2026-120382"}
    assert hits("Synology", "DS920+", "DSM 7.2.2-72806 Update 10") == {"CVE-2026-120382": "affected"}
    assert hits("Synology", "DS920+", "DSM 7.3.2-86009 Update 6") == {}
    assert hits("TP-Link", "C200", "1.4.2 Build 250101 Rel.1n", "5.0") == {"CVE-2026-15315": "affected"}
    assert hits("TP-Link", "C200", "1.4.6 Build 260709 Rel.27675n", "5.0") == {}
    assert hits("TP-Link", "C200", "1.5.0 Build 250101 Rel.1n", "3.0") == {"CVE-2026-15315": "affected"}
    assert hits("FRITZ!", "FRITZ!Box 7590 AX", "8.03") == {}

    def router(model, version):
        device = {"manufacturer": "AVM", "model": model, "model_id": None, "sw_version": version}
        found = [e for e in tables["cve"]["router_firmware"] if device_matches(e["match"], device)]
        assert len(found) <= 1, model  # one line per model
        return found[0]["latest"] if found else None

    assert router("FRITZ!Box 7590 AX", "8.03") == "8.51" and router("FRITZ!Box 7590", "8.03") == "8.51"
    assert router("FRITZ!Box 7530", "8.02") == "8.26" and router("FRITZ!Box 7530 AX", "8.02") == "8.50"
    assert router("FRITZ!Box 6690 Cable", "8.03") == "8.51" and router("FRITZ!Repeater 1200 AX", "8.03") == "8.51"
    assert router("FRITZ!Box 75900", "1") is None and router("FRITZ!DECT 200", "4.27") is None
    used = {"tuya", "nest", "tibber", "synology_dsm", "shelly"}
    assert [v["vendor"] for v in tables["vendors"] if used & set(v["domains"]) and v["cloud"] == "required"] == ["Tuya", "Google Nest", "Tibber"]
    assert not any(default_password_hint(e, "FRITZ!Box", "nginx") or default_password_hint(e, "Home Assistant", None) for e in tables["defaults"])
    assert any(default_password_hint(e, None, "App-webs/") for e in tables["defaults"])


def test_possible_hits_never_rank_above_medium(config, table_rules):
    table_rules["tables"]["cve"]["devices"] = [
        {"id": "CVE-2099-0009", "match": {"manufacturer": "(?i)^shelly", "model": None, "sw_version_lt": None, "version_parse": "none"},
         "severity": "critical", "cvss": 9.8, "title_de": "Ohne Korrektur", "advice_de": "Prüfen.", "source": "https://example.org/z", "published": None},
    ]
    facts = collect(config, table_rules, now=NOW)
    found = [f for f in run(facts, table_rules, Texts("de"), NOW) if f.check_id == "LAN-04"]
    assert [(f.key, f.severity) for f in found] == [("possible", "medium")]


def test_one_finding_per_vulnerability(config, table_rules):
    entry = {"id": "CVE-2099-0010", "match": {"manufacturer": "(?i)^shelly", "model": None, "hw_version": "^5", "sw_version_lt": "9.0", "version_parse": "dotted"},
             "severity": "high", "cvss": None, "title_de": "Je Hardware-Stand", "advice_de": "Aktualisieren.", "source": "https://example.org/y", "published": None}
    other = copy.deepcopy(entry)
    other["match"].update(hw_version="^3", sw_version_lt="9.5")
    table_rules["tables"]["cve"]["devices"] = [entry, other]
    edit_store(config, "core.device_registry", lambda data: [d.pop("hw_version", None) for d in data["devices"]])
    facts = collect(config, table_rules, now=NOW)
    found = [f for f in run(facts, table_rules, Texts("de"), NOW) if f.check_id == "LAN-04"]
    assert [(f.key, f.severity) for f in found] == [("possible", "medium")]  # hardware unknown: both lines match, one finding
    assert len(found[0].affected) == len(set(found[0].affected)) >= 1


def test_device_models_are_collected_without_identifiers(config, rules):
    facts = collect(config, rules, now=NOW)
    models = facts["devices"]["models"]
    assert {"manufacturer": "Shelly", "model": "Plus 1", "model_id": None, "sw_version": "1.4.4", "hw_version": None, "count": 2} in models
    assert facts["devices"]["models_truncated"] is False
    dump = json.dumps(facts)
    assert SECRETS["serial"] not in dump and "aa:bb:cc:dd:ee:01" not in dump
    jsonschema.validate(facts, _schema("facts.schema.json"))


def test_cve_table_findings(config, table_rules):
    facts = collect(config, table_rules, now=NOW)
    findings = [f for f in run(facts, table_rules, Texts("de"), NOW) if f.check_id == "LAN-04"]
    by_key = {f.key: f for f in findings}
    assert {f.key: f.severity for f in findings} == {"affected": "high", "possible": "low"}  # unknown fix: one step lower
    affected = by_key["affected"]
    assert affected.title == "Testkamera: Anmeldung umgehbar"
    assert "CVE-2099-0001" in affected.evidence and "3.1.0.100" in affected.evidence
    assert affected.recommendation == "Firmware 3.1.0.100 einspielen."
    assert affected.affected == ["Reolink E1 Zoom, v3.0.0.2356"] and affected.references == ["https://example.org/a"]
    assert affected.weight == table_rules["weights"]["high"] and affected.group == "lan"
    assert by_key["possible"].title.startswith("Möglich: ") and by_key["possible"].affected == ["Shelly Plus 1, 1.4.4 (2×)"]

    table_rules["thresholds"]["cve_max_findings"] = 1
    capped = [f for f in run(facts, table_rules, Texts("de"), NOW) if f.check_id == "LAN-04"]
    assert [(f.key, f.severity) for f in capped] == [("affected", "high"), ("more", "info")]

    table_rules["tables"]["cve"]["devices"] = [TABLES["cve"]["devices"][2]]
    assert [f.status for f in run(facts, table_rules, Texts("de"), NOW) if f.check_id == "LAN-04"] == ["ok"]


def test_empty_tables_are_reported_as_not_checked(config, rules):
    facts = collect(config, rules, now=NOW)
    findings = run(facts, rules, Texts("de"), NOW)
    for check_id in ("LAN-04", "GEN-02", "RTR-03"):
        assert [(f.status, f.key) for f in findings if f.check_id == check_id] == [("not_checked", "table_empty")]


def test_channels_carry_the_firmware_of_their_device(config, rules):
    def change(data):
        data["devices"] = [d for d in data["devices"] if d.get("manufacturer") != "Shelly"]
        data["devices"].append({"id": "main", "manufacturer": "Shelly", "model": "Shelly Pro 3EM", "sw_version": "2.2.1", "hw_version": "gen2", "connections": []})
        for phase in "abc":  # sub-devices as Home Assistant creates them for channels and phases
            data["devices"].append({"id": phase, "via_device_id": "main", "manufacturer": "Shelly", "model": "Shelly Pro 3EM", "sw_version": None, "connections": []})
        # a device behind a hub of another model keeps its own (unknown) firmware
        data["devices"].append({"id": "x", "via_device_id": "main", "manufacturer": "Shelly", "model": "BTHome sensor", "sw_version": None, "connections": []})

    edit_store(config, "core.device_registry", change)
    shelly = [m for m in collect(config, rules, now=NOW)["devices"]["models"] if m["manufacturer"] == "Shelly"]
    assert sorted((m["model"], m["sw_version"], m["hw_version"], m["count"]) for m in shelly) == [
        ("BTHome sensor", None, None, 1),
        ("Shelly Pro 3EM", "2.2.1", "gen2", 4),
    ]


def test_parts_of_a_device_do_not_keep_an_old_firmware(config):
    """A NAS and its volume: Home Assistant updates the version of the NAS only (seen with Synology DSM)."""

    rules = load_rules()  # the real table: this is the entry that produced the wrong finding

    def change(data, nas_version):
        data["devices"] = [d for d in data["devices"] if d.get("manufacturer") != "Synology"]
        data["devices"].append({"id": "nas", "manufacturer": "Synology", "model": "DS720+", "sw_version": nas_version, "connections": []})
        data["devices"].append({"id": "vol", "via_device_id": "nas", "manufacturer": "Synology", "model": "DS720+", "sw_version": "DSM 7.4.1-90080 Update 1", "connections": []})

    def synology(nas_version):
        edit_store(config, "core.device_registry", lambda data: change(data, nas_version))
        facts = collect(config, rules, now=NOW)
        rows = [(m["sw_version"], m["count"]) for m in facts["devices"]["models"] if m["manufacturer"] == "Synology"]
        hits = [f for f in run(facts, rules, Texts("de"), NOW) if f.check_id == "LAN-04" and f.status == "finding" and "DS720+" in " ".join(f.affected)]
        return rows, hits

    rows, hits = synology("DSM 7.4.1-90080 Update 2")
    assert rows == [("DSM 7.4.1-90080 Update 2", 2)] and hits == []
    rows, hits = synology("DSM 7.4.1-90080 Update 1")
    assert rows == [("DSM 7.4.1-90080 Update 1", 2)] and len(hits) >= 1


def test_prerelease_ahead_of_the_latest_release_is_not_outdated():
    from security_check.rules.inventory import _update_open

    assert _update_open("2025.1.1", "2025.7.1") and _update_open("v1.9", "1.10.0")
    assert not _update_open("3.0.0-alpha.1", "v2.36.0") and not _update_open("v0.45.0", "0.45.0")
    assert not _update_open(None, "1.0") and not _update_open("1.0", None)
    assert _update_open("abc", "abd") and not _update_open("main", "main")


def test_vendor_clouds_and_incidents(config, table_rules):
    facts = collect(config, table_rules, now=NOW)
    findings = [f for f in run(facts, table_rules, Texts("de"), NOW) if f.check_id == "GEN-02"]
    assert {f.key: f.severity for f in findings} == {"cloud": "info", "incidents": "info"}
    cloud = next(f for f in findings if f.key == "cloud")
    assert cloud.affected == ["Testcloud: Steuerung über die Cloud."]  # found through the custom component
    incidents = next(f for f in findings if f.key == "incidents")
    assert incidents.affected == ["Synology (2099): Testvorfall"] and incidents.references == ["https://example.org/incident"]


def test_router_firmware_from_registry_and_tr064(config, table_rules):
    def add_router(version):
        def change(data):
            data["devices"] = [d for d in data["devices"] if d.get("manufacturer") != "AVM"]
            data["devices"].append({"manufacturer": "AVM", "model": "TestBox 1000", "sw_version": version, "connections": []})
        edit_store(config, "core.device_registry", change)

    def result(facts):
        return [(f.status, f.key) for f in run(facts, table_rules, Texts("de"), NOW) if f.check_id == "RTR-03"]

    assert result(collect(config, table_rules, now=NOW)) == [("not_checked", "router_unknown")]
    add_router("8.03")
    facts = collect(config, table_rules, now=NOW)
    assert result(facts) == [("finding", "outdated")]
    outdated = next(f for f in run(facts, table_rules, Texts("de"), NOW) if f.check_id == "RTR-03")
    assert outdated.severity == "medium" and outdated.affected == ["TestBox 1000: 8.03 → 8.20"]
    add_router("8.20")
    assert result(collect(config, table_rules, now=NOW)) == [("ok", "ok")]
    add_router(None)
    assert result(collect(config, table_rules, now=NOW)) == [("not_checked", "router_no_version")]
    # the answer of the router itself wins over the registry
    facts = collect(config, table_rules, now=NOW)
    add_tr064(facts, {"model": "TestBox 1000", "software_version": "154.08.20", "mappings": []})
    assert result(facts) == [("ok", "ok")]
    add_tr064(facts, {"model": "TestBox 1000", "software_version": "154.07.57", "mappings": []})  # hardware code in front
    assert result(facts) == [("finding", "outdated")]
    add_router("1000 AX")  # another model must not match "1000$"
    table_rules["tables"]["cve"]["router_firmware"][0]["match"]["model"] = "(?i)testbox 1000$"
    edit_store(config, "core.device_registry", lambda d: d["devices"][-1].update(model="TestBox 1000 AX", sw_version="7.00"))
    assert result(collect(config, table_rules, now=NOW)) == [("not_checked", "router_unknown")]


def test_factory_password_hints(config, table_rules):
    facts = _network_facts(config, table_rules)
    findings = [f for f in run(facts, table_rules, Texts("de"), NOW) if f.check_id == "LAN-05"]
    assert [(f.key, f.severity) for f in findings] == [("hint", "info")]
    assert findings[0].affected == ["192.168.1.31 (Werkskonto bekannt)", "192.168.1.33 (Werkskonto bekannt)"]  # once per device
    facts["accepted"] = ["LAN-05.hint:192.168.1.31:80"]
    marked = next(f for f in run(facts, table_rules, Texts("de"), NOW) if f.check_id == "LAN-05")
    assert marked.affected == ["192.168.1.33 (Werkskonto bekannt)"] and marked.accepted == ["192.168.1.31 (Werkskonto bekannt)"]
    del facts["accepted"]
    assert default_password_hint(TABLES["defaults"][1], "My NAS", "nginx/1.2") is True
    assert default_password_hint(TABLES["defaults"][1], "My NAS", None) is False  # both patterns must match
    facts["lan"]["hosts"] = [h for h in facts["lan"]["hosts"] if h["ip"] not in ("192.168.1.31", "192.168.1.33")]
    assert [f.status for f in run(facts, table_rules, Texts("de"), NOW) if f.check_id == "LAN-05"] == ["ok"]


def test_known_core_vulnerabilities(config, table_rules):
    facts = _network_facts(config, table_rules)  # core 2026.12.0
    findings = run(facts, table_rules, Texts("de"), NOW)
    known = next(f for f in findings if f.check_id == "ADD-06" and f.key == "known_vuln")
    assert known.severity == "high" and known.references == ["https://example.org/core"]
    assert known.affected == ["CVE-2099-1000: Testlücke im Core (behoben in 2026.12.1)"]
    facts["system"]["core"]["version"] = "2026.12.1"
    assert "known_vuln" not in _keys(run(facts, table_rules, Texts("de"), NOW), "ADD-06")


def _store(installed: dict, critical: list | None = None) -> dict:
    return {"repositories": installed, "critical": critical or []}


def test_component_store_and_cfg06(config, rules):
    components = config / "custom_components"
    for domain, version in (("alpha", "1.0.0"), ("beta", "v2.1"), ("gamma", "0.3"), ("delta", "1.0")):
        (components / domain).mkdir()
        (components / domain / "manifest.json").write_text(
            json.dumps({"domain": domain, "version": version, "documentation": f"https://github.com/someone/{domain}"}), encoding="utf-8")
    repos = {
        "1": {"full_name": "someone/alpha", "category": "integration", "domain": "alpha", "installed": True,
              "version_installed": "1.0.0", "last_version": "1.2.0", "last_updated": "2026-11-20T10:00:00Z"},
        "2": {"full_name": "someone/beta", "category": "integration", "domain": "beta", "installed": True,
              "version_installed": "v2.1", "last_version": "2.1", "last_updated": "2024-05-01T10:00:00Z"},
        "3": {"full_name": "Someone/Gamma", "category": "integration", "domain": "gamma", "installed": True,
              "version_installed": "0.3", "last_version": "0.3", "last_updated": "2026-10-01T00:00:00Z"},
        "4": {"full_name": "someone/card", "category": "plugin", "installed": True, "version_installed": "1", "last_version": "2"},
        "5": {"full_name": "someone/not-installed", "category": "integration", "domain": "zeta", "installed": False},
    }
    write_store(config, "hacs.repositories", repos)
    write_store(config, "hacs.critical", [{"repository": "someone/gamma", "reason": "security", "link": "x", "acknowledged": False}])
    facts = collect(config, rules, now=NOW)
    jsonschema.validate(facts, _schema("facts.schema.json"))
    assert facts["component_store"] == {"name": "hacs", "installed": 4}
    by_domain = {c["domain"]: c for c in facts["custom_components"]}
    assert by_domain["alpha"]["latest_version"] == "1.2.0" and by_domain["alpha"]["repository"] == "someone/alpha"
    assert by_domain["gamma"]["critical"] is True and by_domain["habitron"]["repository"] is None

    findings = [f for f in run(facts, rules, Texts("de"), NOW) if f.check_id == "CFG-06"]
    assert {f.key: f.severity for f in findings} == {"critical": "high", "outdated": "medium", "stale": "medium", "unmanaged": "info"}
    affected = {f.key: f.affected for f in findings}
    assert affected["critical"] == ["gamma"]
    assert affected["outdated"] == ["alpha: 1.0.0 → 1.2.0"]
    assert affected["stale"] == ["beta (2024-05-01)"]  # "v2.1" equals "2.1", so it is not outdated
    assert affected["unmanaged"] == ["delta", "habitron"]


def test_marketplace_store_name_and_no_store(config, rules):
    assert collect(config, rules, now=NOW)["component_store"] is None
    write_store(config, "marketplace.repositories", {})
    facts = collect(config, rules, now=NOW)
    assert facts["component_store"] == {"name": "marketplace", "installed": 0}
    assert "hacs.repositories" not in facts["storage_status"]  # a missing store is no defect


def test_no_custom_components(config, rules):
    for path in sorted((config / "custom_components").rglob("*"), reverse=True):
        path.unlink() if path.is_file() else path.rmdir()
    facts = collect(config, rules, now=NOW)
    assert [(f.status, f.key) for f in run(facts, rules, Texts("de"), NOW) if f.check_id == "CFG-06"] == [("not_applicable", "no_custom_components")]


def test_esphome_encryption_and_tls_check(config, rules):
    def add(data):
        data["entries"] += [
            {"domain": "esphome", "data": {"host": "192.168.1.50", "noise_psk": SECRETS["entry_password"]}},
            {"domain": "esphome", "data": {"host": "192.168.1.51", "noise_psk": ""}},
            {"domain": "esphome", "data": {"host": "192.168.1.52"}},
            {"domain": "esphome", "data": {"host": "192.168.1.53"}, "disabled_by": "user"},
        ]
    edit_store(config, "core.config_entries", add)
    facts = collect(config, rules, now=NOW)
    assert facts["esphome"] == {"entries": 3, "encrypted": 1}
    assert SECRETS["entry_password"] not in json.dumps(facts)
    findings = [f for f in run(facts, rules, Texts("de"), NOW) if f.check_id == "CFG-07"]
    assert {f.key: f.severity for f in findings} == {"esphome_plain": "medium", "no_verify": "low"}
    assert "2 von 3" in next(f for f in findings if f.key == "esphome_plain").evidence


def test_github_repo_from_link():
    assert github_repo("https://github.com/dneprojects/habitron") == "dneprojects/habitron"
    assert github_repo("https://github.com/LaggAt/hacs-govee/blob/master/README.md") == "LaggAt/hacs-govee"
    assert github_repo("https://github.com/owner/repo.git") == "owner/repo"
    assert github_repo("https://example.org/docs") is None and github_repo("") is None


def test_online_lookup_sends_only_repository_names(config, rules):
    seen: list[str] = []

    async def handler(request: web.Request) -> web.Response:
        seen.append(request.path_qs)
        assert "Authorization" not in request.headers and "Cookie" not in request.headers
        repo = request.match_info["repo"]
        if repo == "newer":
            return web.json_response({"tag_name": "v2.0.0", "published_at": "2026-11-30T08:00:00Z"})
        if repo == "norelease":
            return web.Response(status=404)
        return web.Response(status=500)

    components = [
        {"domain": d, "version": "1.0.0", "documentation": link, "repository": repo, "latest_version": None,
         "last_updated": None, "critical": False, "online": None}
        for d, link, repo in (
            ("newer", "https://github.com/someone/newer", None),
            ("norelease", "https://github.com/someone/norelease", None),
            ("broken", "https://github.com/someone/broken", None),
            ("managed", "https://github.com/someone/managed", "someone/managed"),
            ("nolink", "https://example.org/x", None),
        )
    ]

    async def go():
        app = web.Application()
        app.router.add_get("/repos/{owner}/{repo}/releases/latest", handler)
        server = await serve(app)
        try:
            return await lookup_components(components, 10, api=str(server.make_url("")).rstrip("/"))
        finally:
            await server.close()

    assert asyncio.run(go()) == {"asked": 3, "answered": 2, "errors": 1}
    assert seen == ["/repos/someone/newer/releases/latest", "/repos/someone/norelease/releases/latest", "/repos/someone/broken/releases/latest"]
    by_domain = {c["domain"]: c["online"] for c in components}
    assert by_domain["newer"] == {"repository": "someone/newer", "latest_version": "v2.0.0", "published": "2026-11-30"}
    assert by_domain["norelease"] == {"repository": "someone/norelease", "latest_version": None, "published": None}
    assert by_domain["broken"] is None and by_domain["managed"] is None and by_domain["nolink"] is None

    facts = collect(config, rules, now=NOW)
    facts["custom_components"] = components
    findings = [f for f in run(facts, rules, Texts("de"), NOW) if f.check_id == "CFG-06"]
    assert {f.key: f.affected for f in findings} == {"outdated": ["newer: 1.0.0 → v2.0.0"], "unmanaged": ["broken", "nolink"]}
