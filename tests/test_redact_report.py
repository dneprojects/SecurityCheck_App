"""Redaction, schemas, rendering and the command line."""

from __future__ import annotations

import json
import logging
import re
from importlib import resources

import jsonschema
import pytest
from conftest import NOW, SECRETS

from security_check.cli import main
from security_check.collectors import collect, normalize_answers
from security_check.i18n import Texts
from security_check.redact import MASK, RedactFilter, mask_agent_id, redact, redact_text
from security_check.report.render import build_report, render_html
from security_check.rules import load_rules, run


def _schema(name: str) -> dict:
    ref = resources.files("security_check") / "model" / "schema" / name
    return json.loads(ref.read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    "text",
    [
        "eyJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJmYWtlIn0.c2lnbmF0dXJl",
        "Authorization: Bearer abcdef1234567890",
        "password: hunter22",
        "client_secret=abc123",
        "mqtt_password: 'geheim'",
        "0123456789abcdef0123456789abcdef",
        "Ab1Zz9Qw8Er7Ty6Ui5Op4As3Df2Gh1Jk0Lm9Nb8Vc7Xz6",
        "someone@example.org",
        "48.123456, 9.654321",
    ],
)
def test_redacted(text):
    result = redact_text(f"vorher {text} nachher")
    assert MASK in result
    tail = text.split()[-1].split("=")[-1].strip("'")
    assert tail not in result


@pytest.mark.parametrize(
    "text",
    [
        "configuration.yaml, Zeile 32: client_secret (64 Zeichen)",
        "5 von 5 Konten ohne zweiten Faktor",
        "Home Assistant 2026.11.3, Regelwerk 2026.12.1",
        "v3.0.0.2356_23062008",
        "192.168.178.0/24",
        "sensor.open_meteo_solar_forecast_energy_production_today_remaining",
        "Sperre nach 5 Fehlversuchen einschalten (http-Einstellung login_attempts_threshold).",
        "2026-12-02T10:00:00+00:00",
        "Einstellungen → System → Backups",
    ],
)
def test_not_redacted(text):
    assert redact_text(text) == text


def test_mac_keeps_vendor_part():
    assert redact_text("aa:bb:cc:dd:ee:01") == "aa:bb:cc:**:**:**"


def test_redact_walks_structures():
    assert redact({"a": ["password: x1y2z3", 5, None]}) == {"a": [f"password: {MASK}", 5, None]}


def test_agent_id_mask():
    assert mask_agent_id("hassio.local") == "hassio.local"
    assert mask_agent_id("cloud.cloud") == "cloud.cloud"
    assert mask_agent_id("hassio.nas_share") == "hassio.nas_share"
    assert mask_agent_id("synology_dsm.2060QWRRQ7FS9") == "synology_dsm"


def test_log_filter(caplog):
    logger = logging.getLogger("sc-test")
    logger.addFilter(RedactFilter())
    with caplog.at_level(logging.INFO, logger="sc-test"):
        logger.info("login with password=%s", "hunter22")
    assert "hunter22" not in caplog.text


def test_facts_and_report_match_schema(config):
    rules = load_rules()
    facts = collect(config, rules, now=NOW)
    jsonschema.validate(facts, _schema("facts.schema.json"))
    report = build_report(facts, run(facts, rules, Texts("de"), NOW), rules)
    jsonschema.validate(report, _schema("report.schema.json"))


def test_facts_schema_on_empty_directory(tmp_path):
    rules = load_rules()
    facts = collect(tmp_path, rules, now=NOW)
    jsonschema.validate(facts, _schema("facts.schema.json"))
    findings = run(facts, rules, Texts("de"), NOW)
    assert not [f for f in findings if f.key == "error"]


def test_no_secret_reaches_any_output(config, tmp_path):
    out = tmp_path / "out"
    code = main(
        ["--config", str(config), "--out", str(out / "r.html"), "--json", str(out / "r.json"),
         "--facts", str(out / "f.json"), "--now", NOW.isoformat()]
    )
    assert code == 0
    for name in ("r.html", "r.json", "f.json"):
        text = (out / name).read_text(encoding="utf-8")
        for label, secret in SECRETS.items():
            assert secret not in text, f"{label} leaked into {name}"
    html = (out / "r.html").read_text(encoding="utf-8")
    assert "Anna Beispiel" in html
    assert "Nicht geprüft" in html
    assert "http://" not in html.replace("http://www.w3.org", "") and "https://" not in html  # standalone


def test_html_escapes_names(config):
    rules = load_rules()
    facts = collect(config, rules, now=NOW)
    facts["accounts"][0]["name"] = "<script>alert(1)</script>"
    texts = Texts("de")
    report = build_report(facts, run(facts, rules, texts, NOW), rules)
    html = render_html(report, facts, texts)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_inventory_tables_are_marked_for_sorting(config):
    rules = load_rules()
    facts = collect(config, rules, now=NOW)
    facts["devices"] = {"total": 9, "by_manufacturer": [{"manufacturer": "Beispiel", "count": 4}], "other_manufacturers": 2}
    facts["addons"] = [{"name": "A", "version": "1.0", "state": "started", "rating": None}, {"name": "B", "version": "2", "state": "stopped", "rating": 6}]
    facts["lan"] = {"hosts": [{"ip": "192.168.1.3", "name": "x", "known": True, "ports": [{"port": 80}], "domains": []}]}
    texts = Texts("de")
    html = render_html(build_report(facts, run(facts, rules, texts, NOW), rules), facts, texts)
    for name in ("sc-accounts", "sc-makers", "sc-apps", "sc-lan"):
        assert html.count(f'<table class="hb-table hb-roomy" data-hb-sort="{name}">') == 1, name
    assert html.count("data-hb-sort=") == 4
    # keys where the text does not do: the role by rank, no rating last, the rest line stays below
    assert re.search(r'<td data-sort="[123]">(Eigentümer|Administrator|Benutzer)</td>', html)
    assert '<td class="hb-num" data-sort="">-</td>' in html and '<td class="hb-num" data-sort="6">6</td>' in html
    assert '<tr data-hb-fixed><td class="hb-muted">2 ' in html
    # the file itself sorts nothing: its only script is the report's own
    assert html.count("<script>") == 1 and "HabitronUI" not in html and " aria-sort=" not in html


def test_sections_and_findings_fold(config):
    rules = load_rules()
    facts = collect(config, rules, now=NOW)
    texts = Texts("de")
    report = build_report(facts, run(facts, rules, texts, NOW), rules)
    html = render_html(report, facts, texts)
    # every heading folds its section; one is open at a time, at first the summary
    assert html.count('<details class="hb-card"') == 8 and "<h2>" not in html
    assert html.count('<details class="hb-card" data-help="punktzahl" open>') == html.count(" open>") == 1 and "afterprint" in html
    # built from the shared components, their rules travel with the file
    assert '<body class="hb sc-report" data-help="bericht">' in html and "Habitron UI" in html and ".hb-sev-critical" in html
    assert 'class="badge' not in html and 'class="card' not in html and "<table>" not in html
    cards = sum(f["status"] == "finding" for f in report["findings"])
    assert html.count('<details class="hb-subcard finding"') == cards > 0
    marks = sum(f["status"] == "finding" and f["severity"] != "info" for f in report["findings"])
    assert len(re.findall(r'<summary><span class="hb-badge hb-sev-(?:critical|high|medium|low)">', html)) == marks > 0
    assert "<article" not in html
    # every chip leads to a card of its severity (and side)
    chips = re.findall(r'<a class="chip sev sev-[a-z]+" href="#go-([a-z]+)(?:-([a-z]+))?">', html)
    assert chips and all(
        re.search(rf'<details class="hb-subcard finding" data-sev="{sev}" data-side="{side or "[a-z]*"}"', html) for sev, side in chips
    )
    # the summary rates both sides, every finding of a side carries its tag
    assert html.count('<div class="hb-subcard side">') == 2 and '<div class="side-h">Extern<' in html and '<div class="side-h">Intern<' in html
    # below each side its own counts and top findings, the checks of no side in a line of their own
    marked = {
        side: [f for f in report["findings"] if f["status"] == "finding" and f["severity"] != "info" and f["side"] == side]
        for side in ("outside", "inside", "")
    }
    for side in ("outside", "inside"):
        own = marked[side]
        sentence = texts.t(
            "ui.sum_findings",
            n=len(own),
            critical=sum(f["severity"] == "critical" for f in own),
            high=sum(f["severity"] == "high" for f in own),
        )
        assert f"<p>{sentence if own else 'Keine Befunde in den geprüften Punkten.'}</p>" in html
    assert html.count("<p><strong>Am wichtigsten</strong></p>") == bool(marked["outside"]) + bool(marked["inside"]) > 0
    assert html.count("Punkten des Prüfkatalogs") >= 2
    assert html.index('<div class="side-h">Extern<') < html.index("geprüften Punkten") < html.index('<div class="side-h">Intern<')
    assert ("<strong>Backups und Allgemeines:</strong>" in html) == bool(
        marked[""] or any(f["status"] == "not_checked" and f["side"] == "" for f in report["findings"])
    )
    # green needs a complete check: without the router the outside is shown grey
    outside = report["summary"]["sides"]["outside"]
    assert (outside["light"], outside["complete"]) == ("green", False) and html.count('class="shield grey small"') == 1
    tagged = sum(f["status"] == "finding" and f["side"] != "" for f in report["findings"])
    assert html.count('<span class="hb-badge">') == tagged > 0
    assert html.count("<details") == html.count("</details>")


def test_titles_name_the_topic_only():
    # counts and names belong into the card; only the gap table brings its own title
    findings = json.loads(resources.files("security_check").joinpath("locale/de.json").read_text(encoding="utf-8"))["findings"]
    with_values = {(c, k) for c, variants in findings.items() for k, v in variants.items() if isinstance(v, dict) and "{" in v["title"]}
    assert with_values == {("LAN-04", "affected"), ("LAN-04", "possible")}


def test_cli_rejects_bad_input(config, tmp_path):
    with pytest.raises(SystemExit):
        main(["--config", str(tmp_path / "nothing"), "--out", str(tmp_path / "r.html")])
    with pytest.raises(SystemExit):
        main(["--config", str(config), "--out", str(tmp_path / "r.html"), "--answer", "remote_access=maybe"])
    with pytest.raises(SystemExit):
        main(["--config", str(config), "--out", str(tmp_path / "r.html"), "--answer", "novalue"])


def test_answers_default_to_unknown():
    assert normalize_answers({"remote_access": "no"}) == {
        "third_parties": "unknown", "indoor_cameras": "unknown", "remote_access": "no",
        "shared_network": "unknown", "audience": "owner",
    }


def test_catalog_and_texts_are_complete():
    rules = load_rules()
    texts = Texts("de")
    ids = [c["id"] for c in rules["checks"]]
    assert len(ids) == len(set(ids)) == 51
    for check in rules["checks"]:
        assert isinstance(texts.get(f"checks.{check['id']}.name"), str), check["id"]
        assert texts.get(f"groups.{check['group']}")
        assert check["effort"] in ("sofort", "woche", "quartal")
        assert check["fix"] in ("auto", "guided", "manual", "none")
    for check_id, variants in texts.get("findings").items():
        assert check_id in ids
        assert isinstance(variants.get("ok"), str)
        assert texts.get(f"checks.{check_id}.limits"), f"{check_id} needs a limits text"
        for key, entry in variants.items():
            if key != "ok":
                assert set(entry) == {"title", "evidence", "risk", "recommendation"}, (check_id, key)


def test_english_falls_back_to_german():
    assert Texts("en").t("ui.summary") == "Zusammenfassung"


def test_counting_sentences_follow_the_number():
    t = Texts("de").t
    assert t("ui.sum_findings", n=1, critical=1, high=0) == "1 Befund, davon 1 kritisch und 0 hoch."
    assert t("ui.sum_findings", n=19, critical=1, high=5) == "19 Befunde, davon 1 kritisch und 5 hoch."
    assert t("ui.fixed_note", n=1).startswith("1 Befund wurde nach") and t("ui.fixed_note", n=2).startswith("2 Befunde wurden nach")
    assert t("ui.sum_not_checked", n=1, total=51) == "1 von 51 Punkten des Prüfkatalogs wurde nicht geprüft."
    assert (t("ui.chip_info", n=1), t("ui.chip_info", n=7), t("ui.chip_high", n=1)) == ("Hinweis", "Hinweise", "Hoch")
    assert t("ui.tokens_line", normal=5, long_lived=1, system=1) == "5 Anmeldungen, 1 langlebiges Token, 1 Systemtoken"
    # a form may hold the number itself; a text instead of a number takes the second form
    assert t("findings.BAK-01.ok", n=1) == "Automatische Backups sind am einzigen Ziel verschlüsselt."
    assert t("findings.BAK-01.ok", n=3) == "Automatische Backups sind an allen 3 Zielen verschlüsselt."
    assert t("findings.BAK-03.ok", days=1, copies="alle") == "Letztes automatisches Backup vor 1 Tag, alle Kopien werden aufbewahrt."
    # every form in the texts has exactly two parts
    def strings(node):
        if isinstance(node, dict):
            for value in node.values():
                yield from strings(value)
        elif isinstance(node, str):
            yield node

    table = json.loads((resources.files("security_check") / "locale" / "de.json").read_text(encoding="utf-8"))
    for text in strings(table):
        for part in re.findall(r"\{[^{}]*\|[^{}]*\}", re.sub(r"\{\w+\}", "", text)):
            assert re.fullmatch(r"\{\w+\|[^|{}]*\|[^|{}]*\}", part), text
