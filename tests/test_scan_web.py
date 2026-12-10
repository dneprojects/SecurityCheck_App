"""LAN and router rules, the full add-on run and the ingress UI."""

from __future__ import annotations

import asyncio
import copy
import json
import re
from importlib import resources

import jsonschema
from aiohttp.test_utils import TestClient, TestServer
from conftest import NOW, SECRETS
from fakes import (
    ADDON_SECRETS,
    CALLS,
    MQTT_ACCEPT,
    ROUTER_PASSWORD,
    ROUTER_USER,
    TOKEN,
    RawServer,
    page_app,
    router_app,
    serve,
    supervisor_app,
    supervisor_data,
)

from security_check.collectors import collect
from security_check.collectors.supervisor import SupervisorClient
from security_check.i18n import Texts
from security_check.rules import entry_tokens, run
from security_check.scan import ScanOptions, add_tr064, evaluate, run_scan
from security_check.scoring import deduction
from security_check.web.app import APP, Store, create_app

NEIGHBOUR = "127.0.0.2"
LOOPBACK = {"interface": "lo", "type": "loopback", "address": "127.0.0.1", "prefix": 30, "subnet": "127.0.0.0/30", "gateway": None}


def _schema(name: str) -> dict:
    return json.loads((resources.files("security_check") / "model" / "schema" / name).read_text(encoding="utf-8"))


def _keys(findings, check_id):
    return {f.key: f.severity for f in findings if f.check_id == check_id}


def _lan_host(ip, ports=(), **extra):
    base = {"ip": ip, "mac_oui": "aa:bb:cc", "name": None, "known": False, "is_gateway": False,
            "ports": [{"port": p, "kind": "tcp", "http": None, "mqtt_anonymous": None, **more} for p, more in ports]}
    base.update(extra)
    return base


def _network_facts(config, rules, answers=None):
    facts = collect(config, rules, now=NOW, answers=answers)
    open_page = {"kind": "http", "http": {"status": 200, "auth": "none", "title": "Heizung Steuerung", "server": None}}
    plain_page = {"kind": "http", "http": {"status": 200, "auth": "none", "title": "Drucker", "server": None}}
    login_page = {"kind": "http", "http": {"status": 200, "auth": "login", "title": "NAS", "server": None}}
    shell_page = {"kind": "http", "http": {"status": 200, "auth": "unclear", "title": None, "server": None}}
    hosts = [
        _lan_host("192.168.1.1", [(80, login_page)], is_gateway=True, known=True),
        _lan_host("192.168.1.20", [(5001, login_page), (23, {})], known=True, name="nas"),
        _lan_host("192.168.1.30", [(80, open_page), (502, {}), (9999, {"kind": "ebus"})]),
        _lan_host("192.168.1.35", [(9999, {}), (7777, {})], name="Samsung"),  # the port alone proves nothing
        _lan_host("192.168.1.36", [(9999, {})], domains=["ebus_bridge"]),  # silent, but set up in Home Assistant
        _lan_host("192.168.1.37", [(7777, {})], domains=["habitron"]),
        _lan_host("192.168.1.31", [(80, plain_page), (5900, {"kind": "vnc"})]),
        _lan_host("192.168.1.32", [(1883, {"kind": "mqtt", "mqtt_anonymous": True})]),
        _lan_host("192.168.1.33", [(80, plain_page), (443, plain_page)]),
        _lan_host("192.168.1.34", [(80, shell_page), (443, shell_page)], name="switch"),
        *[_lan_host(f"192.168.1.{n}") for n in range(40, 46)],
    ]
    facts.update(
        network={"interface": "end0", "type": "ethernet", "address": "192.168.1.10", "prefix": 24,
                 "subnet": "192.168.1.0/24", "gateway": "192.168.1.1"},
        system={"core": {"version": "2026.12.0", "version_latest": "2026.12.0", "update_available": False,
                         "releases_behind": 0, "ssl": False, "port": 8123},
                "os": None,
                "supervisor": {"version": "x", "update_available": False, "channel": "stable", "supported": True,
                               "healthy": True, "auto_update": True},
                "resolution": {"unsupported": [], "unhealthy": [], "issues": 0}},
        lan={"subnet": "192.168.1.0/24", "scanned_hosts": 253, "hosts": hosts},
        router={"igd": {"found": True, "model": "TestBox", "error": None, "mappings": [
            {"external_port": 8123, "protocol": "TCP", "internal_client": "192.168.1.10", "internal_port": 8123,
             "enabled": True, "description": "Home Assistant", "remote_host": None},
            {"external_port": 5001, "protocol": "TCP", "internal_client": "192.168.1.20", "internal_port": 5001,
             "enabled": True, "description": "NAS", "remote_host": None},
            {"external_port": 30000, "protocol": "UDP", "internal_client": "192.168.1.40", "internal_port": 30000,
             "enabled": True, "description": "", "remote_host": None},
            {"external_port": 22, "protocol": "TCP", "internal_client": "192.168.1.20", "internal_port": 22,
             "enabled": False, "description": "aus", "remote_host": None},
        ]}, "tr064": None},
    )
    facts["mode"] = "addon"
    facts["sources"] = sorted({*facts["sources"], "supervisor", "lan", "router"})
    return facts


def test_lan_and_router_rules(config, rules):
    facts = _network_facts(config, rules)
    jsonschema.validate(facts, _schema("facts.schema.json"))
    findings = run(facts, rules, Texts("de"), NOW)
    assert _keys(findings, "LAN-01") == {"unknown": "info"}
    assert _keys(findings, "LAN-02") == {"sensitive": "high", "open": "medium", "unclear": "info"}
    by_key = {f.key: f.affected for f in findings if f.check_id == "LAN-02"}
    assert by_key["open"] == ["192.168.1.31:80 (Drucker)", "192.168.1.33:80/443 (Drucker)"]  # one line per device
    assert by_key["unclear"] == ["192.168.1.34:80/443 · switch"]  # a script shell is not called open
    assert _keys(findings, "LAN-03") == {
        "insecure": "high", "control": "high", "fieldbus": "medium", "mqtt": "high", "remote_desktop": "medium",
    }
    assert _keys(findings, "NET-04") == {"flat": "low"}
    assert _keys(findings, "NET-03") == {"forward_plain": "critical"}
    assert _keys(findings, "RTR-01") == {"ha_exposed": "critical", "sensitive": "high", "forward": "medium"}
    exposed = next(f for f in findings if f.check_id == "RTR-01" and f.key == "ha_exposed")
    assert exposed.affected == ["TCP 8123 → 192.168.1.10:8123 (Home Assistant)"]
    control = next(f for f in findings if f.check_id == "LAN-03" and f.key == "control")
    assert control.affected == ["192.168.1.30:9999 (eBUS)", "192.168.1.36:9999 (eBUS, Haustechnik)", "192.168.1.37:7777 (Habitron, Haustechnik)"]
    fieldbus = next(f for f in findings if f.check_id == "LAN-03" and f.key == "fieldbus")
    assert fieldbus.affected == ["192.168.1.30:502 (Modbus)"]  # Modbus is rated one step lower
    assert [f.key for f in findings if f.check_id == "RTR-02"] == ["needs_tr064"]
    assert not [f for f in findings if f.key == "error"]


def test_context_raises_severity(config, rules):
    facts = _network_facts(config, rules, answers={"third_parties": "yes", "shared_network": "yes"})
    facts["network"]["prefix"] = 16
    findings = run(facts, rules, Texts("de"), NOW)
    assert _keys(findings, "LAN-02")["sensitive"] == "critical"
    assert _keys(findings, "LAN-03")["control"] == "critical"
    assert _keys(findings, "LAN-03")["fieldbus"] == "high"
    assert _keys(findings, "NET-04") == {"flat": "medium"}  # guests in the WLAN; the size of the network does not count


def test_quiet_network_and_router_states(config, rules):
    facts = _network_facts(config, rules)
    facts["lan"]["hosts"] = facts["lan"]["hosts"][:2]
    facts["lan"]["hosts"][1]["ports"] = facts["lan"]["hosts"][1]["ports"][:1]
    facts["router"]["igd"]["mappings"] = []
    findings = run(facts, rules, Texts("de"), NOW)
    for check_id in ("LAN-01", "LAN-02", "LAN-03", "NET-03", "NET-04", "RTR-01"):
        assert [f.status for f in findings if f.check_id == check_id] == ["ok"], check_id

    facts["router"]["igd"] = {"found": False, "model": None, "mappings": None, "error": None}
    assert [f.key for f in run(facts, rules, Texts("de"), NOW) if f.check_id == "RTR-01"] == ["no_igd"]
    facts["router"]["igd"] = {"found": True, "model": None, "mappings": None, "error": "upnp_401"}
    assert [f.key for f in run(facts, rules, Texts("de"), NOW) if f.check_id == "RTR-01"] == ["igd_error"]

    add_tr064(facts, {"model": "TestBox", "software_version": "8.03", "mappings": [facts_mapping()]})
    findings = run(facts, rules, Texts("de"), NOW)
    assert _keys(findings, "RTR-02") == {"ha_exposed": "critical"}


def facts_mapping():
    return {"external_port": 443, "protocol": "TCP", "internal_client": "192.168.1.10", "internal_port": 8123,
            "enabled": True, "description": "HA", "remote_host": None}


def test_tr064_step_alone_adds_router_source(config, rules):
    facts = collect(config, rules, now=NOW)
    facts["sources"] = sorted({*facts["sources"], "supervisor"})
    add_tr064(facts, {"model": "TestBox", "software_version": None, "mappings": []})
    assert "router" in facts["sources"]
    findings = run(facts, rules, Texts("de"), NOW)
    assert [f.status for f in findings if f.check_id == "RTR-02"] == ["ok"]
    assert [f.key for f in findings if f.check_id == "RTR-01"] == ["needs_router"]


class Stage:
    """Stand-in Supervisor, services and router on 127.0.0.1 for one full run."""

    async def __aenter__(self) -> Stage:
        self.page = await serve(page_app("open"))
        self.login = await serve(page_app("login"))
        self.mqtt = await RawServer(reply=MQTT_ACCEPT).start()
        self.raw = await RawServer().start()
        # a second machine in the "home network"
        self.lan_page = await serve(page_app("open"), NEIGHBOUR)
        self.lan_raw = await RawServer(host=NEIGHBOUR).start()
        self.router = await serve(router_app())
        data = supervisor_data()
        data["addon_info"]["local_hub"]["ingress_port"] = self.page.port
        data["addon_info"]["core_mosquitto"]["network"] = {"1883/tcp": self.mqtt.port}
        self.supervisor = await serve(supervisor_app(data))
        return self

    async def __aexit__(self, *exc: object) -> None:
        for server in (self.page, self.login, self.mqtt, self.raw, self.lan_page, self.lan_raw, self.router, self.supervisor):
            await server.close()

    def rules(self, rules: dict) -> dict:
        local = copy.deepcopy(rules)
        local["mqtt_ports"] = [self.mqtt.port]
        local["lan_sweep_ports"] = [self.lan_page.port]
        local["lan_ports"] = [self.lan_page.port, self.lan_raw.port]
        local["http_probe_ports"] += [self.lan_page.port]
        local["control_ports"] = {str(self.lan_raw.port): "modbus"}
        local["never_probe_ports"] += [self.raw.port, self.lan_raw.port]
        local["thresholds"]["dynamic_port_min"] = 65536  # the test services sit on ephemeral ports
        return local

    def client(self) -> SupervisorClient:
        return SupervisorClient(str(self.supervisor.make_url("")), TOKEN)

    def options(self, **extra) -> ScanOptions:
        return ScanOptions(
            network=dict(LOOPBACK),
            host_port_list=[self.page.port, self.login.port, self.mqtt.port, self.raw.port],
            allow_loopback=True,
            igd_locations=[f"http://127.0.0.1:{self.router.port}/igddesc.xml"],
            **extra,
        )


def test_full_run_without_consent_stays_on_the_host(config, rules):
    async def go():
        async with Stage() as stage:
            facts = await run_scan(config, stage.rules(rules), now=NOW, options=stage.options(), supervisor=stage.client())
            return facts, stage.router.app[CALLS], stage.raw.received

    facts, router_calls, raw_received = asyncio.run(go())
    assert facts["mode"] == "addon"
    assert facts["sources"] == ["files", "host_net", "storage", "supervisor", "yaml"]
    assert facts["lan"] is None and facts["router"] is None
    assert {"collector": "lan", "reason": "no_consent"} in facts["not_available"]
    assert {"collector": "router", "reason": "no_consent"} in facts["not_available"]
    assert router_calls == [] and raw_received == b""
    assert len(facts["host_ports"]["open"]) == 4


def test_full_run_with_consent(config, rules):
    async def go():
        async with Stage() as stage:
            local = stage.rules(rules)
            steps: list[str] = []
            options = stage.options(lan=True, router=True, answers={"third_parties": "yes"})
            facts = await run_scan(config, local, now=NOW, options=options, supervisor=stage.client(),
                                   progress=lambda step, fraction: steps.append(step))
            return facts, local, steps, stage.raw.received + stage.lan_raw.received, stage.lan_page.port

    facts, local, steps, raw_received, lan_port = asyncio.run(go())
    assert facts["sources"] == ["files", "host_net", "lan", "router", "storage", "supervisor", "yaml"]
    assert facts["not_available"] == [{"collector": "online", "reason": "option_off"}]
    assert [s for i, s in enumerate(steps) if s not in steps[:i]] == ["config", "supervisor", "host_ports", "lan_sweep", "lan_probe", "router", "rules"]
    assert raw_received == b""
    jsonschema.validate(facts, _schema("facts.schema.json"))

    findings, report, html = evaluate(facts, local, Texts("de"), NOW)
    jsonschema.validate(report, _schema("report.schema.json"))
    keys = lambda cid: _keys(findings, cid)  # noqa: E731
    assert keys("ADD-07") == {"ingress": "medium"}
    assert keys("ADD-08") == {"anonymous": "high"}
    assert keys("NET-01") == {"unknown": "medium"}
    assert keys("LAN-02") == {"sensitive": "critical"}
    assert keys("LAN-03") == {"control": "critical"}
    assert keys("RTR-01") == {"sensitive": "high"}  # mappings point to 192.168.1.x, not to this host
    assert not [f for f in findings if f.key == "error"]
    assert report["summary"]["checks_not_checked"] < 25
    for needle in ("Ports am HA-Host", "Geräte im Heimnetz", "Portfreigaben", "Smart Hub", f"{NEIGHBOUR}:{lan_port}"):
        assert needle in html, needle
    for label, secret in {**SECRETS, **ADDON_SECRETS}.items():
        assert secret not in html and secret not in json.dumps(report) and secret not in json.dumps(facts), label
    assert "http://" not in html.replace("http://www.w3.org", "")  # standalone, no outside references


def _client_app(config, tmp_path, stage=None, rules=None, **kwargs):
    def hook(options: ScanOptions) -> None:
        if stage:
            template = stage.options()
            options.network, options.host_port_list = template.network, template.host_port_list
            options.allow_loopback, options.igd_locations = True, template.igd_locations

    app = create_app(config, tmp_path / "data", dev=True, supervisor=stage.client if stage else None, options_hook=hook,
                     tr064_target=("127.0.0.1", stage.router.port) if stage else None, **kwargs)
    if stage:
        app[APP]["rules"] = stage.rules(rules)
    return app


async def _wait_done(client: TestClient) -> dict:
    for _ in range(200):
        status = await (await client.get("/status")).json()
        if status["state"] != "running":
            return status
        await asyncio.sleep(0.1)
    raise AssertionError("scan did not finish")


def _csrf(html: str) -> str:
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def test_ui_offline_run(config, tmp_path):
    async def go():
        async with TestClient(TestServer(_client_app(config, tmp_path))) as client:
            page = await client.get("/")
            html = await page.text()
            assert page.status == 200 and "Prüfung starten" in html and "Entwicklungsmodus" in html
            assert page.headers["Content-Security-Policy"] == (
                "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; "
                "connect-src 'self'; frame-src 'self'; form-action 'self'; base-uri 'none'"
            )
            # shared frame: header, menu, action bar; style and script sit in the page
            assert '<body class="hb" data-help="uebersicht">' in html and "Habitron UI" in html and "window.HabitronUI" in html
            for part in ('<header class="hb-header">', '<nav class="hb-nav">', '<main class="hb-content">', '<footer class="hb-actionbar">'):
                assert html.count(part) == 1, part
            assert 'class="hb-headbtn hb-menubtn"' in html and 'class="hb-headbtn hb-helpbtn"' in html
            assert 'src="./static/mark.svg"' in html and 'src="./static/logo.png"' in html and 'url("./static/banner.svg")' in html
            assert " src=" not in html.replace(' src="./static/', "") and "<link" not in html  # nothing loaded from elsewhere
            assert '<button type="submit" form="scan" class="hb-btn hb-primary">Prüfung starten</button>' in html
            assert "0 von 4 Fragen beantwortet" in html and 'href="./archive"' in html and "nav_" not in html
            settings = await (await client.get("/settings")).text()
            assert 'name="consent_lan" value="1" disabled' in settings
            assert '<button type="submit" form="settings" class="hb-btn hb-primary" data-hb-save>Speichern</button>' in settings

            denied = await client.post("/scan", data={"csrf": "wrong"}, allow_redirects=False)
            assert denied.status == 303 and "err_form" in denied.headers["Location"]
            bad = await client.post("/settings", data={"csrf": _csrf(html), "third_parties": "maybe"}, allow_redirects=False)
            assert bad.status == 303 and "err_form" in bad.headers["Location"]
            saved = await client.post(
                "/settings", data={"csrf": _csrf(html), "third_parties": "yes", "consent_lan": "1", "consent_router": "1", "anonymize": "1"},
                allow_redirects=False,
            )
            assert saved.headers["Location"] == "./settings?msg=settings_saved"
            # answers and scope are remembered; the scans stay off outside the app
            settings = await (await client.get("/settings?msg=settings_saved")).text()
            assert "Gespeichert." in settings and '<option value="yes" selected>' in settings
            assert 'name="anonymize" value="1" checked' in settings and 'name="consent_lan" value="1" disabled' in settings
            assert json.loads((tmp_path / "data" / "settings.json").read_text(encoding="utf-8")) == {
                "answers": {"third_parties": "yes", "indoor_cameras": "unknown", "remote_access": "unknown", "shared_network": "unknown", "audience": "owner"},
                "scope": {"lan": False, "router": False, "anonymize": True},
            }
            assert "1 von 4 Fragen beantwortet" in await (await client.get("/")).text()

            started = await client.post("/scan", data={"csrf": _csrf(html)}, allow_redirects=False)
            assert started.status == 303 and started.headers["Location"] == "./"
            status = await _wait_done(client)
            assert status["state"] == "done" and status["percent"] == 100
            report_id = status["report_id"]

            view = await client.get(f"/view/{report_id}")
            view_html = await view.text()
            assert f'src="../report/{report_id}?embed=1"' in view_html and 'url("../static/banner.svg")' in view_html
            assert view_html.index('<footer class="hb-actionbar">') < view_html.index('id="print"') < view_html.index(f'href="../download/{report_id}/json"')
            assert "doc.addEventListener('click'" not in view_html  # the shared script watches the embedded report itself
            assert f'href="../view/{report_id}" class="active"' in view_html  # the newest report is the menu entry "Bericht"
            assert "Router mit Zugangsdaten" not in view_html  # no router known offline
            report = await (await client.get(f"/report/{report_id}")).text()
            assert "Security Check" in report and "Nicht geprüft" in report and ".sc-report .hb-pagehead { display: none; }" not in report
            embedded = await (await client.get(f"/report/{report_id}?embed=1")).text()
            assert ".sc-report .hb-pagehead { display: none; }" in embedded and embedded.count("</head>") == 1
            # sortable inventory tables: the script only inside the app
            assert "HabitronUI" in embedded and "HabitronUI" not in report
            assert embedded.split("</script>")[-1].split() == ["</body>", "</html>"]
            assert "HabitronUI" not in await (await client.get(f"/download/{report_id}/html")).text()
            download = await client.get(f"/download/{report_id}/json")
            assert "attachment" in download.headers["Content-Disposition"]
            doc = json.loads(await download.text())
            assert doc["mode"] == "offline" and doc["questionnaire"]["third_parties"] == "yes" and doc["anonymized"] is True
            assert doc["sources"] == ["files", "storage", "yaml"]  # consent boxes are ignored without Supervisor

            for path in ("/report/../../secrets", "/report/20260101-0000", "/download/20261202-100000/exe", f"/download/{report_id}/facts.json"):
                assert (await client.get(path)).status == 404, path
            index = await (await client.get("/")).text()
            assert f'href="view/{report_id}"' in index and "Security Score" in index and '<svg class="shield ' in index
            assert f'<a class="hb-btn" href="view/{report_id}">Bericht öffnen</a>' in index
            listing = await (await client.get("/archive")).text()
            assert f'href="view/{report_id}"' in listing and f'action="delete/{report_id}"' in listing
            # a double click or Enter on a row opens its report: the table names the link of the row
            assert '<table class="hb-table hb-roomy" data-hb-open=".hb-open">' in listing
            assert listing.count('class="hb-btn hb-sm hb-open"') == listing.count("<tr>") - 1 == 1
            assert f'<a class="hb-btn hb-sm hb-open" href="view/{report_id}">Öffnen</a>' in listing
            removed = await client.post(f"/delete/{report_id}", data={"csrf": _csrf(index)}, allow_redirects=False)
            assert removed.status == 303 and removed.headers["Location"] == "../archive"
            assert (await client.get(f"/report/{report_id}")).status == 404
            assert "Noch kein Bericht vorhanden." in await (await client.get("/archive")).text()
            assert "Noch keine Prüfung gelaufen." in await (await client.get("/")).text()

            # pictures of the page frame; nothing else is served from the package
            logo, banner = await client.get("/static/logo.png"), await client.get("/static/banner.svg")
            mark = await client.get("/static/mark.svg")
            assert mark.status == 200 and mark.content_type == "image/svg+xml" and "<script" not in await mark.text()
            assert logo.status == 200 and logo.content_type == "image/png" and (await logo.read())[:4] == b"\x89PNG"
            assert banner.status == 200 and banner.content_type == "image/svg+xml" and "max-age" in banner.headers["Cache-Control"]
            for path in ("/static/ui.css", "/static/habitron-ui.js", "/static/..%2F..%2Fconst.py", "/static/rules_pub.pem"):
                assert (await client.get(path)).status == 404, path
            # pictures of the documentation, by their fixed name only
            picture = await client.get("/static/doc-archiv.png")
            assert picture.status == 200 and picture.content_type == "image/png" and (await picture.read())[:4] == b"\x89PNG"
            assert "max-age" in picture.headers["Cache-Control"] and picture.headers["Content-Security-Policy"] == (await client.get("/")).headers["Content-Security-Policy"]
            for path in (
                "/static/doc-gibt-es-nicht.png", "/static/doc-archiv.svg", "/static/doc-archiv.png.txt", "/static/doc-Archiv.png", "/static/doc-.png",
                "/static/habitron-logo.png", "/static/doc-..%2Fhabitron-logo.png", "/static/..%2Fstatic%2Fdoc-archiv.png", "/static/doc-archiv.png/x",
                "/static/doc-archiv.png%00", "/static/doc_archiv.png",
            ):
                assert (await client.get(path)).status == 404, path

    asyncio.run(go())


def test_ui_only_accepts_the_supervisor_as_client(config, tmp_path):
    async def go():
        app = create_app(config, tmp_path / "data", dev=False)
        async with TestClient(TestServer(app)) as client:
            assert (await client.get("/")).status == 403
            assert (await client.get("/status")).status == 403

    asyncio.run(go())


def test_ui_addon_run_with_router_step(config, rules, tmp_path):
    async def go():
        async with Stage() as stage, TestClient(TestServer(_client_app(config, tmp_path, stage, rules))) as client:
            html = await (await client.get("/")).text()
            assert "Entwicklungsmodus" not in html
            assert 'name="consent_lan" value="1">' in await (await client.get("/settings")).text()
            await client.post("/settings", data={"csrf": _csrf(html), "consent_router": "1"}, allow_redirects=False)
            assert 'name="consent_router" value="1" checked>' in await (await client.get("/settings")).text()
            await client.post("/scan", data={"csrf": _csrf(html)}, allow_redirects=False)
            status = await _wait_done(client)
            assert status["state"] == "done", status
            report_id = status["report_id"]
            doc = json.loads(await (await client.get(f"/download/{report_id}/json")).text())
            assert doc["sources"] == ["files", "host_net", "router", "storage", "supervisor", "yaml"]
            before = {f["check_id"]: f["key"] for f in doc["findings"]}
            assert before["RTR-02"] == "needs_tr064" and before["LAN-01"] == "needs_lan"

            # the login lives in the settings; without one the card of the report sends the user there
            token = {"csrf": _csrf(html)}
            view = await (await client.get(f"/view/{report_id}")).text()
            assert "Router mit Zugangsdaten" in view and 'type="password"' not in view and 'href="../settings#router"' in view
            none = await client.post(f"/router/{report_id}", data=token, allow_redirects=False)
            assert none.headers["Location"] == f"../view/{report_id}#router"
            assert "keine Zugangsdaten für den Router gespeichert" in await (await client.get(f"/view/{report_id}")).text()
            empty = await client.post("/settings/router", data={**token, "action": "save", "user": ROUTER_USER}, allow_redirects=False)
            assert empty.headers["Location"] == "../settings?msg=err_router_empty#router"

            # a wrong password: the reason appears inside the card, which opens
            saved = await client.post("/settings/router", data={**token, "action": "save", "user": ROUTER_USER, "secret": "nope"},
                                      allow_redirects=False)
            assert saved.headers["Location"] == "../settings?msg=router_saved#router"
            settings = await (await client.get("/settings")).text()
            assert "Zugangsdaten sind gespeichert" in settings and f'value="{ROUTER_USER}"' in settings and "nope" not in settings
            wrong = await client.post(f"/router/{report_id}", data=token, allow_redirects=False)
            assert wrong.headers["Location"] == f"../view/{report_id}#router"
            view = await (await client.get(f"/view/{report_id}")).text()
            assert view.index("<iframe") < view.index('<details class="hb-card" id="router" data-help="router-zugang" open>')  # below the report
            card = view[view.index('<details class="hb-card" id="router" data-help="router-zugang" open>'):]
            assert '<div class="hb-note hb-bad">Der Router hat die Anmeldung abgelehnt' in card[: card.index("</details>")]

            # an empty password field keeps the stored one; the right one makes the query work
            await client.post("/settings/router", data={**token, "action": "save", "user": ROUTER_USER, "secret": ROUTER_PASSWORD})
            await client.post("/settings/router", data={**token, "action": "save", "user": ROUTER_USER})
            good = await client.post(f"/router/{report_id}", data=token, allow_redirects=False)
            assert good.headers["Location"] == f"../view/{report_id}?msg=tr064_done"
            view = await (await client.get(f"/view/{report_id}")).text()
            assert '<div class="hb-note hb-bad">' not in view and "Router mit Zugangsdaten" not in view  # nothing left to ask
            assert ">Drucken</button>" in view and ">HTML</a>" in view and ">JSON</a>" in view
            doc = json.loads(await (await client.get(f"/download/{report_id}/json")).text())
            after = {f["check_id"] for f in doc["findings"] if f["status"] == "finding"}
            assert "RTR-02" in after
            report = await (await client.get(f"/report/{report_id}")).text()
            assert "154.08.03" in report and "TR-064" in report
            assert "192.168.1.20:5001 · nas-keller" in report and "altes-nas" not in report
            # a chip of the overview opens the report at the first card of that severity
            home = await (await client.get("/")).text()
            assert f'<a class="chip sev sev-critical" href="view/{report_id}?go=critical">' in home
            assert f'src="../report/{report_id}?embed=1#go-critical"' in await (await client.get(f"/view/{report_id}?go=critical")).text()
            assert "#go-" not in await (await client.get(f"/view/{report_id}?go=x%22onload")).text()
            stored = "".join(p.read_text(encoding="utf-8") for p in (tmp_path / "data" / "reports").iterdir())
            assert ROUTER_PASSWORD not in stored and ROUTER_USER not in stored
            for label, secret in ADDON_SECRETS.items():
                assert secret not in stored, label
            # on disk the login is unreadable without the key file
            private = tmp_path / "data" / "private"
            assert sorted(p.name for p in private.iterdir()) == ["router.key", "router_login.bin"]
            blob = (private / "router_login.bin").read_bytes()
            assert ROUTER_PASSWORD.encode() not in blob and ROUTER_USER.encode() not in blob

            # with a stored login the next run reads the port forwardings by itself
            await client.post("/scan", data=token, allow_redirects=False)
            status = await _wait_done(client)
            doc = json.loads(await (await client.get(f"/download/{status['report_id']}/json")).text())
            assert {f["check_id"]: f["status"] for f in doc["findings"]}["RTR-02"] == "finding"
            assert ROUTER_PASSWORD not in json.dumps(doc) and ROUTER_USER not in json.dumps(doc)

            cleared = await client.post("/settings/router", data={**token, "action": "clear"}, allow_redirects=False)
            assert cleared.headers["Location"] == "../settings?msg=router_cleared#router" and not list(private.iterdir())
            assert "Keine Zugangsdaten gespeichert" in await (await client.get("/settings")).text()

    asyncio.run(go())


def test_router_login_can_be_tested_in_the_settings(config, rules, tmp_path):
    async def go():
        async with Stage() as stage, TestClient(TestServer(_client_app(config, tmp_path, stage, rules))) as client:
            token = {"csrf": _csrf(await (await client.get("/settings")).text())}
            wrong = await client.post("/settings/router", data={**token, "action": "test", "user": ROUTER_USER, "secret": "nope"},
                                      allow_redirects=False)
            assert wrong.headers["Location"] == "../settings#router"
            page = await (await client.get("/settings")).text()
            assert '<div class="hb-note hb-bad">Der Router hat die Anmeldung abgelehnt' in page and "nope" not in page
            assert "Technische Angabe: GetGenericPortMappingEntry, HTTP 401" in page
            assert 'class="hb-note hb-bad"' not in await (await client.get("/settings")).text()  # shown once
            # the empty password field keeps the stored one, as with saving
            await client.post("/settings/router", data={**token, "action": "save", "user": ROUTER_USER, "secret": ROUTER_PASSWORD})
            await client.post("/settings/router", data={**token, "action": "test", "user": ROUTER_USER}, allow_redirects=False)
            page = await (await client.get("/settings")).text()
            assert '<div class="hb-note hb-ok">Der Zugriff klappt. Gemeldete Portfreigaben: 3.' in page
            assert "TestBox 7590, Firmware 154.08.03" in page and ROUTER_PASSWORD not in page
        async with TestClient(TestServer(_client_app(config, tmp_path / "pc"))) as client:
            token = {"csrf": _csrf(await (await client.get("/settings")).text())}
            await client.post("/settings/router", data={**token, "action": "test", "user": "u", "secret": "p"}, allow_redirects=False)
            assert '<div class="hb-note hb-bad">Die Adresse des Routers ist nicht bekannt.' in await (await client.get("/settings")).text()

    asyncio.run(go())


def test_router_login_is_stored_encrypted(tmp_path):
    from security_check.web.vault import RouterLogin

    vault = RouterLogin(tmp_path / "private")
    assert vault.load() is None and vault.user() is None
    vault.save("checker", "geheim-123")
    assert vault.load() == ("checker", "geheim-123") and vault.user() == "checker"
    on_disk = b"".join(p.read_bytes() for p in (tmp_path / "private").iterdir())
    assert b"geheim-123" not in on_disk and b"checker" not in on_disk
    # a restore without the key file: the login counts as not stored
    (tmp_path / "private" / "router.key").unlink()
    assert vault.load() is None
    vault.save("", "nur-kennwort")
    assert vault.load() == ("", "nur-kennwort")
    vault.clear()
    assert not list((tmp_path / "private").iterdir())


def test_every_router_failure_names_its_reason():
    from security_check.i18n import Texts
    from security_check.web.app import _router_message

    texts = Texts("de")
    for reason in ("auth_failed", "unreachable", "no_description", "no_wan_service", "busy", "bad_xml", "bad_response",
                   "auth_unsupported", "no_login", "no_router", "upnp_606", "http_500"):
        text = _router_message(texts, reason)
        assert text and "{" not in text and reason not in text, reason
    assert _router_message(texts, "upnp_714") == "Der Router hat die Abfrage abgelehnt (UPnP-Fehler 714)."
    assert _router_message(texts, "etwas_neues") == "Die Abfrage ist fehlgeschlagen (Grund: etwas_neues)."
    assert _router_message(texts, None) is None and _router_message(texts, "<script>") is None


def test_reports_are_stored_as_data_and_drawn_on_every_view(config, tmp_path, monkeypatch):
    async def go():
        reports = tmp_path / "data" / "reports"
        async with TestClient(TestServer(_client_app(config, tmp_path))) as client:
            html = await (await client.get("/")).text()
            await client.post("/scan", data={"csrf": _csrf(html)}, allow_redirects=False)
            report_id = (await _wait_done(client))["report_id"]
            assert sorted(p.name for p in reports.iterdir()) == [f"{report_id}.facts.json", f"{report_id}.json"]
            page = await (await client.get(f"/report/{report_id}")).text()
            assert '<details class="hb-card" data-help="punktzahl" open>' in page and '<div class="side-h">Intern<' in page
            saved = await client.get(f"/download/{report_id}/html")
            assert saved.status == 200 and '<div class="side-h">Intern<' in await saved.text()

            # a report of an older version: fewer fields, drawn in the current look all the same
            doc = json.loads((reports / f"{report_id}.json").read_text(encoding="utf-8"))
            del doc["summary"]["sides"]
            for item in doc["findings"]:
                del item["side"]
            (reports / f"{report_id}.json").write_text(json.dumps(doc), encoding="utf-8")
            old = await (await client.get(f"/report/{report_id}?embed=1")).text()
            assert '<details class="hb-card" data-help="punktzahl" open>' in old and '<div class="side-h">' not in old and ".sc-report .hb-pagehead { display: none; }" in old
            assert old.count("Punkten des Prüfkatalogs") == 1 and "Backups und Allgemeines" not in old

            # one that cannot be drawn at all still answers, with a note
            monkeypatch.setattr(Store, "html", lambda self, report_id, texts: 1 / 0)
            broken = await client.get(f"/report/{report_id}")
            assert broken.status == 200 and "älteren Version" in await broken.text()
            assert (await client.get(f"/view/{report_id}")).status == 200
            assert (await client.get("/report/20200101-000000")).status == 404

        # pages stored by older versions go away at the start; a page without its data is left alone
        (reports / f"{report_id}.html").write_text("<p>alt</p>", encoding="utf-8")
        (reports / "20200101-000000.html").write_text("<p>ohne Daten</p>", encoding="utf-8")
        _client_app(config, tmp_path)
        assert not (reports / f"{report_id}.html").exists() and (reports / "20200101-000000.html").exists()

    asyncio.run(go())


def test_addresses_are_checked_against_home_assistant(tmp_path):
    from conftest import write_store
    from security_check.collectors.storage import Storage, ha_hosts

    (tmp_path / ".storage").mkdir()
    write_store(tmp_path, "core.config_entries", {"entries": [
        {"entry_id": "e1", "domain": "samsungtv", "data": {"host": "10.0.0.5"}},
        {"entry_id": "e2", "domain": "ebus_bridge", "data": {"host": "10.0.0.7"}},
        {"entry_id": "e3", "domain": "met", "data": {"host": "wetter.example"}},
    ]})
    write_store(tmp_path, "core.device_registry", {"devices": [
        {"id": "d1", "config_entries": ["e1"], "connections": [["mac", "AA:BB:CC:00:00:05"]], "configuration_url": "http://10.0.0.6:8001/"},
        {"id": "d2", "config_entries": ["e2"], "connections": []},
    ]})
    write_store(tmp_path, "core.entity_registry", {"entities": [
        {"entity_id": "media_player.tv", "device_id": "d1", "config_entry_id": "e1"},
        {"entity_id": "remote.tv", "device_id": "d1", "config_entry_id": "e1"},
        {"entity_id": "climate.heizung", "device_id": "d2", "config_entry_id": "e2"},
    ]})
    by_ip, by_mac = ha_hosts(Storage(tmp_path))
    tv = {"domains": ["samsungtv"], "entities": ["media_player", "remote"]}
    assert by_ip == {"10.0.0.5": tv, "10.0.0.6": tv, "10.0.0.7": {"domains": ["ebus_bridge"], "entities": ["climate"]}}
    assert by_mac == {"aa:bb:cc:00:00:05": tv}


def test_kind_of_device_enters_the_rating(config, rules):
    facts = _network_facts(config, rules, answers={"third_parties": "yes"})
    stream = {"kind": "http", "http": {"status": 200, "auth": "none", "title": "Live", "server": None}}
    tv = {"domains": ["samsungtv"], "entities": ["media_player", "remote"]}
    facts["lan"]["hosts"] = [
        _lan_host("192.168.1.50", [(23, {}), (8554, stream), (9999, {})], name="Samsung", **tv),
    ]
    facts["ha_hosts"] = {"192.168.1.60": tv}
    facts["router"]["igd"]["mappings"] = [{**facts["router"]["igd"]["mappings"][0], "internal_client": "192.168.1.60", "description": ""}]
    findings = run(facts, rules, Texts("de"), NOW)
    # a TV: no eBUS behind port 9999, and what it does offer is rated low at most
    assert _keys(findings, "LAN-03") == {"insecure": "low"} and _keys(findings, "LAN-02") == {"sensitive": "low"}
    telnet = next(f for f in findings if f.check_id == "LAN-03")
    assert telnet.affected == ["192.168.1.50:23 · Samsung (Telnet, Unterhaltungsgerät)"]
    assert "(Unterhaltungsgerät)" in next(f for f in findings if f.check_id == "RTR-01").affected[0]
    # together with building technology the finding keeps the higher rating
    facts["lan"]["hosts"].append(_lan_host("192.168.1.51", [(23, {})], domains=["habitron"], entities=["cover"]))
    mixed = run(facts, rules, Texts("de"), NOW)
    assert _keys(mixed, "LAN-03") == {"insecure": "high"}
    assert next(f for f in mixed if f.check_id == "LAN-03").affected[1] == "192.168.1.51:23 (Telnet, Haustechnik)"


def test_findings_carry_the_pages_of_their_devices(config, rules):
    facts = _network_facts(config, rules)
    findings = run(facts, rules, Texts("de"), NOW)
    sensitive = next(f for f in findings if f.check_id == "LAN-02" and f.key == "sensitive")
    assert sensitive.links == [{"label": "192.168.1.30:80", "href": "http://192.168.1.30"}]
    plain = next(f for f in findings if f.check_id == "LAN-02" and f.key == "open")
    assert [link["href"] for link in plain.links] == ["http://192.168.1.31", "http://192.168.1.33"]  # one page per device
    unclear = next(f for f in findings if f.check_id == "LAN-02" and f.key == "unclear")
    assert unclear.links == [{"label": "192.168.1.34:80 · switch", "href": "http://192.168.1.34"}]
    # pages on the host itself, with the port where it is not the usual one
    facts["sources"].append("host_net")
    facts["host_ports"] = {"target": "192.168.1.10", "scanned": 65535, "truncated": False, "open": [
        {"port": 8443, "kind": "http", "http": {"status": 200, "auth": "none", "title": "Tool", "server": None},
         "mqtt_anonymous": None, "label": None, "addon": None, "addon_name": None, "ingress": False},
    ]}
    host = next(f for f in run(facts, rules, Texts("de"), NOW) if f.check_id == "NET-02")
    assert host.links == [{"label": "Port 8443 (Tool)", "href": "https://192.168.1.10:8443"}]
    # a report with shortened names carries no links
    facts["anonymized"] = True
    assert all(not f.links for f in run(facts, rules, Texts("de"), NOW))


def test_guides_name_the_router_and_the_devices(config, rules):
    from security_check import fixes

    texts = Texts("de")
    facts = _network_facts(config, rules)
    findings = [f.to_dict() for f in run(facts, rules, texts, NOW)]

    def guide(check_id, key=None):
        item = next(f for f in findings if f["check_id"] == check_id and f["status"] == "finding" and key in (None, f["key"]))
        return fixes.guide(item, texts, rules, facts)

    router = guide("RTR-01")
    assert router["title"] == "Portfreigaben am Router löschen" and router["recheck"] is False
    assert router["links"] == [{"href": "http://192.168.1.1", "label": "Router öffnen", "target": "_blank"}]
    device = guide("LAN-02", "sensitive")
    assert device["links"] == []  # every device has its own line with the link
    old = {key: value for key, value in next(f for f in findings if f["check_id"] == "LAN-02").items() if key != "entries"}
    assert fixes.guide(old, texts, rules, facts)["links"] == [{"href": "http://192.168.1.30", "label": "Öffnen: 192.168.1.30:80", "target": "_blank"}]
    # pages of Home Assistant open in its own window; checks on files can be repeated at once
    yaml = guide("CFG-03")
    assert yaml["links"] == [{"href": "/config/tools/yaml", "label": "Konfiguration prüfen", "target": "_top"}] and yaml["recheck"] is True
    # without the facts of the report a guide names no router
    assert fixes.guide(next(f for f in findings if f["check_id"] == "RTR-01"), texts, rules)["links"] == []
    # a link from a changed report file is used only as a web address
    forged = {**old, "links": [{"label": "x", "href": "javascript:alert(1)"}]}
    assert fixes.guide(forged, texts, rules, facts)["links"] == []


def test_every_guide_fits_the_catalog(rules):
    from security_check import fixes

    texts = Texts("de")
    nodes = texts.get("fixes")
    variants = texts.get("findings")
    checks = {check["id"] for check in rules["checks"]}
    guides = 0
    for fix_id, node in nodes.items():
        if fix_id == "reasons":
            continue
        check_id = fix_id.removeprefix("FIX-")
        assert check_id in checks, fix_id
        assert set(node.get("keys", [])) <= set(variants[check_id]), fix_id
        target = nodes[node["same_as"]] if "same_as" in node else node
        if "steps" not in target:
            continue  # the app changes this one itself
        guides += 1
        assert target["title"] and len(target["steps"]) >= 2 and "link" not in target, fix_id
        for link in target.get("links", []):
            assert link.get("kind") in ("devices", "router") or (link["href"].startswith("/") and link["label"]), fix_id
        key = next(k for k, v in variants[check_id].items() if isinstance(v, dict) and k in node.get("keys", [k]))
        item = {"check_id": check_id, "status": "finding", "key": key, "links": []}
        assert fixes.guide(item, texts, rules)["title"] == target["title"]
    assert guides == 35
    # variants a guide leaves out get no button
    assert fixes.guide({"check_id": "ADD-05", "status": "finding", "key": "host_network"}, texts, rules) is None
    assert fixes.guide({"check_id": "NET-03", "status": "finding", "key": "http_external"}, texts, rules) is None
    assert fixes.guide({"check_id": "NET-03", "status": "finding", "key": "forward_plain"}, texts, rules)["steps"][1].startswith("An der Fritz!Box")


def _lan(findings, check_id, key):
    return next(f for f in findings if f.check_id == check_id and f.key == key)


def test_marked_devices_do_not_count(config, rules):
    texts = Texts("de")
    facts = _network_facts(config, rules)
    base_findings, base, _ = evaluate(facts, rules, texts, NOW)
    plain = _lan(base_findings, "LAN-02", "open")
    assert plain.accepted == [] and [e["id"] for e in plain.entries] == ["LAN-02.open:192.168.1.31:80", "LAN-02.open:192.168.1.33:80/443"]
    assert plain.entries[0] == {"id": "LAN-02.open:192.168.1.31:80", "label": "192.168.1.31:80 (Drucker)", "accepted": False, "href": "http://192.168.1.31"}

    # a mark covers the ports it was set for: a page on a further port counts again
    facts["accepted"] = ["LAN-02.open:192.168.1.31:80", "LAN-02.open:192.168.1.31:443", "LAN-02.open:192.168.1.33:80"]
    jsonschema.validate(facts, _schema("facts.schema.json"))
    findings, report, _ = evaluate(facts, rules, texts, NOW)
    jsonschema.validate(report, _schema("report.schema.json"))
    plain = _lan(findings, "LAN-02", "open")
    assert plain.severity == "medium" and plain.affected == ["192.168.1.33:80/443 (Drucker)"]
    assert plain.accepted == ["192.168.1.31:80 (Drucker)"] and [e["accepted"] for e in plain.entries] == [True, False]
    assert [link["href"] for link in plain.links] == ["http://192.168.1.33"]
    assert report["summary"]["score"] == base["summary"]["score"]  # one device is left, the finding stays
    assert [f.id for f in findings] == [f.id for f in base_findings]

    # all devices marked: a note that names them, no points lost
    facts["accepted"].append("LAN-02.open:192.168.1.33:443")
    findings, report, html = evaluate(facts, rules, texts, NOW)
    plain = _lan(findings, "LAN-02", "open")
    assert (plain.severity, plain.weight, plain.affected) == ("info", 0, []) and len(plain.accepted) == 2
    assert plain.evidence == "Alle Einträge sind als unproblematisch markiert."
    assert report["summary"]["counts"]["medium"] == base["summary"]["counts"]["medium"] - 1
    assert report["summary"]["findings"] == base["summary"]["findings"] - 1
    lost = lambda items: deduction([f for f in items if f.status == "finding"], rules["score_budgets"])  # noqa: E731
    assert lost([f for f in findings if f.check_id == "LAN-02"]) == lost([f for f in base_findings if f.check_id == "LAN-02"]) - 3
    assert "<dt>Zählt nicht</dt><dd class=\"hb-long\">192.168.1.31:80 (Drucker), 192.168.1.33:80/443 (Drucker)</dd>" in html
    assert "Als unproblematisch markiert und nicht gezählt: 2." in html

    # a mark belongs to its variant and to its check
    facts["accepted"] = ["LAN-02.open:192.168.1.30:80", "LAN-03.insecure:192.168.1.30:9999"]
    findings = run(facts, rules, texts, NOW)
    assert _lan(findings, "LAN-02", "sensitive").accepted == [] and _lan(findings, "LAN-03", "control").accepted == []

    # the rating follows the devices that are left
    tv = {"domains": ["samsungtv"], "entities": ["media_player"]}
    facts["lan"]["hosts"].append(_lan_host("192.168.1.50", [(23, {})], **tv))
    assert _lan(run(facts, rules, texts, NOW), "LAN-03", "insecure").severity == "high"
    facts["accepted"] = ["LAN-03.insecure:192.168.1.20:23", "LAN-03.mqtt:192.168.1.32:1883"]
    findings = run(facts, rules, texts, NOW)
    telnet = _lan(findings, "LAN-03", "insecure")
    assert telnet.severity == "low" and telnet.accepted == ["192.168.1.20:23 · nas (Telnet)"] and len(telnet.affected) == 1
    assert _lan(findings, "LAN-03", "mqtt").severity == "info" and "href" not in telnet.entries[0]


def test_settings_list_all_marks_and_take_them_away(config, rules, tmp_path):
    async def go():
        app = create_app(config, tmp_path / "data", dev=True)
        sc = app[APP]
        facts = _network_facts(config, rules)
        gone = "LAN-03.control:192.168.1.99:9999"  # a mark whose port the check no longer finds
        facts["accepted"] = ["LAN-02.open:192.168.1.31:80", "LAN-02.open:192.168.1.33:80", "LAN-02.open:192.168.1.33:443", gone]
        _, doc, _ = evaluate(facts, sc["rules"], sc["texts"], NOW)
        report_id = "20261207-101500"
        sc["store"].save(report_id, doc, facts)
        plain = next(f for f in doc["findings"] if f["check_id"] == "LAN-02" and f["key"] == "open")
        assert plain["severity"] == "info" and "192.168.1.99" not in json.dumps(doc)
        labels = {entry["id"]: entry["label"] for entry in plain["entries"]}
        add = {token: label for entry_id, label in labels.items() for token in entry_tokens(entry_id)}
        sc["accepted"].change({**add, gone: "192.168.1.99:9999 · ebus (eBUS)"}, set(), NOW)
        async with TestClient(TestServer(app)) as client:
            page = await (await client.get("/settings")).text()
            assert "Als unproblematisch markiert" in page and page.count('name="mark"') == 3 and "Keine Markierungen." not in page
            assert '<span class="hb-badge">3</span>' in page and '<span class="hb-badge">0/4</span>' in page and page.count("<details ") == 6 and "<td>02.12.2026</td>" in page
            assert '<label for="mark-1">192.168.1.99:9999 · ebus (eBUS)</label><br><span class="hb-muted">Steuer-Port ohne Anmeldung offen</span>' in page
            values = re.findall(r'name="mark" value="([^"]+)"', page)
            assert values[0] == "LAN-03.control|192.168.1.99:9999 · ebus (eBUS)" and "192.168.1.33:80/443" in values[2]

            # nothing unticked: nothing changes
            same = await client.post("/settings/marks", data={"csrf": _csrf(page), "mark": values}, allow_redirects=False)
            assert same.status == 303 and same.headers["Location"] == "../settings?msg=marks_saved#markiert"
            assert len(sc["accepted"].tokens()) == 4
            assert "Der neueste Bericht ist neu bewertet." in await (await client.get("/settings?msg=marks_saved")).text()

            # the unseen mark and the entry with two ports go, the report counts the device again
            await client.post("/settings/marks", data={"csrf": _csrf(page), "mark": [values[1], "x"]}, allow_redirects=False)
            assert sc["accepted"].tokens() == ["LAN-02.open:192.168.1.31:80"]
            data = json.loads(await (await client.get(f"/download/{report_id}/json")).text())
            item = next(f for f in data["findings"] if f["check_id"] == "LAN-02" and f["key"] == "open")
            assert item["severity"] == "medium" and item["accepted"] == ["192.168.1.31:80 (Drucker)"] and len(item["affected"]) == 1
            assert sc["store"].facts(report_id)["accepted"] == ["LAN-02.open:192.168.1.31:80"]

            await client.post("/settings/marks", data={"csrf": _csrf(page)}, allow_redirects=False)
            page = await (await client.get("/settings")).text()
            assert sc["accepted"].tokens() == [] and "Keine Markierungen." in page and 'name="mark"' not in page

    asyncio.run(go())


def test_ui_marks_devices_as_harmless(config, rules, tmp_path):
    seen: list[list[str]] = []

    async def go():
        app = create_app(config, tmp_path / "data", dev=True, options_hook=lambda options: seen.append(list(options.accepted)))
        sc = app[APP]
        facts = _network_facts(config, rules)
        _, doc, _ = evaluate(facts, sc["rules"], sc["texts"], NOW)
        report_id = "20261207-101500"
        sc["store"].save(report_id, doc, facts)
        plain = next(f for f in doc["findings"] if f["check_id"] == "LAN-02" and f["key"] == "open")
        url = f"/fix/{report_id}/{plain['id']}"
        async with TestClient(TestServer(app)) as client:
            async def stored():
                data = json.loads(await (await client.get(f"/download/{report_id}/json")).text())
                return data, next(f for f in data["findings"] if f["check_id"] == "LAN-02" and f["key"] == "open")

            page = await (await client.get(url)).text()
            assert "Als unproblematisch markieren" in page and page.count('name="entry"') == 2 and " checked" not in page
            assert 'href="http://192.168.1.31" target="_blank"' in page and "Öffnen: " not in page

            first, second = (entry["id"] for entry in plain["entries"])
            form = {"csrf": _csrf(page), "entry": [first, "LAN-02.sensitive:192.168.1.30:80", "x"]}
            saved = await client.post(f"/accept/{report_id}/{plain['id']}", data=form, allow_redirects=False)
            assert saved.headers["Location"] == f"../../fix/{report_id}/{plain['id']}?msg=accept_saved"
            data, item = await stored()
            assert item["accepted"] == ["192.168.1.31:80 (Drucker)"] and item["severity"] == "medium"
            marks = json.loads((tmp_path / "data" / "accepted.json").read_text(encoding="utf-8"))["entries"]
            assert [(row["id"], row["label"]) for row in marks] == [("LAN-02.open:192.168.1.31:80", "192.168.1.31:80 (Drucker)")]
            page = await (await client.get(url)).text()
            assert page.count(" checked") == 1 and "<dt>Zählt nicht</dt>" in page and "Gespeichert" not in page
            assert "Gespeichert" in await (await client.get(url + "?msg=accept_saved")).text()

            await client.post(f"/accept/{report_id}/{plain['id']}", data={"csrf": _csrf(page), "entry": [first, second]}, allow_redirects=False)
            data, item = await stored()
            assert item["severity"] == "info" and item["affected"] == []
            assert data["summary"]["counts"]["medium"] == doc["summary"]["counts"]["medium"] - 1
            report_page = await (await client.get(f"/report/{report_id}?embed=1")).text()
            assert "<dt>Zählt nicht</dt>" in report_page and f'href="../fix/{report_id}/{plain["id"]}"' in report_page

            # the next run starts with the marks
            await client.post("/scan", data={"csrf": _csrf(page)}, allow_redirects=False)
            await _wait_done(client)
            assert seen == [["LAN-02.open:192.168.1.31:80", "LAN-02.open:192.168.1.33:443", "LAN-02.open:192.168.1.33:80"]]

            # without the ticks the devices count again
            back = await client.post(f"/accept/{report_id}/{plain['id']}", data={"csrf": _csrf(page)}, allow_redirects=False)
            assert back.status == 303
            data, item = await stored()
            assert item["severity"] == "medium" and item["accepted"] == [] and data["summary"] == doc["summary"]
            assert json.loads((tmp_path / "data" / "accepted.json").read_text(encoding="utf-8"))["entries"] == []

            # services without a page can be marked too; a report of an older version asks for a new run
            control = next(f for f in doc["findings"] if f["check_id"] == "LAN-03" and f["key"] == "control")
            page = await (await client.get(f"/fix/{report_id}/{control['id']}")).text()
            assert "Offenen Dienst am Gerät schließen" in page and page.count('name="entry"') == 3
            for item in data["findings"]:
                item.pop("entries", None)
                item.pop("accepted", None)
            (tmp_path / "data" / "reports" / f"{report_id}.json").write_text(json.dumps(data), encoding="utf-8")
            page = await (await client.get(url)).text()
            assert 'name="entry"' not in page and "nach einer neuen Prüfung" in page and "Öffnen: 192.168.1.31:80" in page
            token = _csrf(await (await client.get("/")).text())
            assert (await client.post(f"/accept/{report_id}/{plain['id']}", data={"csrf": token})).status == 404
            other = next(f for f in data["findings"] if f["check_id"] == "RTR-01")
            assert "nach einer neuen Prüfung" not in await (await client.get(f"/fix/{report_id}/{other['id']}")).text()

    asyncio.run(go())
