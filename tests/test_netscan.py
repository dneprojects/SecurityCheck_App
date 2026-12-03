"""Port scan and probes against local stand-ins. Nothing leaves 127.0.0.1."""

from __future__ import annotations

import asyncio
import copy

import pytest
from fakes import MQTT_ACCEPT, MQTT_REFUSE, RawServer, page_app, serve

from security_check.collectors import netscan
from security_check.collectors.netscan import ScanScopeError, classify_http, plan_hosts

HOST = "127.0.0.1"


def test_plan_hosts_stays_in_private_networks():
    assert plan_hosts("192.168.1.0/30", 1022) == ["192.168.1.1", "192.168.1.2"]
    assert len(plan_hosts("192.168.178.0/24", 1022)) == 254
    assert plan_hosts("127.0.0.0/30", 1022, allow_loopback=True) == ["127.0.0.1", "127.0.0.2"]
    for bad in ("8.8.8.0/24", "10.0.0.0/8", "127.0.0.0/30", "fe80::/64", "169.254.0.0/24", "not-a-net"):
        with pytest.raises(ScanScopeError):
            plan_hosts(bad, 1022)


@pytest.mark.parametrize(
    ("status", "headers", "body", "expected"),
    [
        (200, {}, "<html><body>Status: Pumpe an, Kessel 61 Grad</body></html>", "none"),
        (200, {}, '<form><input type="password"></form> plus some more text', "login"),
        (200, {}, "<title>Anmeldung</title> Bitte anmelden, um fortzufahren", "login"),
        (200, {}, "ok", "unknown"),
        (401, {"WWW-Authenticate": "Basic"}, "", "basic"),
        (401, {}, "", "login"),
        (403, {}, "", "forbidden"),
        (302, {}, "", "redirect"),
        (404, {}, "not found at all, sorry about that", "unknown"),
    ],
)
def test_classify_http(rules, status, headers, body, expected):
    assert classify_http(status, headers, body, rules["login_signatures"]) == expected


def test_script_shells_are_not_called_open(rules):
    """A page that builds itself in the browser may still ask for a login."""
    shell = '<html><head><title>App</title><script src="main.js"></script><style>body{margin:0}</style></head><body><div id="app"></div></body></html>'
    static = "<html><body><script>tick()</script>" + "Vorlauf 41 Grad, Speicher 55 Grad. " * 4 + "</body></html>"

    def judge(body: str, headers: dict) -> str:
        return classify_http(200, headers, body, rules["login_signatures"], open_servers=rules["open_server_signatures"], min_text=80)

    assert judge(shell, {}) == "unclear"
    assert judge(shell, {"Server": "ShellyHTTP/1.0.0"}) == "none"
    assert judge(static, {}) == "none"
    assert judge("<html><body>Status: Pumpe an, Kessel 61 Grad</body></html>", {}) == "none"  # no script, nothing hidden
    assert judge(shell.replace("</script>", ""), {}) == "unclear"  # cut-off script must not count as text


def test_known_ports_of_host_network_apps_are_attributed(rules):
    def addon(slug, **extra):
        return {"slug": slug, "name": slug, "state": "started", "ports": [], "host_network": True, "ingress_port": None, **extra}

    addons = [
        addon("d5369777_music_assistant"),
        addon("e2f009d5_smart_hub", ingress_port=8099),
        addon("abc_music_assistant_beta", state="stopped"),
        addon("xyz_smart_hub_clone", host_network=False),
    ]
    mapping = netscan.addon_ports(addons, rules["addon_host_ports"])
    assert {p: e["slug"] for p, e in mapping.items()} == {
        8095: "d5369777_music_assistant", 8097: "d5369777_music_assistant", 8927: "d5369777_music_assistant",
        8099: "e2f009d5_smart_hub", 7777: "e2f009d5_smart_hub",
    }
    assert mapping[8099]["ingress"] is True and mapping[7777]["ingress"] is False
    assert netscan.addon_ports(addons) == {8099: mapping[8099]}  # without the table only declared ports count


def test_title_drops_comments_and_placeholders():
    body = "<!--<title>Alt</title>--><title>Fronius: {{ state.name ? state.name : 'x' }}</title>"
    assert netscan._title(body) == "Fronius"
    assert netscan._title("<title ng-bind=\"x\"></title>") is None


def test_http_probe_variants(rules):
    async def go() -> dict[str, dict]:
        kinds = ("open", "login", "basic", "forbidden", "shell", "shelly", "slow_login", "redirect_out")
        servers = {kind: await serve(page_app(kind)) for kind in kinds}
        try:
            async with netscan._session() as session:
                return {kind: await netscan.probe_http(session, HOST, srv.port, rules) for kind, srv in servers.items()}
        finally:
            for srv in servers.values():
                await srv.close()

    result = asyncio.run(go())
    assert result["open"] == {"scheme": "http", "status": 200, "auth": "none", "title": "Heizung Steuerung", "server": result["open"]["server"]}
    assert result["login"]["auth"] == "login"
    assert result["basic"]["auth"] == "basic"
    assert result["forbidden"]["auth"] == "forbidden"
    assert result["shell"]["auth"] == "unclear" and result["shell"]["title"] == "Player"
    assert result["shelly"]["auth"] == "none"
    assert result["slow_login"]["auth"] == "login"  # the whole body is read, not only the first chunk
    assert result["redirect_out"]["auth"] == "redirect"  # not followed to another machine


def test_mqtt_probe():
    async def go() -> list:
        accept = await RawServer(reply=MQTT_ACCEPT).start()
        refuse = await RawServer(reply=MQTT_REFUSE).start()
        other = await RawServer(reply=b"HTTP/1.1 400 Bad Request\r\n\r\n").start()
        try:
            results = [await netscan.probe_mqtt(HOST, s.port) for s in (accept, refuse, other)]
            return [*results, accept.received]
        finally:
            for s in (accept, refuse, other):
                await s.close()

    anonymous, refused, unclear, sent = asyncio.run(go())
    assert (anonymous, refused, unclear) == (True, False, None)
    assert sent.startswith(b"\x10") and b"MQTT" in sent
    assert b"user" not in sent.lower()  # CONNECT carries no credentials


def test_control_port_never_gets_payload(rules):
    async def go() -> tuple[dict, bytes, int]:
        raw = await RawServer().start()
        local = copy.deepcopy(rules)
        local["never_probe_ports"].append(raw.port)
        try:
            async with netscan._session() as session:
                # even when the port belongs to an add-on
                result = await netscan.probe_port(session, HOST, raw.port, local, attributed=True)
            await asyncio.sleep(0.1)
            return result, raw.received, raw.connections
        finally:
            await raw.close()

    result, received, connections = asyncio.run(go())
    assert result["kind"] == "tcp" and result["http"] is None
    assert connections >= 1 and received == b""


def test_unlisted_port_gets_http_only_if_it_belongs_to_an_addon(rules):
    async def go() -> tuple[dict, dict, dict]:
        page = await serve(page_app("open"))
        ssh = await RawServer(greeting=b"SSH-2.0-OpenSSH_9.9\r\n").start()
        try:
            async with netscan._session() as session:
                return (
                    await netscan.probe_port(session, HOST, page.port, rules),
                    await netscan.probe_port(session, HOST, page.port, rules, attributed=True),
                    await netscan.probe_port(session, HOST, ssh.port, rules),
                )
        finally:
            await page.close()
            await ssh.close()

    plain, attributed, ssh = asyncio.run(go())
    assert plain["http"] is None and plain["kind"] == "tcp"
    assert attributed["http"]["auth"] == "none" and attributed["kind"] == "http"
    assert ssh["kind"] == "ssh"


def test_scan_host_maps_ports_to_addons(rules):
    async def go() -> dict:
        page = await serve(page_app("open"))
        login = await serve(page_app("login"))
        mqtt = await RawServer(reply=MQTT_ACCEPT).start()
        local = copy.deepcopy(rules)
        local["mqtt_ports"] = [mqtt.port]
        addons = [
            {"slug": "local_hub", "name": "Smart Hub", "state": "started", "host_network": True, "ingress_port": page.port, "ports": []},
            {"slug": "core_x", "name": "Stopped", "state": "stopped", "host_network": False, "ingress_port": None,
             "ports": [{"container": 80, "proto": "tcp", "host": login.port}]},
        ]
        closed = _free_port()
        try:
            return {
                "facts": await netscan.scan_host(HOST, local, addons=addons, core_port=login.port,
                                                 ports=[page.port, login.port, mqtt.port, closed]),
                "ports": (page.port, login.port, mqtt.port),
            }
        finally:
            await page.close()
            await login.close()
            await mqtt.close()

    out = asyncio.run(go())
    facts, (page, login, mqtt) = out["facts"], out["ports"]
    assert facts["scanned"] == 4 and facts["truncated"] is False
    by_port = {p["port"]: p for p in facts["open"]}
    assert set(by_port) == {page, login, mqtt}
    assert by_port[page]["addon"] == "local_hub" and by_port[page]["ingress"] is True
    assert by_port[page]["http"]["auth"] == "none"
    assert by_port[login]["label"] == "core" and by_port[login]["addon"] is None  # stopped add-on owns nothing
    assert by_port[mqtt]["kind"] == "mqtt" and by_port[mqtt]["mqtt_anonymous"] is True


def _free_port() -> int:
    import socket

    with socket.socket() as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


def test_scan_lan_on_loopback(rules, tmp_path):
    async def go() -> tuple[dict, bytes]:
        page = await serve(page_app("open"))
        raw = await RawServer().start()
        local = copy.deepcopy(rules)
        local["lan_sweep_ports"] = [page.port]
        local["lan_ports"] = [page.port, raw.port]
        local["http_probe_ports"].append(page.port)
        local["control_ports"] = {str(raw.port): "modbus"}
        local["never_probe_ports"].append(raw.port)
        try:
            lan = await netscan.scan_lan(
                "127.0.0.0/30", local, known_hosts={HOST}, arp_path=tmp_path / "none", allow_loopback=True
            )
            await asyncio.sleep(0.1)
            return lan, raw.received, page.port, raw.port
        finally:
            await page.close()
            await raw.close()

    lan, received, page_port, raw_port = asyncio.run(go())
    assert lan["subnet"] == "127.0.0.0/30" and lan["scanned_hosts"] == 2
    host = next(h for h in lan["hosts"] if h["ip"] == HOST)
    assert host["known"] is True and host["is_gateway"] is False and host["mac_oui"] is None
    ports = {p["port"]: p for p in host["ports"]}
    assert ports[page_port]["http"]["auth"] == "none"
    assert ports[raw_port]["kind"] == "tcp"
    assert received == b""  # connect only


def test_scan_lan_refuses_foreign_networks(rules):
    with pytest.raises(ScanScopeError):
        asyncio.run(netscan.scan_lan("93.184.216.0/24", rules))


def test_read_arp(tmp_path):
    table = tmp_path / "arp"
    table.write_text(
        "IP address       HW type     Flags       HW address            Mask     Device\n"
        "192.168.1.1      0x1         0x2         AA:BB:CC:00:11:22     *        end0\n"
        "192.168.1.7      0x1         0x0         00:00:00:00:00:00     *        end0\n",
        encoding="ascii",
    )
    assert netscan.read_arp(table) == {"192.168.1.1": "aa:bb:cc:00:11:22"}
    assert netscan.read_arp(tmp_path / "missing") == {}


def test_ebus_is_recognised_by_its_stream_not_by_the_port(rules):
    async def go() -> list[str]:
        servers = [
            await RawServer(greeting=bytes.fromhex("c6aa") * 4).start(),  # adapter framing
            await RawServer(greeting=bytes.fromhex("aa") * 4).start(),  # raw bus
            await RawServer().start(),  # some other service on the same port: silent
            await RawServer(greeting=b"HELLO 1.0\r\n").start(),
        ]
        local = {**rules, "control_ports": {**rules["control_ports"], **{str(s.port): "ebus" for s in servers}}}
        try:
            async with netscan._session() as session:
                return [(await netscan.probe_port(session, HOST, s.port, local))["kind"] for s in servers]
        finally:
            for server in servers:
                await server.close()

    assert asyncio.run(go()) == ["ebus", "ebus", "tcp", "tcp"]
