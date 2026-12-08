"""Add-on packaging, SSDP discovery and report details added with M3."""

from __future__ import annotations

import asyncio
from pathlib import Path

import yaml
from conftest import NOW
from test_scan_web import _keys, _network_facts

from security_check.collectors import router
from security_check.const import VERSION
from security_check.i18n import Texts
from security_check.rules import run
from security_check.scan import add_tr064, evaluate

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "security_check"


def test_addon_config_matches_the_code():
    cfg = yaml.safe_load((APP / "config.yaml").read_text(encoding="utf-8"))
    assert cfg["version"] == VERSION
    assert cfg["ingress"] is True and cfg["ingress_port"] == 0  # no fixed port, no clash with other add-ons
    assert cfg["host_network"] is True and cfg["hassio_role"] == "manager"
    assert "ports" not in cfg and "full_access" not in cfg and "privileged" not in cfg
    maps = {m["type"]: m["read_only"] for m in cfg["map"]}
    assert maps == {"homeassistant_config": True, "addon_config": False}
    assert set(cfg["options"]) == set(cfg["schema"]) == {"report_language", "rules_update", "online_checks"}
    assert cfg["options"]["rules_update"] is False and cfg["options"]["online_checks"] is False  # nothing leaves the house by default
    pinned = (APP / "requirements.txt").read_text(encoding="utf-8").split()
    assert all("==" in line for line in pinned) and any(line.startswith("aiohttp==") for line in pinned)
    run_script = (APP / "run.sh").read_bytes()
    assert run_script.startswith(b"#!/usr/bin/with-contenv sh\n") and b"\r" not in run_script
    assert "COPY security_check /app/security_check" in (APP / "Dockerfile").read_text(encoding="utf-8")
    repo = yaml.safe_load((ROOT / "repository.yaml").read_text(encoding="utf-8"))
    assert repo["name"] and repo["url"] == cfg["url"]


def test_ssdp_discovery_collects_locations():
    class Responder(asyncio.DatagramProtocol):
        def __init__(self) -> None:
            self.requests: list[bytes] = []

        def connection_made(self, transport) -> None:
            self.transport = transport

        def datagram_received(self, data: bytes, addr) -> None:
            self.requests.append(data)
            reply = b"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:49000/igddesc.xml\r\nST: x\r\n\r\n"
            self.transport.sendto(reply, addr)

    async def go():
        loop = asyncio.get_running_loop()
        transport, responder = await loop.create_datagram_endpoint(Responder, local_addr=("127.0.0.1", 0))
        try:
            target = transport.get_extra_info("sockname")[:2]
            return await router.discover_igd("127.0.0.1", wait=0.5, target=target), responder.requests
        finally:
            transport.close()

    locations, requests = asyncio.run(go())
    assert locations == ["http://192.168.1.1:49000/igddesc.xml"]  # duplicates collapse
    assert len(requests) == len(router.SSDP_TARGETS)
    assert all(r.startswith(b"M-SEARCH * HTTP/1.1\r\n") and b'MAN: "ssdp:discover"' in r for r in requests)


def test_router_findings_are_not_counted_twice(config, rules):
    facts = _network_facts(config, rules)
    upnp = facts["router"]["igd"]["mappings"]
    add_tr064(facts, {"model": "TestBox", "software_version": "8.03", "mappings": [dict(m) for m in upnp]})
    findings = run(facts, rules, Texts("de"), NOW)
    assert [(f.status, f.key) for f in findings if f.check_id == "RTR-01"] == [("not_applicable", "covered_by_tr064")]
    assert _keys(findings, "RTR-02") == {"ha_exposed": "critical", "sensitive": "high", "forward": "medium"}

    facts["router"]["tr064"]["mappings"] = [dict(upnp[0])]  # UPnP knows more than the login query returned
    findings = run(facts, rules, Texts("de"), NOW)
    assert _keys(findings, "RTR-01") == {"sensitive": "high", "forward": "medium"}
    assert _keys(findings, "RTR-02") == {"ha_exposed": "critical"}


def test_same_measure_is_listed_once(config, rules):
    facts = _network_facts(config, rules)
    _, report, html = evaluate(facts, rules, Texts("de"), NOW)
    measure = "Portfreigabe am Router löschen. Fernzugriff über Home Assistant Cloud oder VPN führen."
    todo = html[html.index('<table class="hb-table hb-roomy todo">') : html.index("Nicht geprüft")]
    assert todo.count(measure) == 1
    assert "NET-03, RTR-01" in todo
    assert sum(1 for f in report["findings"] if f["recommendation"] == measure) == 2


def test_server_start_inside_the_addon(config, tmp_path, monkeypatch):
    """Port comes from the Supervisor; only the Supervisor may connect."""
    import argparse
    import socket

    import aiohttp
    from fakes import TOKEN, serve, supervisor_app, supervisor_data

    from security_check.web import app as web_app

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    data = supervisor_data()
    data["/addons/self/info"]["ingress_port"] = port

    async def go():
        supervisor = await serve(supervisor_app(data))
        monkeypatch.setenv("SUPERVISOR_TOKEN", TOKEN)
        monkeypatch.setenv("SUPERVISOR_URL", str(supervisor.make_url("")))
        monkeypatch.setattr(web_app, "BRIDGE_ADDR", "127.0.0.1")
        args = argparse.Namespace(config=config, data=tmp_path / "data", port=1, dev=False)
        task = asyncio.create_task(web_app._serve(args))
        try:
            async with aiohttp.ClientSession() as session:
                for _ in range(50):
                    try:
                        async with session.get(f"http://127.0.0.1:{port}/") as resp:
                            return resp.status
                    except aiohttp.ClientError:
                        await asyncio.sleep(0.1)
            return None
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            await supervisor.close()

    assert asyncio.run(go()) == 403  # 127.0.0.1 is not the Supervisor
