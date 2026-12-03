"""UPnP IGD and TR-064 against a local stand-in router."""

from __future__ import annotations

import asyncio
import json

import pytest
from fakes import CALLS, ROUTER_PASSWORD, ROUTER_SID, ROUTER_USER, router_app, serve

from security_check.collectors import router
from security_check.collectors.router import RouterError


NAMED = [{"ip": "192.168.1.10", "name": "homeassistant"}, {"ip": "192.168.1.20", "name": "nas-keller"}, {"ip": "127.0.0.2", "name": "kamera-flur"}]


def _with_router(func, mappings=None, **options):
    async def go():
        server = await serve(router_app(mappings, **options))
        try:
            return await func(server), server.app[CALLS]
        finally:
            await server.close()

    return asyncio.run(go())


def test_ssdp_reply_parsing():
    reply = b"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nLocation: http://192.168.1.1:49000/igddesc.xml\r\nST: x\r\n\r\n"
    assert router.parse_ssdp_location(reply) == "http://192.168.1.1:49000/igddesc.xml"
    assert router.parse_ssdp_location(b"NOTIFY * HTTP/1.1\r\nLOCATION: http://192.168.1.1/x\r\n\r\n") is None
    assert router.parse_ssdp_location(b"HTTP/1.1 200 OK\r\nST: x\r\n\r\n") is None


@pytest.mark.parametrize(
    ("location", "allowed"),
    [
        ("http://192.168.1.1:49000/igddesc.xml", True),
        ("http://192.168.1.77:5000/desc.xml", True),
        ("http://192.168.2.1:49000/igddesc.xml", False),
        ("http://203.0.113.5/igddesc.xml", False),
        ("http://router.example.org/igddesc.xml", False),
        ("file:///etc/passwd", False),
    ],
)
def test_description_must_be_in_own_subnet(location, allowed):
    assert router.location_allowed(location, "192.168.1.0/24", "192.168.1.1") is allowed


def test_xml_with_dtd_is_refused():
    with pytest.raises(RouterError):
        router.parse_xml('<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "b">]><r>&a;</r>')


def test_digest_matches_rfc_2617_example():
    challenge = (
        'Digest realm="testrealm@host.com", qop="auth,auth-int", '
        'nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque="5ccc069c403ebaf9f0171e9517f40e41"'
    )
    header = router.digest_header(challenge, "GET", "/dir/index.html", "Mufasa", "Circle Of Life", cnonce="0a4f113b")
    assert 'response="6629fae49393a05397450978507c4ef1"' in header
    assert 'opaque="5ccc069c403ebaf9f0171e9517f40e41"' in header
    with pytest.raises(RouterError):
        router.digest_header('Digest realm="x", nonce="y", algorithm=SHA-256', "GET", "/", "u", "p")


def test_igd_lists_mappings_without_login():
    async def query(server):
        location = f"http://127.0.0.1:{server.port}/igddesc.xml"
        return await router.collect_igd("127.0.0.0/8", None, None, 200, locations=[location])

    igd, calls = _with_router(query)
    assert igd["found"] is True and igd["error"] is None and igd["model"] == "TestBox 7590"
    assert [(m["external_port"], m["internal_client"], m["internal_port"], m["enabled"]) for m in igd["mappings"]] == [
        (8123, "192.168.1.10", 8123, True),
        (5001, "192.168.1.20", 5001, True),
        (51820, "192.168.1.40", 51820, False),
    ]
    assert len(calls) == 4  # three entries and the end-of-list answer
    assert all("GetGenericPortMappingEntry" in action for _, action in calls)  # read-only


def test_igd_outside_subnet_is_not_queried():
    async def query(server):
        location = f"http://127.0.0.1:{server.port}/igddesc.xml"
        return await router.collect_igd("192.168.1.0/24", "192.168.1.1", None, 200, locations=[location])

    igd, calls = _with_router(query)
    assert igd == {"found": False, "model": None, "mappings": None, "error": None}
    assert calls == []


def test_igd_without_mappings():
    async def query(server):
        return await router.collect_igd("127.0.0.0/8", None, None, 200, locations=[f"http://127.0.0.1:{server.port}/igddesc.xml"])

    igd, _ = _with_router(query, mappings=[])
    assert igd["found"] is True and igd["mappings"] == []


def test_tr064_with_login():
    async def query(server):
        return await router.collect_tr064("127.0.0.1", ROUTER_USER, ROUTER_PASSWORD, 200, port=server.port)

    data, calls = _with_router(query)
    assert data["model"] == "TestBox 7590" and data["software_version"] == "154.08.03"
    assert len(data["mappings"]) == 3
    text = json.dumps(data)
    assert ROUTER_PASSWORD not in text and "SERIAL-never-in-report" not in text
    assert {action for _, action in calls} == {"GetSecurityPort", "GetGenericPortMappingEntry", "GetInfo", "X_AVM-DE_GetHostListPath"}
    # names by address: the active entry wins, names the box made up and entries without address are left out
    assert data["hosts"] == NAMED
    assert ROUTER_SID not in text and "TOKEN-never-in-report" not in text and "AA:BB" not in text


def test_tr064_with_password_only():
    """A box that asks for a password only: the user name comes from the box itself."""

    async def query(server):
        return await router.collect_tr064("127.0.0.1", "  ", ROUTER_PASSWORD, 200, port=server.port)

    data, calls = _with_router(query)
    assert len(data["mappings"]) == 3 and ROUTER_USER not in json.dumps(data)
    assert ("tr064", "X_AVM-DE_GetUserList") in calls

    async def wrong(server):
        with pytest.raises(RouterError, match="auth_failed"):
            await router.collect_tr064("127.0.0.1", "", "wrong", 200, port=server.port)

    _with_router(wrong)
    _, calls = _with_router(wrong, user_list=False)  # old firmware without the user list: fixed default name, still refused
    assert ("tr064", "X_AVM-DE_GetUserList") not in calls


def test_digest_header_names_the_algorithm():
    header = router.digest_header('Digest realm="HTTPS Access", nonce="abc", algorithm=MD5, qop="auth"', "POST", "/x", "u", "p", cnonce="c")
    assert "algorithm=MD5" in header and "qop=auth" in header and 'username="u"' in header
    assert "algorithm" not in router.digest_header('Digest realm="r", nonce="abc"', "POST", "/x", "u", "p")


def test_tr064_wrong_password():
    async def query(server):
        with pytest.raises(RouterError, match="auth_failed"):
            await router.collect_tr064("127.0.0.1", ROUTER_USER, "wrong", 200, port=server.port)

    _with_router(query)


def test_tr064_unreachable():
    with pytest.raises(RouterError, match="unreachable"):
        asyncio.run(router.collect_tr064("127.0.0.1", "u", "p", 200, port=1))


def _tr064(server):
    return router.collect_tr064("127.0.0.1", ROUTER_USER, ROUTER_PASSWORD, 200, port=server.port)


def test_tr064_answer_in_pieces():
    data, _ = _with_router(_tr064, pieces=True)
    assert len(data["mappings"]) == 3 and data["software_version"] == "154.08.03"


def test_tr064_error_page_names_the_step():
    async def refused(server):
        with pytest.raises(RouterError, match="http_500") as caught:
            await _tr064(server)
        return caught.value.detail

    detail, _ = _with_router(refused, broken="html")
    assert detail == "GetGenericPortMappingEntry, HTTP 500, text/html"


def test_tr064_bare_ampersand_is_mended():
    data, _ = _with_router(_tr064, broken="amp")
    assert [m["description"] for m in data["mappings"]] == ["Home Assistant A & B", "NAS A & B", "alt A & B"]
    with pytest.raises(RouterError, match="bad_xml"):
        router.parse_xml('<!DOCTYPE x [<!ENTITY a "b">]><x>&a;</x>')
    with pytest.raises(RouterError, match="bad_xml") as caught:
        router.parse_xml("<x><y></x>", "GetInfo, HTTP 200")
    assert caught.value.detail == "GetInfo, HTTP 200, 10 B, line 1"


def test_tr064_hosts_one_by_one():
    data, calls = _with_router(_tr064, host_list=False)
    assert data["hosts"] == NAMED and ("tr064", "GetGenericHostEntry") in calls
