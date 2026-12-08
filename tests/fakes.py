"""Local stand-ins for Supervisor, LAN services and a router. All values are invented."""

from __future__ import annotations

import asyncio
import copy
import hashlib
import html
import re
from typing import Any

from aiohttp import web
from aiohttp.test_utils import TestServer

TOKEN = "supervisor-test-token"
CALLS = web.AppKey("calls", list)
POSTS = web.AppKey("posts", list)  # what the fix mode wrote to the stand-in Supervisor
DETAILS = web.AppKey("details", dict)
CORE = web.AppKey("core", dict)

# Option values that must never reach facts or reports.
ADDON_SECRETS = {
    "samba_password": "SAMBA-PASS-never-in-report",
    "ssh_password": "SSH-PASS-never-in-report",
    "ssh_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINEVERINREPORTKEYMATERIAL0000000000000000 me@pc",
    "mqtt_password": "MQTT-PASS-never-in-report",
    "share_name": "nas-of-family-example",
}
ROUTER_USER = "checker"
ROUTER_PASSWORD = "ROUTER-PASS-never-in-report"


def _addon(slug: str, name: str, **extra: Any) -> dict[str, Any]:
    base = {
        "slug": slug, "name": name, "version": "1.0.0", "version_latest": "1.0.0", "update_available": False,
        "state": "started", "auto_update": False, "rating": 6, "protected": True, "host_network": False,
        "full_access": False, "docker_api": False, "apparmor": "default", "privileged": [], "hassio_role": "default",
        "ingress": False, "ingress_port": None, "network": None, "options": {},
    }
    base.update(extra)
    return base


def supervisor_data() -> dict[str, Any]:
    """A weak installation: Samba default config, SSH with password, pending updates."""
    addons = [
        _addon(
            "core_samba", "Samba share", network={"139/tcp": 139, "445/tcp": 445}, host_network=True,
            options={
                "username": "homeassistant", "password": ADDON_SECRETS["samba_password"],
                "allow_hosts": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fe80::/10"],
                "enabled_shares": ["addons", "backup", "config", "share"], "compatibility_mode": False,
            },
        ),
        _addon(
            "core_ssh", "Terminal & SSH", network={"22/tcp": 22}, rating=8,
            options={"authorized_keys": [ADDON_SECRETS["ssh_key"]], "password": ADDON_SECRETS["ssh_password"],
                     "server": {"tcp_forwarding": True}},
        ),
        _addon(
            "core_mosquitto", "Mosquitto broker", network={"1883/tcp": 1883, "8883/tcp": None},
            options={"logins": [{"username": "dev", "password": ADDON_SECRETS["mqtt_password"]}], "require_certificate": False},
        ),
        _addon("local_hub", "Smart Hub", host_network=True, ingress=True, ingress_port=8099, rating=5,
               update_available=True, version_latest="1.1.0"),
        _addon("abc_tool", "Bastel-Tool", rating=2, protected=False, full_access=True, state="started"),
        _addon("local_security_check", "Habitron Security Check", host_network=True, ingress=True,
               ingress_port=62001, hassio_role="manager", rating=5),
    ]
    return {
        "/core/info": {"version": "2026.9.2", "version_latest": "2026.12.0", "update_available": True, "ssl": False, "port": 8123},
        "/os/info": {"version": "17.1", "version_latest": "17.2", "update_available": True, "board": "rpi5-64"},
        "/supervisor/info": {"version": "2026.11.2", "update_available": False, "channel": "beta", "supported": True,
                             "healthy": True, "auto_update": True},
        "/resolution/info": {"unsupported": [], "unhealthy": [], "issues": [{"type": "x"}], "suggestions": []},
        "/addons": {"addons": [{k: a[k] for k in ("slug", "name", "version", "version_latest", "update_available", "state")} for a in addons]},
        "/mounts": {"default_backup_mount": ADDON_SECRETS["share_name"],
                    "mounts": [{"name": ADDON_SECRETS["share_name"], "type": "cifs", "usage": "backup", "server": "192.168.1.20",
                                "share": "backup", "version": "1.0", "read_only": False, "state": "active"}]},
        "/network/info": {"interfaces": [
            {"interface": "wlan0", "type": "wireless", "primary": False, "connected": False, "ipv4": {"address": [], "gateway": None}},
            {"interface": "end0", "type": "ethernet", "primary": True, "connected": True,
             "ipv4": {"address": ["192.168.1.10/24"], "gateway": "192.168.1.1"}},
        ]},
        "/addons/self/info": {"slug": "local_security_check", "ingress_port": 62001},
        "addon_info": {a["slug"]: a for a in addons},
    }


def supervisor_app(data: dict[str, Any] | None = None) -> web.Application:
    data = copy.deepcopy(data) if data is not None else supervisor_data()
    details = data.pop("addon_info", {})

    def reply(payload: Any) -> web.Response:
        if payload is None:
            return web.json_response({"result": "error", "message": "not found"}, status=404)
        return web.json_response({"result": "ok", "data": payload})

    async def handler(request: web.Request) -> web.Response:
        if request.headers.get("Authorization") != f"Bearer {TOKEN}":
            return web.json_response({"result": "error"}, status=401)
        path = request.path
        match = re.fullmatch(r"/addons/([a-z0-9_]+)/info", path)
        if match and match.group(1) != "self":
            return reply(details.get(match.group(1)))
        return reply(data.get(path))

    async def write(request: web.Request) -> web.Response:
        if request.headers.get("Authorization") != f"Bearer {TOKEN}":
            return web.json_response({"result": "error"}, status=401)
        match = re.fullmatch(r"/addons/([a-z0-9_]+)/(options|restart)", request.path)
        if not match or match.group(1) not in details:
            return web.json_response({"result": "error", "message": "not found"}, status=404)
        slug, action = match.groups()
        body = await request.json() if request.can_read_body else {}
        if action == "options":
            if not isinstance(body.get("options"), dict):
                return web.json_response({"result": "error", "message": "bad options"}, status=400)
            details[slug]["options"] = body["options"]
        request.app[POSTS].append((slug, action))
        return web.json_response({"result": "ok", "data": {}})

    app = web.Application()
    app[POSTS] = []
    app[DETAILS] = details
    app.router.add_get("/{tail:.*}", handler)
    app.router.add_post("/{tail:.*}", write)
    return app


async def serve(app: web.Application, host: str = "127.0.0.1") -> TestServer:
    server = TestServer(app, host=host)
    await server.start_server()
    return server


def page_app(kind: str) -> web.Application:
    """open | login | basic | forbidden | shell | shelly | slow_login | redirect_out"""
    shell = '<html><head><title>Player: {{ name }}</title><script src="app.js"></script></head><body><div id="app"></div></body></html>'

    async def handler(request: web.Request) -> web.Response:
        if kind == "open":
            return web.Response(text="<html><head><title>Heizung Steuerung</title></head><body>Kessel 61 Grad, Pumpe an</body></html>",
                                content_type="text/html")
        if kind == "login":
            return web.Response(text='<html><title>NAS</title><form><input type="password" name="p"></form></html>', content_type="text/html")
        if kind == "basic":
            return web.Response(status=401, headers={"WWW-Authenticate": 'Basic realm="x"'})
        if kind == "forbidden":
            return web.Response(status=403)
        if kind == "shell":  # single-page app: nothing visible until the script ran
            return web.Response(text=shell, content_type="text/html")
        if kind == "shelly":  # same kind of shell, but this server answers 401 once a password is set
            return web.Response(text=shell, content_type="text/html", headers={"Server": "ShellyHTTP/1.0.0"})
        if kind == "slow_login":  # the login form arrives in a later chunk
            resp = web.StreamResponse(headers={"Content-Type": "text/html"})
            await resp.prepare(request)
            await resp.write(b"<html><head><script src='a.js'></script></head><body>" + b" " * 2000)
            await asyncio.sleep(0.2)
            await resp.write(b'<form><input type="password" name="p"></form></body></html>')
            await resp.write_eof()
            return resp
        raise web.HTTPFound("http://192.0.2.1/elsewhere")

    app = web.Application()
    app.router.add_get("/{tail:.*}", handler)
    return app


class RawServer:
    """TCP listener that records what clients send; optional fixed reply or greeting."""

    def __init__(self, *, reply: bytes = b"", greeting: bytes = b"", host: str = "127.0.0.1") -> None:
        self.host = host
        self.received = b""
        self.connections = 0
        self._reply, self._greeting = reply, greeting
        self._server: asyncio.AbstractServer | None = None
        self.port = 0

    async def start(self) -> RawServer:
        self._server = await asyncio.start_server(self._handle, self.host, 0)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connections += 1
        try:
            if self._greeting:
                writer.write(self._greeting)
                await writer.drain()
            data = await asyncio.wait_for(reader.read(256), 2)
            self.received += data
            if data and self._reply:
                writer.write(self._reply)
                await writer.drain()
        except (asyncio.TimeoutError, OSError):
            pass
        finally:
            writer.close()

    async def close(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()


MQTT_ACCEPT = b"\x20\x02\x00\x00"
MQTT_REFUSE = b"\x20\x02\x00\x05"

MAPPINGS = [
    {"NewRemoteHost": "", "NewExternalPort": "8123", "NewProtocol": "TCP", "NewInternalPort": "8123",
     "NewInternalClient": "192.168.1.10", "NewEnabled": "1", "NewPortMappingDescription": "Home Assistant", "NewLeaseDuration": "0"},
    {"NewRemoteHost": "", "NewExternalPort": "5001", "NewProtocol": "TCP", "NewInternalPort": "5001",
     "NewInternalClient": "192.168.1.20", "NewEnabled": "1", "NewPortMappingDescription": "NAS", "NewLeaseDuration": "0"},
    {"NewRemoteHost": "", "NewExternalPort": "51820", "NewProtocol": "UDP", "NewInternalPort": "51820",
     "NewInternalClient": "192.168.1.40", "NewEnabled": "0", "NewPortMappingDescription": "alt", "NewLeaseDuration": "0"},
]


ROUTER_SID = "SID-never-in-report"
HOSTS = [  # address, name, active
    ("192.168.1.10", "homeassistant", "1"),
    ("192.168.1.20", "nas-keller", "1"),
    ("192.168.1.20", "altes-nas", "0"),  # stale entry on the same address
    ("192.168.1.77", "PC-192-168-1-77", "1"),  # made up by the box
    ("", "ohne-adresse", "0"),
    ("127.0.0.2", "kamera-flur", "1"),
]


def _description(ns: str, services: list[tuple[str, str]], model: str) -> str:
    items = "".join(
        f"<service><serviceType>{stype}</serviceType><serviceId>x</serviceId><controlURL>{control}</controlURL>"
        f"<eventSubURL>{control}</eventSubURL><SCPDURL>/x.xml</SCPDURL></service>"
        for stype, control in services
    )
    return (
        f'<?xml version="1.0"?><root xmlns="{ns}"><device><deviceType>x</deviceType><modelName>{model}</modelName>'
        f"<serviceList>{items}</serviceList></device></root>"
    )


def _soap(action: str, service: str, fields: dict[str, str]) -> web.Response:
    body = "".join(f"<{k}>{v}</{k}>" for k, v in fields.items())
    text = (
        '<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>'
        f'<u:{action}Response xmlns:u="{service}">{body}</u:{action}Response></s:Body></s:Envelope>'
    )
    return web.Response(text=text, content_type="text/xml")


def _fault(code: int) -> web.Response:
    text = (
        '<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault>'
        "<faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail>"
        f'<UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>{code}</errorCode>'
        "<errorDescription>x</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>"
    )
    return web.Response(status=500, text=text, content_type="text/xml")


@web.middleware
async def _in_pieces(request: web.Request, handler: Any) -> web.StreamResponse:
    """Sends the body in two parts with a pause, the way a real device does over the network."""
    reply = await handler(request)
    body = reply.body
    if not isinstance(body, bytes) or len(body) < 2:
        return reply
    out = web.StreamResponse(status=reply.status, headers={k: v for k, v in reply.headers.items() if k != "Content-Length"})
    await out.prepare(request)
    await out.write(body[: len(body) // 2])
    await asyncio.sleep(0.05)
    await out.write(body[len(body) // 2 :])
    await out.write_eof()
    return out


def router_app(
    mappings: list[dict[str, str]] | None = None, *, user_list: bool = True, pieces: bool = False, broken: str = "",
    host_list: bool = True,
) -> web.Application:
    """UPnP IGD without login and TR-064 with digest login on one port.

    pieces: every answer arrives in two parts. broken: "html" answers the port mapping query with an error page,
    "amp" puts a bare ampersand into a mapping description. host_list: False for a box that names its devices one by one.
    """
    mappings = MAPPINGS if mappings is None else mappings
    igd_type = "urn:schemas-upnp-org:service:WANIPConnection:1"
    tr_wan = "urn:dslforum-org:service:WANPPPConnection:1"
    tr_info = "urn:dslforum-org:service:DeviceInfo:1"
    tr_users = "urn:dslforum-org:service:LANConfigSecurity:1"
    tr_hosts = "urn:dslforum-org:service:Hosts:1"
    nonce, realm = "F00DCAFE", "HTTPS Access"
    app = web.Application(middlewares=[_in_pieces] if pieces else [])
    app[CALLS] = []

    def md5(text: str) -> str:
        return hashlib.md5(text.encode()).hexdigest()

    def authorized(request: web.Request) -> bool:
        header = request.headers.get("Authorization", "")
        fields = dict(re.findall(r'(\w+)="?([^",]+)"?', header))
        if not header.startswith("Digest ") or fields.get("username") != ROUTER_USER:
            return False
        ha1 = md5(f"{ROUTER_USER}:{realm}:{ROUTER_PASSWORD}")
        ha2 = md5(f"POST:{request.path}")
        expected = md5(f"{ha1}:{nonce}:{fields.get('nc')}:{fields.get('cnonce')}:auth:{ha2}")
        return fields.get("response") == expected and fields.get("uri") == request.path

    def challenge() -> web.Response:
        return web.Response(status=401, headers={"WWW-Authenticate": f'Digest realm="{realm}", nonce="{nonce}", algorithm=MD5, qop="auth"'})

    async def mapping_entry(request: web.Request, service: str) -> web.Response:
        body = await request.text()
        index = int(re.search(r"<NewPortMappingIndex>(\d+)</NewPortMappingIndex>", body).group(1))
        if index >= len(mappings):
            return _fault(713)
        return _soap("GetGenericPortMappingEntry", service, mappings[index])

    async def igd_desc(request: web.Request) -> web.Response:
        return web.Response(text=_description("urn:schemas-upnp-org:device-1-0", [(igd_type, "/igdupnp/control/WANIPConn1")], "TestBox 7590"),
                            content_type="text/xml")

    async def igd_control(request: web.Request) -> web.Response:
        app[CALLS].append(("igd", request.headers.get("SOAPACTION")))
        return await mapping_entry(request, igd_type)

    async def tr_desc(request: web.Request) -> web.Response:
        return web.Response(
            text=_description("urn:dslforum-org:device-1-0",
                              [(tr_info, "/upnp/control/deviceinfo"), (tr_wan, "/upnp/control/wanpppconn1"),
                               (tr_hosts, "/upnp/control/hosts"),
                               *([(tr_users, "/upnp/control/lanconfigsecurity")] if user_list else [])], "TestBox 7590"),
            content_type="text/xml",
        )

    async def tr_info_control(request: web.Request) -> web.Response:
        action = request.headers.get("SOAPACTION", "").strip('"').rsplit("#", 1)[-1]
        app[CALLS].append(("tr064", action))
        if action == "GetSecurityPort":
            return _soap(action, tr_info, {"NewSecurityPort": "1"})  # nothing listens there: fallback to HTTP
        if not authorized(request):
            return challenge()
        return _soap(action, tr_info, {"NewModelName": "TestBox 7590", "NewSoftwareVersion": "154.08.03", "NewSerialNumber": "SERIAL-never-in-report"})

    async def tr_users_control(request: web.Request) -> web.Response:
        app[CALLS].append(("tr064", "X_AVM-DE_GetUserList"))  # answers without login, like the real box
        users = f'<List><Username last_user="0">gast</Username><Username last_user="1">{ROUTER_USER}</Username></List>'
        return _soap("X_AVM-DE_GetUserList", tr_users, {"NewX_AVM-DE_UserList": html.escape(users)})

    async def tr_hosts_control(request: web.Request) -> web.Response:
        action = request.headers.get("SOAPACTION", "").strip('"').rsplit("#", 1)[-1]
        app[CALLS].append(("tr064", action))
        if not authorized(request):
            return challenge()
        if action == "X_AVM-DE_GetHostListPath":
            return _soap(action, tr_hosts, {"NewX_AVM-DE_HostListPath": f"/devicehostlist.lua?sid={ROUTER_SID}"}) if host_list else _fault(401)
        if action == "GetHostNumberOfEntries":
            return _soap(action, tr_hosts, {"NewHostNumberOfEntries": str(len(HOSTS))})
        index = int(re.search(r"<NewIndex>(\d+)</NewIndex>", await request.text()).group(1))
        address, name, active = HOSTS[index]
        return _soap(action, tr_hosts, {"NewMACAddress": "AA:BB:CC:00:00:01", "NewIPAddress": address, "NewActive": active, "NewHostName": name})

    async def tr_host_list(request: web.Request) -> web.Response:
        if request.query.get("sid") != ROUTER_SID:
            return web.Response(status=403)
        items = "".join(
            f"<Item><Index>{n}</Index><IPAddress>{address}</IPAddress><MACAddress>AA:BB:CC:00:00:01</MACAddress><Active>{active}</Active>"
            f"<HostName>{name}</HostName><X_AVM-DE_URLParameters>token=TOKEN-never-in-report</X_AVM-DE_URLParameters></Item>"
            for n, (address, name, active) in enumerate(HOSTS, 1)
        )
        return web.Response(text=f"<List>{items}</List>", content_type="text/xml")

    async def tr_wan_control(request: web.Request) -> web.Response:
        app[CALLS].append(("tr064", "GetGenericPortMappingEntry"))
        if not authorized(request):
            return challenge()
        if broken == "html":
            return web.Response(status=500, text="<HTML><HEAD><TITLE>500 Internal Server Error</TITLE></HEAD><BODY><br>secret-page</BODY></HTML>", content_type="text/html")
        reply = await mapping_entry(request, tr_wan)
        if broken == "amp" and reply.status == 200:
            return web.Response(text=reply.text.replace("</NewPortMappingDescription>", " A & B</NewPortMappingDescription>"), content_type="text/xml")
        return reply

    app.router.add_get("/igddesc.xml", igd_desc)
    app.router.add_post("/igdupnp/control/WANIPConn1", igd_control)
    app.router.add_get("/tr64desc.xml", tr_desc)
    app.router.add_post("/upnp/control/deviceinfo", tr_info_control)
    app.router.add_post("/upnp/control/wanpppconn1", tr_wan_control)
    app.router.add_post("/upnp/control/lanconfigsecurity", tr_users_control)
    app.router.add_post("/upnp/control/hosts", tr_hosts_control)
    app.router.add_get("/devicehostlist.lua", tr_host_list)
    return app


# ---------------------------------------------------------------- Home Assistant WebSocket API

BACKUP_KEY = "BACKUP-KEY-never-in-log"
AGENT_SERIAL = "2060QWRRQ7FS9"


def core_state() -> dict[str, Any]:
    """Live state of a stand-in Home Assistant: HTTP settings, backup configuration and accounts."""
    http = {
        "server_port": 8123, "cors_allowed_origins": ["https://cast.home-assistant.io"], "login_attempts_threshold": -1,
        "ip_ban_enabled": True, "ssl_profile": "intermediate_v6", "use_x_frame_options": True, "ssl_peer_certificate_remote": False,
        "created_at": "2026-08-01T00:00:00+00:00", "error": None, "error_message": None,
    }
    return {
        "http_supported": True,
        "http": {"stable": http, "pending": None, "revert_at": None, "active_config_type": "stable", "default": dict(http)},
        "backup": {
            "agents": {f"synology_dsm.{AGENT_SERIAL}": {"protected": False, "retention": None}},
            "create_backup": {"agent_ids": ["hassio.local", "cloud.cloud", f"synology_dsm.{AGENT_SERIAL}"], "password": BACKUP_KEY},
        },
        "users": [
            {"id": "aaaa0001", "name": "Anna Beispiel", "is_owner": True, "is_active": True, "system_generated": False, "group_ids": ["system-admin"]},
            {"id": "aaaa0002", "name": "Tom", "is_owner": False, "is_active": True, "system_generated": False, "group_ids": ["system-admin"]},
            {"id": "aaaa0003", "name": "gast", "is_owner": False, "is_active": True, "system_generated": False, "group_ids": ["system-users"]},
            {"id": "aaaa0004", "name": "Service Admin", "is_owner": False, "is_active": True, "system_generated": False, "group_ids": ["system-admin"]},
            {"id": "ffff0001", "name": "Supervisor", "is_owner": False, "is_active": True, "system_generated": True, "group_ids": ["system-admin"]},
        ],
        "calls": [],
    }


def _core_command(state: dict[str, Any], msg: dict[str, Any]) -> tuple[bool, Any]:
    kind = msg.get("type")
    http = state["http"]
    if kind in ("http/config", "http/config/configure", "http/config/promote") and not state["http_supported"]:
        return False, "unknown_command"
    if kind == "http/config":
        return True, http
    if kind == "http/config/configure":
        http["pending"] = {**msg["config"], "created_at": "2026-12-02T10:00:00+00:00", "error": None, "error_message": None}
        return True, {"restart": True}
    if kind == "http/config/promote":
        if http["pending"] is None or http["pending"]["error"] is not None:
            return False, "not_allowed"
        http["stable"], http["pending"], http["active_config_type"] = http["pending"], None, "stable"
        return True, None
    if kind == "backup/config/info":
        return True, {"config": state["backup"]}
    if kind == "backup/config/update":
        for agent, change in msg.get("agents", {}).items():
            state["backup"]["agents"].setdefault(agent, {"protected": True, "retention": None}).update(change)
        return True, None
    if kind == "config/auth/list":
        return True, state["users"]
    if kind == "config/auth/update":
        user = next((u for u in state["users"] if u["id"] == msg.get("user_id")), None)
        if user is None:
            return False, "not_found"
        if user["system_generated"]:
            return False, "cannot_modify_system_generated"
        if user["is_owner"] and msg.get("is_active") is False:
            return False, "cannot_deactivate_owner"
        for key in ("group_ids", "is_active", "local_only"):
            if key in msg:
                user[key] = msg[key]
        return True, {"user": user}
    return False, "unknown_command"


def core_app(state: dict[str, Any]) -> web.Application:
    """WebSocket endpoint that speaks the handshake of the Supervisor proxy and a few commands."""

    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        await ws.send_json({"type": "auth_required", "ha_version": "2026.11.3"})
        hello = await ws.receive_json()
        if hello.get("access_token") != TOKEN:
            await ws.send_json({"type": "auth_invalid", "message": "Invalid access"})
            await ws.close()
            return ws
        await ws.send_json({"type": "auth_ok", "ha_version": "2026.11.3"})
        async for raw in ws:
            msg = raw.json()
            if msg.get("type") not in ("http/config", "backup/config/info", "config/auth/list"):
                state["calls"].append(msg)
            ok, result = _core_command(state, msg)
            if ok:
                await ws.send_json({"id": msg["id"], "type": "result", "success": True, "result": result})
            else:
                await ws.send_json(
                    {"id": msg["id"], "type": "result", "success": False, "error": {"code": result, "message": f"refused {msg}"}}
                )
        return ws

    app = web.Application()
    app[CORE] = state
    app.router.add_get("/core/websocket", handler)
    return app
