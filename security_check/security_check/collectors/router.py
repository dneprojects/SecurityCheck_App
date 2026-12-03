"""Router queries: UPnP IGD (no login) and TR-064 (login, separate step).

Read-only: discovery, description download, GetGenericPortMappingEntry, GetInfo.
Credentials stay in memory for the duration of one call.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import os
import re
import socket
from typing import Any
from urllib.parse import urljoin, urlparse
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape

import aiohttp

from ..redact import redact_text
from .netscan import USER_AGENT, in_subnet

SSDP_ADDR = ("239.255.255.250", 1900)
SSDP_TARGETS = (
    "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
    "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
)
TR064_PORT = 49000
TR064_DESC = "/tr64desc.xml"
_WAN_SERVICE = re.compile(r":service:WAN(IP|PPP)Connection:\d+$")
_DEVICE_INFO = re.compile(r":service:DeviceInfo:\d+$")
_LAN_SECURITY = re.compile(r":service:LANConfigSecurity:\d+$")
_HOSTS = re.compile(r":service:Hosts:\d+$")
_AUTO_NAME = re.compile(r"^PC-\d+-\d+-\d+-\d+$")  # the box made it up from the address
_MAX_HOSTS = 128  # one request each when the box offers no list
FALLBACK_USER = "dslf-config"  # FRITZ!OS before 7.24 accepts this name together with the password of the box
_XML_LIMIT = 512 * 1024
_TIMEOUT = aiohttp.ClientTimeout(total=8)
_END_OF_LIST = {"713", "714"}  # SpecifiedArrayIndexInvalid, NoSuchEntryInArray


_BARE_AMP = re.compile(r"&(?!(?:[A-Za-z][\w.-]*|#\d+|#x[0-9A-Fa-f]+);)")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_NOT_IN_NOTE = re.compile(r"[^\w/+.;=, -]")


class RouterError(Exception):
    """Query failed. Message: short reason. detail: step and HTTP status, never content or secrets."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(reason)
        self.detail = detail


def _note(*parts: str) -> str:
    return ", ".join(_NOT_IN_NOTE.sub("", part)[:60] for part in parts if part)


async def _body(resp: aiohttp.ClientResponse) -> str:
    """Whole answer up to the size limit; a single read() may return only the first part."""
    chunks: list[bytes] = []
    size = 0
    async for chunk in resp.content.iter_chunked(64 * 1024):
        chunks.append(chunk)
        size += len(chunk)
        if size > _XML_LIMIT:
            break
    return b"".join(chunks).decode("utf-8", errors="replace")


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_xml(text: str, what: str = "") -> ET.Element:
    """Parse a small device document. A DTD is refused; bare ampersands and control characters are mended."""
    text = text.lstrip("\ufeff \t\r\n")
    if len(text) > _XML_LIMIT:
        raise RouterError("bad_xml", _note(what, "too large"))
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise RouterError("bad_xml", _note(what, "DTD"))
    try:
        return ET.fromstring(text)
    except ET.ParseError:
        pass
    try:
        return ET.fromstring(_CONTROL.sub("", _BARE_AMP.sub("&amp;", text)))
    except ET.ParseError as err:
        raise RouterError("bad_xml", _note(what, f"{len(text)} B", f"line {err.position[0]}")) from err


def find_services(description: str, base_url: str, what: str = "description") -> dict[str, Any]:
    """Model name and the control URLs of the services we use."""
    root = parse_xml(description, what)
    result: dict[str, Any] = {"model": None, "wan": [], "device_info": None, "lan_security": None, "hosts": None}
    for node in root.iter():
        name = _local(node.tag)
        if name == "modelName" and result["model"] is None and node.text:
            result["model"] = redact_text(node.text.strip()[:60])
        if name != "service":
            continue
        fields = {_local(child.tag): (child.text or "").strip() for child in node}
        service_type, control = fields.get("serviceType", ""), fields.get("controlURL", "")
        if not control:
            continue
        entry = {"type": service_type, "control": urljoin(base_url, control)}
        if _WAN_SERVICE.search(service_type):
            result["wan"].append(entry)
        elif _DEVICE_INFO.search(service_type):
            result["device_info"] = entry
        elif _LAN_SECURITY.search(service_type):
            result["lan_security"] = entry
        elif _HOSTS.search(service_type):
            result["hosts"] = entry
    return result


def _envelope(service_type: str, action: str, args: dict[str, str]) -> bytes:
    body = "".join(f"<{key}>{escape(value)}</{key}>" for key, value in args.items())
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
        's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
        f'<u:{action} xmlns:u="{service_type}">{body}</u:{action}>'
        "</s:Body></s:Envelope>"
    ).encode()


def _parse_challenge(header: str) -> dict[str, str]:
    return {key.lower(): value.strip('"') for key, value in re.findall(r'(\w+)=("[^"]*"|[^,\s]+)', header)}


def digest_header(
    challenge: str, method: str, uri: str, user: str, password: str, *, cnonce: str | None = None
) -> str:
    """RFC 2617 MD5 digest (qop=auth or none)."""
    fields = _parse_challenge(challenge)
    realm, nonce = fields.get("realm", ""), fields.get("nonce", "")
    if fields.get("algorithm", "MD5").upper() != "MD5" or not nonce:
        raise RouterError("auth_unsupported")

    def md5(text: str) -> str:
        return hashlib.md5(text.encode("utf-8")).hexdigest()  # noqa: S324 - protocol requirement

    ha1 = md5(f"{user}:{realm}:{password}")
    ha2 = md5(f"{method}:{uri}")
    parts = [f'username="{user}"', f'realm="{realm}"', f'nonce="{nonce}"', f'uri="{uri}"']
    if "algorithm" in fields:
        parts.append("algorithm=MD5")
    if "auth" in fields.get("qop", "").split(","):
        cnonce, count = cnonce or os.urandom(8).hex(), "00000001"
        response = md5(f"{ha1}:{nonce}:{count}:{cnonce}:auth:{ha2}")
        parts += ["qop=auth", f"nc={count}", f'cnonce="{cnonce}"']
    else:
        response = md5(f"{ha1}:{nonce}:{ha2}")
    parts.append(f'response="{response}"')
    if "opaque" in fields:
        parts.append(f'opaque="{fields["opaque"]}"')
    return "Digest " + ", ".join(parts)


class SoapClient:
    """SOAP calls against one device, optionally with digest login."""

    def __init__(self, session: aiohttp.ClientSession, user: str | None = None, password: str | None = None) -> None:
        self._session = session
        self._user = user
        self._password = password

    async def call(self, service: dict[str, str], action: str, args: dict[str, str] | None = None) -> dict[str, str]:
        """Returns the response arguments. Raises RouterError('upnp_<code>') on a SOAP fault."""
        url = service["control"]
        headers = {
            "Content-Type": 'text/xml; charset="utf-8"',
            "SOAPACTION": f'"{service["type"]}#{action}"',
        }
        data = _envelope(service["type"], action, args or {})
        try:
            status, text, challenge, kind = await self._post(url, headers, data)
            if status == 401 and challenge.lower().startswith("digest") and self._user is not None:
                uri = urlparse(url).path or "/"
                headers["Authorization"] = digest_header(challenge, "POST", uri, self._user, self._password or "")
                status, text, _, kind = await self._post(url, headers, data)
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as err:
            raise RouterError("unreachable", _note(action, type(err).__name__)) from err
        note = _note(action, f"HTTP {status}", kind or "no content type")
        if status in (401, 403):
            raise RouterError("auth_failed", note)
        if status == 503:
            raise RouterError("busy", note)
        try:
            root = parse_xml(text, note)
        except RouterError:
            if status >= 400:  # an error page instead of a SOAP fault
                raise RouterError(f"http_{status}", note) from None
            raise
        code = next((n.text for n in root.iter() if _local(n.tag) == "errorCode"), None)
        if code is not None or status >= 400:
            raise RouterError(f"upnp_{(code or str(status)).strip()}", note)
        for node in root.iter():
            if _local(node.tag) == f"{action}Response":
                return {_local(child.tag): (child.text or "").strip() for child in node}
        raise RouterError("bad_response", note)

    async def _post(self, url: str, headers: dict[str, str], data: bytes) -> tuple[int, str, str, str]:
        async with self._session.post(url, headers=headers, data=data, ssl=False, allow_redirects=False) as resp:
            return resp.status, await _body(resp), resp.headers.get("WWW-Authenticate", ""), resp.content_type or ""


def _mapping(fields: dict[str, str]) -> dict[str, Any]:
    def number(key: str) -> int | None:
        value = fields.get(key, "")
        return int(value) if value.isdigit() else None

    return {
        "external_port": number("NewExternalPort"),
        "protocol": fields.get("NewProtocol", "")[:5].upper(),
        "internal_client": fields.get("NewInternalClient", "")[:45],
        "internal_port": number("NewInternalPort"),
        "enabled": fields.get("NewEnabled", "1") in ("1", "true", "True"),
        "description": redact_text(fields.get("NewPortMappingDescription", "")[:40]),
        "remote_host": fields.get("NewRemoteHost", "")[:45] or None,
    }


async def list_mappings(client: SoapClient, services: list[dict[str, str]], limit: int) -> list[dict[str, Any]]:
    """Walk GetGenericPortMappingEntry on the first WAN service that answers."""
    last_error: RouterError | None = None
    for service in services:
        mappings: list[dict[str, Any]] = []
        try:
            for index in range(limit):
                try:
                    fields = await client.call(service, "GetGenericPortMappingEntry", {"NewPortMappingIndex": str(index)})
                except RouterError as err:
                    code = str(err).removeprefix("upnp_")
                    if code in _END_OF_LIST or (index > 0 and str(err).startswith("upnp_")):
                        break
                    raise
                mappings.append(_mapping(fields))
            return mappings
        except RouterError as err:
            last_error = err
    raise last_error or RouterError("no_wan_service")


async def _fetch(session: aiohttp.ClientSession, url: str) -> str:
    name = urlparse(url).path.rsplit("/", 1)[-1]
    try:
        async with session.get(url, ssl=False, allow_redirects=False) as resp:
            if resp.status != 200:
                raise RouterError("no_description", _note(name, f"HTTP {resp.status}"))
            return await _body(resp)
    except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as err:
        raise RouterError("unreachable", _note(name, type(err).__name__)) from err


def _session() -> aiohttp.ClientSession:
    return aiohttp.ClientSession(
        headers={"User-Agent": USER_AGENT}, timeout=_TIMEOUT, cookie_jar=aiohttp.DummyCookieJar()
    )


class _SsdpProtocol(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.locations: list[str] = []

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        location = parse_ssdp_location(data)
        if location and location not in self.locations:
            self.locations.append(location)


def parse_ssdp_location(data: bytes) -> str | None:
    text = data.decode("utf-8", errors="replace")
    if not text.startswith("HTTP/1.1 200"):
        return None
    match = re.search(r"^location:\s*(\S+)", text, re.IGNORECASE | re.MULTILINE)
    return match.group(1) if match else None


async def discover_igd(
    own_ip: str | None, *, wait: float = 3.0, target: tuple[str, int] = SSDP_ADDR
) -> list[str]:
    """SSDP M-SEARCH for internet gateways; returns description URLs."""
    loop = asyncio.get_running_loop()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    try:
        sock.bind((own_ip or "0.0.0.0", 0))
    except OSError:
        sock.close()
        return []
    sock.setblocking(False)
    transport, protocol = await loop.create_datagram_endpoint(_SsdpProtocol, sock=sock)
    try:
        for search in SSDP_TARGETS:
            message = (
                "M-SEARCH * HTTP/1.1\r\n"
                f"HOST: {SSDP_ADDR[0]}:{SSDP_ADDR[1]}\r\n"
                'MAN: "ssdp:discover"\r\n'
                "MX: 2\r\n"
                f"ST: {search}\r\n\r\n"
            )
            transport.sendto(message.encode("ascii"), target)
        await asyncio.sleep(wait)
    except OSError:
        pass
    finally:
        transport.close()
    return protocol.locations


def location_allowed(location: str, subnet: str | None, gateway: str | None) -> bool:
    """A description URL must point into the own subnet (or to the gateway)."""
    parsed = urlparse(location)
    host = parsed.hostname or ""
    if parsed.scheme not in ("http", "https") or not host:
        return False
    return host == gateway or bool(subnet and in_subnet(host, subnet))


async def query_igd(location: str, limit: int) -> dict[str, Any]:
    """Port mappings a router reports over UPnP without login."""
    async with _session() as session:
        services = find_services(await _fetch(session, location), location)
        if not services["wan"]:
            raise RouterError("no_wan_service")
        mappings = await list_mappings(SoapClient(session), services["wan"], limit)
    return {"model": services["model"], "mappings": mappings}


async def collect_igd(
    subnet: str | None, gateway: str | None, own_ip: str | None, limit: int, *, locations: list[str] | None = None
) -> dict[str, Any]:
    """Facts section router.igd."""
    found = locations if locations is not None else await discover_igd(own_ip)
    allowed = [loc for loc in found if location_allowed(loc, subnet, gateway)]
    result: dict[str, Any] = {"found": False, "model": None, "mappings": None, "error": None}
    for location in allowed[:4]:
        try:
            data = await query_igd(location, limit)
        except RouterError as err:
            result["error"] = str(err)
            continue
        return {"found": True, "model": data["model"], "mappings": data["mappings"], "error": None}
    result["found"] = bool(allowed)
    return result


async def default_user(session: aiohttp.ClientSession, service: dict[str, str] | None, password: str) -> str:
    """User name for a box that asks for a password only: the user it logged in last (the way AVM recommends)."""
    if not service:
        return FALLBACK_USER
    try:
        reply = await SoapClient(session, FALLBACK_USER, password).call(service, "X_AVM-DE_GetUserList")
        users = parse_xml(reply.get("NewX_AVM-DE_UserList", ""))
    except RouterError:
        return FALLBACK_USER
    for node in users.iter():
        if _local(node.tag) == "Username" and node.get("last_user") == "1" and node.text:
            return node.text.strip()[:128]
    return FALLBACK_USER


async def _host_entries(client: SoapClient, service: dict[str, str]) -> list[tuple[str, str, str]]:
    try:
        count = int((await client.call(service, "GetHostNumberOfEntries")).get("NewHostNumberOfEntries", ""))
    except (RouterError, ValueError):
        return []
    rows = []
    for index in range(min(count, _MAX_HOSTS)):
        try:
            fields = await client.call(service, "GetGenericHostEntry", {"NewIndex": str(index)})
        except RouterError:
            break
        rows.append((fields.get("NewIPAddress", ""), fields.get("NewHostName", ""), fields.get("NewActive", "")))
    return rows


async def list_hosts(session: aiohttp.ClientSession, client: SoapClient, service: dict[str, str] | None) -> list[dict[str, str]]:
    """Address and name of the devices the box knows. Empty when the box does not tell."""
    if not service:
        return []
    try:
        reply = await client.call(service, "X_AVM-DE_GetHostListPath")
        url = urljoin(service["control"], reply.get("NewX_AVM-DE_HostListPath", ""))
        if urlparse(url).netloc != urlparse(service["control"]).netloc:
            raise RouterError("bad_response")
        rows = []
        for item in parse_xml(await _fetch(session, url)).iter():
            if _local(item.tag) == "Item":
                fields = {_local(child.tag): (child.text or "") for child in item}
                rows.append((fields.get("IPAddress", ""), fields.get("HostName", ""), fields.get("Active", "")))
    except RouterError:
        rows = await _host_entries(client, service)
    names: dict[str, tuple[str, bool]] = {}
    for address, name, active in rows:
        name = redact_text(name.strip()[:60])
        try:
            address = str(ipaddress.IPv4Address(address.strip()))
        except ValueError:
            continue
        if not name or _AUTO_NAME.match(name):
            continue
        if address not in names or (active.strip() == "1" and not names[address][1]):
            names[address] = (name, active.strip() == "1")
    return [{"ip": address, "name": name} for address, (name, _) in names.items()]


async def collect_tr064(
    host: str, user: str, password: str, limit: int, *, port: int = TR064_PORT
) -> dict[str, Any]:
    """Facts section router.tr064. Raises RouterError with a reason on failure."""
    base = f"http://{host}:{port}"
    async with _session() as session:
        services = find_services(await _fetch(session, base + TR064_DESC), base)
        if not services["wan"]:
            raise RouterError("no_wan_service")
        info = services["device_info"]
        if info:
            # Prefer the TLS port the box announces; the request needs no login.
            try:
                reply = await SoapClient(session).call(info, "GetSecurityPort")
                secure = reply.get("NewSecurityPort", "")
                if secure.isdigit():
                    secure_base = f"https://{host}:{int(secure)}"
                    services = find_services(await _fetch(session, secure_base + TR064_DESC), secure_base)
                    info = services["device_info"]
            except RouterError:
                pass
        if not user.strip():
            user = await default_user(session, services["lan_security"], password)
        client = SoapClient(session, user, password)
        mappings = await list_mappings(client, services["wan"], limit)
        software = None
        if info:
            try:
                details = await client.call(info, "GetInfo")
                software = redact_text(details.get("NewSoftwareVersion", "")[:40]) or None
            except RouterError:
                software = None
        hosts = await list_hosts(session, client, services["hosts"])
    return {"model": services["model"], "software_version": software, "mappings": mappings, "hosts": hosts}
