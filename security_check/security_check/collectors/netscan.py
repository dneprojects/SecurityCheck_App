"""TCP connect scan and service probes.

Read-only by design: connect, HTTP GET, one MQTT CONNECT without credentials.
No login attempts, no payload to control ports, nothing beyond the own subnet.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

import aiohttp
from yarl import URL

from ..const import VERSION
from ..redact import mask_name, redact_text

USER_AGENT = f"Habitron-Security-Check/{VERSION}"
ARP_TABLE = Path("/proc/net/arp")
_BODY_LIMIT = 65536
_MAX_REDIRECTS = 3
_MAX_OPEN_PORTS = 200

Progress = Callable[[str, float], None]


class ScanScopeError(ValueError):
    """The requested target is outside of what this tool may scan."""


def plan_hosts(subnet: str, max_hosts: int, *, allow_loopback: bool = False) -> list[str]:
    """Hosts of the own IPv4 subnet. Public or oversized networks are refused."""
    try:
        net = ipaddress.ip_network(subnet, strict=False)
    except ValueError as err:
        raise ScanScopeError("invalid subnet") from err
    if net.version != 4:
        raise ScanScopeError("only IPv4 subnets are scanned")
    if net.is_loopback and not allow_loopback:
        raise ScanScopeError("loopback is not a home network")
    if not (net.is_private or net.is_loopback) or net.is_link_local or net.is_multicast:
        raise ScanScopeError("only private home networks are scanned")
    if net.num_addresses - 2 > max_hosts:
        raise ScanScopeError("subnet too large")
    return [str(ip) for ip in net.hosts()]


def in_subnet(host: str, subnet: str) -> bool:
    try:
        return ipaddress.ip_address(host) in ipaddress.ip_network(subnet, strict=False)
    except ValueError:
        return False


async def tcp_state(host: str, port: int, timeout: float) -> str:
    """open, closed (refused, so the host is alive) or filtered."""
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    except ConnectionRefusedError:
        return "closed"
    except (OSError, asyncio.TimeoutError):
        return "filtered"
    writer.close()
    try:
        await writer.wait_closed()
    except OSError:
        pass
    return "open"


async def scan_ports(
    host: str, ports: Iterable[int], *, timeout: float = 1.0, gate: asyncio.Semaphore | None = None
) -> dict[int, str]:
    """State per port for one host."""
    gate = gate or asyncio.Semaphore(128)

    async def one(port: int) -> tuple[int, str]:
        async with gate:
            return port, await tcp_state(host, port, timeout)

    return dict(await asyncio.gather(*(one(p) for p in ports)))


def _visible_text(body: str) -> str:
    """Text a browser shows without running scripts (title excluded)."""
    text = re.sub(r"(?s)<!--.*?-->", " ", body)
    text = re.sub(r"(?is)<(script|style|noscript|template|title)\b.*?(</\1\s*>|$)", " ", text)
    text = re.sub(r"(?s)<[^>]*>", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def classify_http(
    status: int,
    headers: Any,
    body: str,
    signatures: list[str],
    *,
    open_servers: Iterable[str] = (),
    min_text: int = 0,
) -> str:
    """none = page answers without asking for a login, unclear = cannot be told from outside."""
    if status == 401:
        return "basic" if headers.get("WWW-Authenticate") else "login"
    if status == 403:
        return "forbidden"
    if 300 <= status < 400:
        return "redirect"
    if not 200 <= status < 300:
        return "unknown"
    text = body.lower()
    if any(sig in text for sig in signatures):
        return "login"
    if len(text.strip()) < 20:
        return "unknown"
    server = str(headers.get("Server") or "").lower()
    if any(name.lower() in server for name in open_servers):
        return "none"  # these devices answer 401 once a password is set
    if "<script" in text and len(_visible_text(body)) < min_text:
        return "unclear"  # empty shell filled by script, a login may follow
    return "none"


def _title(body: str) -> str | None:
    match = re.search(r"<title[^>]*>(.*?)</title>", re.sub(r"(?s)<!--.*?-->", " ", body), re.IGNORECASE | re.DOTALL)
    if not match:
        return None
    # template placeholders are filled in the browser only
    title = re.sub(r"\s+", " ", match.group(1).split("{{")[0]).strip(" :-|")
    return redact_text(title[:60]) or None


async def _read_body(resp: aiohttp.ClientResponse) -> bytes:
    """A single read() returns one chunk only; collect up to the limit."""
    chunks: list[bytes] = []
    size = 0
    try:
        while size < _BODY_LIMIT:
            chunk = await resp.content.read(_BODY_LIMIT - size)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
    except (aiohttp.ClientError, asyncio.TimeoutError):
        pass  # judge what arrived
    return b"".join(chunks)


async def probe_http(
    session: aiohttp.ClientSession, host: str, port: int, rules: dict[str, Any], *, timeout: float = 3.0
) -> dict[str, Any] | None:
    """GET / on a port. Returns None if it does not speak HTTP."""
    schemes = ("https", "http") if port in rules["http_ports_tls"] else ("http", "https")
    for scheme in schemes:
        url = f"{scheme}://{host}:{port}/"
        try:
            for _ in range(_MAX_REDIRECTS + 1):
                async with session.get(
                    url, allow_redirects=False, ssl=False, timeout=aiohttp.ClientTimeout(total=timeout)
                ) as resp:
                    location = resp.headers.get("Location")
                    if 300 <= resp.status < 400 and location:
                        target = resp.url.join(URL(location))
                        if target.host != host:  # never follow to another machine
                            return _http_result(scheme, resp.status, "redirect", None, resp.headers)
                        url = str(target)
                        continue
                    raw = await _read_body(resp)
                    body = raw.decode(resp.charset or "utf-8", errors="replace")
                    auth = classify_http(
                        resp.status,
                        resp.headers,
                        body,
                        rules["login_signatures"],
                        open_servers=rules["open_server_signatures"],
                        min_text=rules["thresholds"]["http_min_visible_text"],
                    )
                    return _http_result(scheme, resp.status, auth, _title(body), resp.headers)
            return _http_result(scheme, 0, "redirect", None, {})
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError, ValueError, LookupError):
            continue
    return None


def _http_result(scheme: str, status: int, auth: str, title: str | None, headers: Any) -> dict[str, Any]:
    server = headers.get("Server")
    return {
        "scheme": scheme,
        "status": status,
        "auth": auth,
        "title": title,
        "server": redact_text(str(server)[:40]) if server else None,
    }


async def probe_mqtt(host: str, port: int, *, timeout: float = 3.0) -> bool | None:
    """True if the broker accepts a CONNECT without credentials."""
    client_id = b"sc-probe"
    variable = b"\x00\x04MQTT\x04\x02\x00\x0a" + len(client_id).to_bytes(2, "big") + client_id
    packet = b"\x10" + bytes([len(variable)]) + variable
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    except (OSError, asyncio.TimeoutError):
        return None
    try:
        writer.write(packet)
        await writer.drain()
        reply = await asyncio.wait_for(reader.readexactly(4), timeout)
        if reply[0] != 0x20:
            return None
        if reply[3] == 0:
            writer.write(b"\xe0\x00")  # DISCONNECT
            await writer.drain()
            return True
        return False if reply[3] in (4, 5) else None
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
        return None
    finally:
        writer.close()


async def read_banner(host: str, port: int, *, timeout: float = 1.0, listen: bool = False) -> str:
    """Passive: listen for a greeting, send nothing. listen: keep listening, for a stream that starts slowly."""
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    except (OSError, asyncio.TimeoutError):
        return "tcp"
    data = b""
    try:
        async with asyncio.timeout(timeout):
            while len(data) < 64:
                chunk = await reader.read(64)
                if not chunk:
                    break
                data += chunk
                if not listen:
                    break
    except (OSError, asyncio.TimeoutError):
        pass
    finally:
        writer.close()
    if data.count(_EBUS_SYN) >= 3:  # a live eBUS repeats its idle symbol, raw or in the adapter's framing
        return "ebus"
    if data.startswith(b"SSH-"):
        return "ssh"
    if data.startswith(b"220"):
        return "ftp"
    if data.startswith(b"RFB "):
        return "vnc"
    if data[:1] == b"\xff":
        return "telnet"
    return "tcp"


def _session() -> aiohttp.ClientSession:
    return aiohttp.ClientSession(
        headers={"User-Agent": USER_AGENT},
        cookie_jar=aiohttp.DummyCookieJar(),
        connector=aiohttp.TCPConnector(limit=32, ssl=False),
    )


def _http_allowed(port: int, rules: dict[str, Any], attributed: bool) -> bool:
    if port in rules["never_probe_ports"]:
        return False
    return attributed or port in rules["http_probe_ports"]


async def probe_port(
    session: aiohttp.ClientSession, host: str, port: int, rules: dict[str, Any], *, attributed: bool = False
) -> dict[str, Any]:
    """What answers on an open port."""
    result: dict[str, Any] = {"port": port, "kind": "tcp", "http": None, "mqtt_anonymous": None}
    if port in rules["mqtt_ports"]:
        result["kind"] = "mqtt"
        result["mqtt_anonymous"] = await probe_mqtt(host, port)
        return result
    if _http_allowed(port, rules, attributed):
        http = await probe_http(session, host, port, rules)
        if http:
            result["kind"] = http.pop("scheme")
            result["http"] = http
            return result
    stream = rules["control_ports"].get(str(port)) == "ebus"
    result["kind"] = await read_banner(host, port, timeout=1.5 if stream else 1.0, listen=stream)
    return result


def addon_ports(
    addons: list[dict[str, Any]] | None, known: list[dict[str, Any]] | None = None
) -> dict[int, dict[str, Any]]:
    """Host port -> add-on: declared ports, host-network ingress ports, known ports of host-network add-ons."""
    mapping: dict[int, dict[str, Any]] = {}
    for addon in addons or []:
        if addon["state"] != "started":
            continue
        entry = {"slug": addon["slug"], "name": addon["name"], "ingress": False}
        for port in addon["ports"]:
            if port["proto"] == "tcp" and port["host"]:
                mapping[port["host"]] = entry
        if addon["host_network"] and addon["ingress_port"]:
            mapping[addon["ingress_port"]] = {**entry, "ingress": True}
        if addon["host_network"]:  # these declare no ports, the table knows the usual ones
            for item in known or []:
                if item["match"] in addon["slug"]:
                    for port in item["ports"]:
                        mapping.setdefault(port, entry)
    return mapping


async def scan_host(
    host: str,
    rules: dict[str, Any],
    *,
    addons: list[dict[str, Any]] | None = None,
    core_port: int = 8123,
    ports: Iterable[int] | None = None,
    progress: Progress | None = None,
) -> dict[str, Any]:
    """All TCP ports of the own host, as seen from its LAN address."""
    port_list = list(ports) if ports is not None else list(range(1, 65536))
    gate = asyncio.Semaphore(256)
    states: dict[int, str] = {}
    chunk = 4096
    for start in range(0, len(port_list), chunk):
        states.update(await scan_ports(host, port_list[start : start + chunk], timeout=0.5, gate=gate))
        if progress:
            progress("host_ports", min(1.0, (start + chunk) / len(port_list)))
    open_ports = sorted(p for p, state in states.items() if state == "open")
    truncated = len(open_ports) > _MAX_OPEN_PORTS
    open_ports = open_ports[:_MAX_OPEN_PORTS]

    attributed = addon_ports(addons, rules.get("addon_host_ports"))
    known = {int(port): label for port, label in rules["host_known_ports"].items()}
    known[core_port] = "core"
    probe_limit = rules["thresholds"]["host_probe_max_ports"]
    entries = []
    async with _session() as session:
        probes = await asyncio.gather(
            *(
                probe_port(session, host, port, rules, attributed=port in attributed)
                for port in open_ports[:probe_limit]
            )
        )
    by_port = {p["port"]: p for p in probes}
    for port in open_ports:
        probe = by_port.get(port) or {"port": port, "kind": "tcp", "http": None, "mqtt_anonymous": None}
        owner = attributed.get(port)
        entries.append(
            {
                **probe,
                "label": known.get(port),
                "addon": owner["slug"] if owner else None,
                "addon_name": owner["name"] if owner else None,
                "ingress": bool(owner and owner["ingress"]),
            }
        )
    return {"target": host, "scanned": len(port_list), "truncated": truncated, "open": entries}


def read_arp(path: Path = ARP_TABLE) -> dict[str, str]:
    """Complete entries of the kernel ARP table: ip -> mac."""
    result: dict[str, str] = {}
    try:
        lines = path.read_text(encoding="ascii", errors="replace").splitlines()[1:]
    except OSError:
        return result
    for line in lines:
        parts = line.split()
        if len(parts) >= 4 and parts[2] != "0x0" and parts[3] != "00:00:00:00:00:00":
            result[parts[0]] = parts[3].lower()
    return result


async def reverse_name(ip: str) -> str | None:
    """Name of a device as the name service of the home network knows it."""
    loop = asyncio.get_running_loop()
    try:
        name, _ = await asyncio.wait_for(loop.getnameinfo((ip, 0)), 1.5)
    except (OSError, asyncio.TimeoutError):
        return None
    if not name or name == ip:
        return None
    return name.split(".")[0][:40]


_EBUS_SYN = b"\xaa"


async def scan_lan(
    subnet: str,
    rules: dict[str, Any],
    *,
    own_ip: str | None = None,
    gateway: str | None = None,
    known_macs: set[str] | None = None,
    known_hosts: set[str] | None = None,
    ha_hosts: tuple[dict[str, dict[str, list[str]]], dict[str, dict[str, list[str]]]] | None = None,
    anonymize: bool = False,
    arp_path: Path = ARP_TABLE,
    allow_loopback: bool = False,
    progress: Progress | None = None,
) -> dict[str, Any]:
    """Devices of the own subnet and what they offer. Never leaves the subnet."""
    hosts = plan_hosts(subnet, rules["thresholds"]["lan_max_hosts"], allow_loopback=allow_loopback)
    targets = [h for h in hosts if h != own_ip]
    gate = asyncio.Semaphore(128)
    sweep_ports = rules["lan_sweep_ports"]

    alive: set[str] = set()
    done = 0

    async def sweep(host: str) -> None:
        nonlocal done
        states = await scan_ports(host, sweep_ports, timeout=0.7, gate=gate)
        if any(state != "filtered" for state in states.values()):
            alive.add(host)
        done += 1
        if progress and done % 32 == 0:
            progress("lan_sweep", done / len(targets))

    await asyncio.gather(*(sweep(h) for h in targets))
    arp = {ip: mac for ip, mac in read_arp(arp_path).items() if ip in set(targets)}
    alive.update(arp)

    known_macs = {m.lower() for m in known_macs or set()}
    by_ip, by_mac = ha_hosts or ({}, {})
    known_hosts = known_hosts or set()
    records = []
    ordered = sorted(alive, key=lambda ip: tuple(int(part) for part in ip.split(".")))
    async with _session() as session:

        async def inspect(host: str) -> dict[str, Any]:
            states = await scan_ports(host, rules["lan_ports"], timeout=1.0, gate=gate)
            open_ports = sorted(p for p, state in states.items() if state == "open")
            probes = await asyncio.gather(*(probe_port(session, host, p, rules) for p in open_ports))
            mac = arp.get(host)
            name = await reverse_name(host)
            known = [info for info in (by_ip.get(host), by_mac.get(mac or "")) if info]
            return {
                "ip": host,
                "mac_oui": mac[:8] if mac else None,
                "name": mask_name(name) if (name and anonymize) else name,
                "known": bool((mac and mac in known_macs) or host in known_hosts),
                "is_gateway": host == gateway,
                "domains": sorted({d for info in known for d in info["domains"]}),
                "entities": sorted({e for info in known for e in info["entities"]}),
                "ports": list(probes),
            }

        for start in range(0, len(ordered), 16):
            records.extend(await asyncio.gather(*(inspect(h) for h in ordered[start : start + 16])))
            if progress:
                progress("lan_probe", min(1.0, (start + 16) / max(1, len(ordered))))

    return {"subnet": subnet, "scanned_hosts": len(targets), "hosts": records}
