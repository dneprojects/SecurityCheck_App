"""Supervisor API collector. Only derived values leave this module, never option values."""

from __future__ import annotations

import asyncio
import ipaddress
import os
import re
from typing import Any

import aiohttp

SUPERVISOR_URL = "http://supervisor"
_TIMEOUT = aiohttp.ClientTimeout(total=10)
_WIDE_PREFIX = 24  # allow_hosts entries wider than this cover more than one home subnet


class SupervisorClient:
    """Small read-only client. Every call returns the 'data' part or None."""

    def __init__(self, base_url: str | None = None, token: str | None = None) -> None:
        self.base_url = (base_url or os.environ.get("SUPERVISOR_URL") or SUPERVISOR_URL).rstrip("/")
        self._token = token if token is not None else os.environ.get("SUPERVISOR_TOKEN", "")
        self.status: dict[str, str] = {}
        self._session: aiohttp.ClientSession | None = None

    @property
    def available(self) -> bool:
        return bool(self._token)

    async def __aenter__(self) -> SupervisorClient:
        self._session = aiohttp.ClientSession(
            timeout=_TIMEOUT, headers={"Authorization": f"Bearer {self._token}"}
        )
        return self

    async def __aexit__(self, *exc: object) -> None:
        if self._session:
            await self._session.close()
            self._session = None

    async def get(self, path: str, *, record: str | None = None) -> Any:
        assert self._session is not None
        key = record or path
        try:
            async with self._session.get(self.base_url + path) as resp:
                if resp.status != 200:
                    self.status[key] = "error"
                    return None
                doc = await resp.json(content_type=None)
        except (aiohttp.ClientError, asyncio.TimeoutError, ValueError):
            self.status[key] = "error"
            return None
        if not isinstance(doc, dict) or doc.get("result") != "ok":
            self.status[key] = "error"
            return None
        if self.status.get(key) != "error":
            self.status[key] = "ok"
        return doc.get("data")


def _text(value: Any, limit: int = 80) -> str:
    return str(value)[:limit] if value is not None else ""


def _releases_behind(version: str | None, latest: str | None) -> int | None:
    """Monthly releases between two core versions like 2026.11.3."""
    found = [re.match(r"(\d{4})\.(\d{1,2})", v or "") for v in (version, latest)]
    if not all(found):
        return None
    (y1, m1), (y2, m2) = ((int(m.group(1)), int(m.group(2))) for m in found)
    return max(0, (y2 - y1) * 12 + (m2 - m1))


def _wide_networks(allow_hosts: Any) -> tuple[int, int]:
    """Count allow_hosts entries and those wider than one /24."""
    total = wide = 0
    for entry in allow_hosts if isinstance(allow_hosts, list) else []:
        total += 1
        try:
            net = ipaddress.ip_network(str(entry), strict=False)
        except ValueError:
            continue
        if net.version == 4 and net.prefixlen < _WIDE_PREFIX:
            wide += 1
        elif net.version == 6 and net.prefixlen < 64:
            wide += 1
    return total, wide


def summarize_options(kind: str | None, options: Any) -> dict[str, Any] | None:
    """Reduce add-on options to flags and counts. Values are never copied."""
    if kind is None or not isinstance(options, dict):
        return None
    if kind == "ssh":
        server = options.get("server") if isinstance(options.get("server"), dict) else {}
        return {
            "password_set": bool(options.get("password")),
            "keys": len(options.get("authorized_keys") or []),
            "tcp_forwarding": bool(server.get("tcp_forwarding")),
        }
    if kind == "ssh_community":
        ssh = options.get("ssh") if isinstance(options.get("ssh"), dict) else {}
        return {
            "password_set": bool(ssh.get("password")),
            "keys": len(ssh.get("authorized_keys") or []),
            "tcp_forwarding": bool(ssh.get("allow_tcp_forwarding") or ssh.get("allow_remote_port_forwarding")),
        }
    if kind == "samba":
        total, wide = _wide_networks(options.get("allow_hosts"))
        shares = options.get("enabled_shares")
        return {
            "password_set": bool(options.get("password")),
            "allow_hosts": total,
            "allow_hosts_wide": wide,
            "shares": sorted(_text(s, 20) for s in shares) if isinstance(shares, list) else None,
            "compatibility_mode": bool(options.get("compatibility_mode")),
        }
    if kind == "mosquitto":
        return {
            "logins": len(options.get("logins") or []),
            "require_certificate": bool(options.get("require_certificate")),
        }
    return None


def _ports(network: Any) -> list[dict[str, Any]]:
    """'8099/tcp': 8099 -> container/host port pairs; disabled ports have host None."""
    result = []
    for key, host_port in (network.items() if isinstance(network, dict) else []):
        port, _, proto = str(key).partition("/")
        if not port.isdigit():
            continue
        result.append(
            {
                "container": int(port),
                "proto": proto or "tcp",
                "host": int(host_port) if isinstance(host_port, int) and host_port > 0 else None,
            }
        )
    return sorted(result, key=lambda p: (p["container"], p["proto"]))


def _addon(info: dict[str, Any], kinds: dict[str, str], own_slug: str | None) -> dict[str, Any]:
    slug = _text(info.get("slug"))
    kind = kinds.get(slug)
    rating = info.get("rating")
    ingress_port = info.get("ingress_port")
    return {
        "slug": slug,
        "name": _text(info.get("name")),
        "kind": kind,
        "is_self": slug == own_slug,
        "version": _text(info.get("version"), 40),
        "version_latest": _text(info.get("version_latest"), 40),
        "update_available": bool(info.get("update_available")),
        "auto_update": bool(info.get("auto_update")),
        "state": _text(info.get("state"), 20),
        "rating": int(rating) if isinstance(rating, (int, float)) else None,
        "protected": bool(info.get("protected", True)),
        "host_network": bool(info.get("host_network")),
        "full_access": bool(info.get("full_access")),
        "docker_api": bool(info.get("docker_api")),
        "apparmor": _text(info.get("apparmor"), 20),
        "privileged": sorted(_text(p, 20) for p in info.get("privileged") or []),
        "hassio_role": _text(info.get("hassio_role"), 20),
        "ingress": bool(info.get("ingress")),
        "ingress_port": int(ingress_port) if isinstance(ingress_port, int) and ingress_port > 0 else None,
        "ports": _ports(info.get("network")),
        "options_summary": summarize_options(kind, info.get("options")),
    }


async def gateway(client: SupervisorClient) -> str | None:
    """Address of the router: the gateway of the primary interface."""
    network = _network(await client.get("/network/info"))
    return network["gateway"] if network else None


def _network(doc: Any) -> dict[str, Any] | None:
    """Primary IPv4 interface with its subnet and gateway."""
    interfaces = doc.get("interfaces") if isinstance(doc, dict) else None
    if not isinstance(interfaces, list):
        return None
    ranked = sorted(interfaces, key=lambda i: (not i.get("primary"), not i.get("connected")))
    for iface in ranked:
        ipv4 = iface.get("ipv4") or {}
        for raw in ipv4.get("address") or []:
            try:
                ifc = ipaddress.ip_interface(raw)
            except ValueError:
                continue
            if ifc.version != 4:
                continue
            gateway = ipv4.get("gateway")
            return {
                "interface": _text(iface.get("interface"), 20),
                "type": _text(iface.get("type"), 20),
                "address": str(ifc.ip),
                "prefix": ifc.network.prefixlen,
                "subnet": str(ifc.network),
                "gateway": str(gateway) if gateway else None,
            }
    return None


def _mounts(doc: Any) -> list[dict[str, Any]] | None:
    if not isinstance(doc, dict) or not isinstance(doc.get("mounts"), list):
        return None
    result = []
    for number, mount in enumerate(doc["mounts"], 1):
        result.append(
            {
                "name": f"mount_{number}",  # share names can identify people or devices
                "type": _text(mount.get("type"), 10),
                "usage": _text(mount.get("usage"), 10),
                "read_only": bool(mount.get("read_only")),
                "state": _text(mount.get("state"), 20),
                "smb_version": _text(mount.get("version"), 10) or None,
                "is_default_backup": bool(mount.get("name")) and mount.get("name") == doc.get("default_backup_mount"),
            }
        )
    return result


async def collect_supervisor(client: SupervisorClient, rules: dict[str, Any]) -> dict[str, Any]:
    """Facts sections 'system', 'addons', 'mounts', 'network' plus the endpoint status."""
    core, os_info, sup, resolution, addons, mounts, network, own = await asyncio.gather(
        client.get("/core/info"),
        client.get("/os/info"),
        client.get("/supervisor/info"),
        client.get("/resolution/info"),
        client.get("/addons"),
        client.get("/mounts"),
        client.get("/network/info"),
        client.get("/addons/self/info"),
    )
    own_slug = own.get("slug") if isinstance(own, dict) else None

    system = None
    if isinstance(core, dict) or isinstance(sup, dict):
        core = core if isinstance(core, dict) else {}
        sup = sup if isinstance(sup, dict) else {}
        res = resolution if isinstance(resolution, dict) else {}
        system = {
            "core": {
                "version": _text(core.get("version"), 40) or None,
                "version_latest": _text(core.get("version_latest"), 40) or None,
                "update_available": bool(core.get("update_available")),
                "releases_behind": _releases_behind(core.get("version"), core.get("version_latest")),
                "ssl": bool(core.get("ssl")),
                "port": int(core.get("port") or 8123),
            },
            "os": {
                "version": _text(os_info.get("version"), 40) or None,
                "version_latest": _text(os_info.get("version_latest"), 40) or None,
                "update_available": bool(os_info.get("update_available")),
                "board": _text(os_info.get("board"), 40) or None,
            }
            if isinstance(os_info, dict) and os_info.get("version")
            else None,
            "supervisor": {
                "version": _text(sup.get("version"), 40) or None,
                "update_available": bool(sup.get("update_available")),
                "channel": _text(sup.get("channel"), 20) or None,
                "supported": bool(sup.get("supported", True)),
                "healthy": bool(sup.get("healthy", True)),
                "auto_update": bool(sup.get("auto_update", True)),
            },
            "resolution": {
                "unsupported": sorted(_text(r, 40) for r in res.get("unsupported") or []),
                "unhealthy": sorted(_text(r, 40) for r in res.get("unhealthy") or []),
                "issues": len(res.get("issues") or []),
            }
            if isinstance(resolution, dict)
            else None,
        }

    addon_facts = None
    listed = addons.get("addons") if isinstance(addons, dict) else None
    if isinstance(listed, list):
        gate = asyncio.Semaphore(4)

        async def detail(entry: dict[str, Any]) -> dict[str, Any] | None:
            slug = str(entry.get("slug") or "")
            if not re.fullmatch(r"[a-z0-9_]+", slug):
                return None
            async with gate:
                info = await client.get(f"/addons/{slug}/info", record="/addons/<slug>/info")
            merged = {**entry, **info} if isinstance(info, dict) else dict(entry)
            return _addon(merged, rules["addon_kinds"], own_slug)

        details = await asyncio.gather(*(detail(e) for e in listed if isinstance(e, dict)))
        addon_facts = sorted((d for d in details if d), key=lambda a: a["name"].lower())

    return {
        "system": system,
        "addons": addon_facts,
        "mounts": _mounts(mounts),
        "network": _network(network),
        "supervisor_status": dict(sorted(client.status.items())),
    }


async def own_ingress_port(client: SupervisorClient) -> int | None:
    """Port the Supervisor assigned for ingress (ingress_port: 0 in config.yaml)."""
    info = await client.get("/addons/self/info")
    port = info.get("ingress_port") if isinstance(info, dict) else None
    return port if isinstance(port, int) and port > 0 else None
