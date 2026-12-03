"""Fetch a signed rule bundle. Runs only when the option rules_update is on, at most once a day."""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import aiohttp

from . import bundle
from .const import RULES_UPDATE_URL, VERSION

_LOGGER = logging.getLogger(__name__)
_MAX_ARCHIVE_BYTES = 4_000_000
_INTERVAL = timedelta(hours=24)
USER_AGENT = f"Habitron-Security-Check/{VERSION}"


def _state_path(data_dir: Path) -> Path:
    return data_dir / "rules" / "state.json"


def read_state(data_dir: Path) -> dict[str, Any]:
    """Last attempt: {"checked": iso time, "result": key, "version": installed or offered version}."""
    try:
        state = json.loads(_state_path(data_dir).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return state if isinstance(state, dict) else {}


def _write_state(data_dir: Path, now: datetime, result: str, version: str | None) -> dict[str, Any]:
    state = {"checked": now.isoformat(timespec="seconds"), "result": result, "version": version}
    path = _state_path(data_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state), encoding="utf-8")
    return state


def due(data_dir: Path, now: datetime) -> bool:
    try:
        last = datetime.fromisoformat(read_state(data_dir)["checked"])
    except (KeyError, ValueError, TypeError):
        return True
    return now - last >= _INTERVAL


async def _download(url: str) -> bytes:
    timeout = aiohttp.ClientTimeout(total=30)
    async with aiohttp.ClientSession(timeout=timeout, headers={"User-Agent": USER_AGENT}) as session:
        async with session.get(url, allow_redirects=True, max_redirects=5) as resp:
            if resp.status != 200:
                raise bundle.BundleError("download_failed", f"HTTP {resp.status}")
            data = await resp.content.read(_MAX_ARCHIVE_BYTES + 1)
            while len(data) <= _MAX_ARCHIVE_BYTES:
                chunk = await resp.content.read(_MAX_ARCHIVE_BYTES + 1 - len(data))
                if not chunk:
                    return data
                data += chunk
    raise bundle.BundleError("download_failed", "archive too large")


async def check(
    data_dir: Path,
    active: dict[str, Any],
    *,
    now: datetime,
    url: str = RULES_UPDATE_URL,
    key_pem: bytes | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Try one update. Returns the state; on any failure the active bundle stays in use.

    Result keys: installed, not_newer, not_due, no_key, download_failed, bad_archive, bad_signature,
    bad_manifest, bad_hash, needs_newer_app, bad_content, bad_version.
    """
    if not force and not due(data_dir, now):
        return {**read_state(data_dir), "result": "not_due"}
    key_pem = key_pem or bundle.public_key()
    if not key_pem:
        return await asyncio.to_thread(_write_state, data_dir, now, "no_key", None)
    version: str | None = None
    try:
        archive = await _download(url)
        files = bundle.read_archive(archive)
        docs = bundle.verify(files, key_pem=key_pem, current=active["version"], reference=bundle.load_image())
        version = docs[bundle.MANIFEST]["version"]
        await asyncio.to_thread(bundle.install, files, version, data_dir)
        result = "installed"
    except bundle.BundleError as err:
        if err.reason != "not_newer":
            _LOGGER.warning("rule update refused: %s", err)
        result = err.reason
    except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as err:
        _LOGGER.warning("rule update failed: %s", type(err).__name__)
        result = "download_failed"
    return await asyncio.to_thread(_write_state, data_dir, now, result, version)
