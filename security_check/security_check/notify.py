"""Messages of the watcher to Home Assistant: one notification and one event per finding. Nothing leaves the house."""

from __future__ import annotations

import asyncio
import os
from typing import Any

import aiohttp

CORE_API_URL = "http://supervisor/core/api"
NOTIFICATION_ID = "habitron_security_check_watch"
EVENT_TYPE = "habitron_security_check_alert"
_TIMEOUT = aiohttp.ClientTimeout(total=15)


class NotifyError(Exception):
    """Home Assistant did not take a message. Only the status or the kind of error is kept."""


class CoreNotifier:
    """REST API of Home Assistant through the Supervisor proxy."""

    def __init__(self, url: str | None = None, token: str | None = None) -> None:
        self.url = (url or os.environ.get("CORE_API_URL") or CORE_API_URL).rstrip("/")
        self._token = token if token is not None else os.environ.get("SUPERVISOR_TOKEN", "")
        self._session: aiohttp.ClientSession | None = None

    async def __aenter__(self) -> CoreNotifier:
        self._session = aiohttp.ClientSession(timeout=_TIMEOUT, headers={"Authorization": f"Bearer {self._token}"})
        return self

    async def __aexit__(self, *exc: object) -> None:
        if self._session is not None:
            await self._session.close()
            self._session = None

    async def _post(self, path: str, payload: dict[str, Any]) -> None:
        assert self._session is not None
        try:
            async with self._session.post(self.url + path, json=payload) as resp:
                status = resp.status
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as err:
            raise NotifyError(type(err).__name__) from None
        if status not in (200, 201):
            raise NotifyError(str(status))

    async def notification(self, title: str, message: str) -> None:
        """Show the notification, or replace the one shown before."""
        await self._post(
            "/services/persistent_notification/create",
            {"notification_id": NOTIFICATION_ID, "title": title, "message": message},
        )

    async def dismiss(self) -> None:
        await self._post("/services/persistent_notification/dismiss", {"notification_id": NOTIFICATION_ID})

    async def event(self, data: dict[str, Any]) -> None:
        await self._post(f"/events/{EVENT_TYPE}", data)
