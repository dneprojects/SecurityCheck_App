"""Write access for the fix mode: Core WebSocket API and Supervisor. Used only after a confirmed fix."""

from __future__ import annotations

import asyncio
import os
from typing import Any

import aiohttp

from ..collectors.supervisor import SupervisorClient

CORE_WS_URL = "ws://supervisor/core/websocket"
_TIMEOUT = 20


class FixError(Exception):
    """A fix cannot run or failed. key: text under fixes.errors."""

    def __init__(self, key: str, detail: str = "") -> None:
        super().__init__(key)
        self.key = key
        self.detail = detail


class CoreClient:
    """Home Assistant WebSocket API through the Supervisor proxy. The app acts as an administrator."""

    def __init__(self, url: str | None = None, token: str | None = None) -> None:
        self.url = url or os.environ.get("CORE_WS_URL") or CORE_WS_URL
        self._token = token if token is not None else os.environ.get("SUPERVISOR_TOKEN", "")
        self._session: aiohttp.ClientSession | None = None
        self._ws: aiohttp.ClientWebSocketResponse | None = None
        self._id = 0

    async def __aenter__(self) -> CoreClient:
        self._session = aiohttp.ClientSession()
        try:
            self._ws = await self._session.ws_connect(self.url, timeout=aiohttp.ClientWSTimeout(ws_close=5))
            hello = await self._ws.receive_json(timeout=_TIMEOUT)
            if hello.get("type") == "auth_required":
                await self._ws.send_json({"type": "auth", "access_token": self._token})
                hello = await self._ws.receive_json(timeout=_TIMEOUT)
            if hello.get("type") != "auth_ok":
                raise FixError("core_auth")
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError, TypeError, ValueError) as err:
            await self.__aexit__()
            raise FixError("core_unreachable", type(err).__name__) from None
        except FixError:
            await self.__aexit__()
            raise
        return self

    async def __aexit__(self, *exc: object) -> None:
        if self._ws is not None:
            await self._ws.close()
            self._ws = None
        if self._session is not None:
            await self._session.close()
            self._session = None

    async def call(self, command: str, **payload: Any) -> Any:
        """Send one command and return its result. A refusal raises FixError('core_refused', code)."""
        assert self._ws is not None
        self._id += 1
        number = self._id
        try:
            await self._ws.send_json({"id": number, "type": command, **payload})
            while True:
                answer = await self._ws.receive_json(timeout=_TIMEOUT)
                if answer.get("id") == number and answer.get("type") == "result":
                    break
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError, TypeError, ValueError) as err:
            raise FixError("core_unreachable", type(err).__name__) from None
        if not answer.get("success"):
            # the message of the error can repeat values that were sent; only the code is kept
            raise FixError("core_refused", str((answer.get("error") or {}).get("code", ""))[:60])
        return answer.get("result")


class SupervisorAdmin(SupervisorClient):
    """Supervisor client that may also change app options and restart an app."""

    async def post(self, path: str, payload: dict[str, Any] | None = None) -> None:
        assert self._session is not None
        try:
            async with self._session.post(self.base_url + path, json=payload or {}) as resp:
                status = resp.status
                doc = await resp.json(content_type=None) if status == 200 else None
        except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as err:
            raise FixError("supervisor_unreachable", type(err).__name__) from None
        if status != 200 or not isinstance(doc, dict) or doc.get("result") != "ok":
            # the message can repeat option values; only the status is kept
            raise FixError("supervisor_refused", str(status))
