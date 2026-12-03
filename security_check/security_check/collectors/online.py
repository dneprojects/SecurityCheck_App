"""Lookups on the internet. Only with the option online_checks, only public names leave the house."""

from __future__ import annotations

import asyncio
import re
from typing import Any

import aiohttp

from ..const import VERSION

GITHUB_API = "https://api.github.com"
USER_AGENT = f"Habitron-Security-Check/{VERSION}"
_REPO = re.compile(r"github\.com/([A-Za-z0-9_.-]{1,60})/([A-Za-z0-9_.-]{1,100})")


def github_repo(url: str) -> str | None:
    """owner/name from a documentation link."""
    match = _REPO.search(url or "")
    if not match:
        return None
    name = match.group(2).removesuffix(".git")
    return f"{match.group(1)}/{name}" if name else None


async def lookup_components(
    components: list[dict[str, Any]], limit: int, *, api: str = GITHUB_API, timeout: float = 8.0
) -> dict[str, Any]:
    """Latest release of components the store does not manage. Sends the public repository name, nothing else."""
    todo = [(c, github_repo(c["documentation"])) for c in components if not c["repository"]]
    todo = [(c, repo) for c, repo in todo if repo][:limit]
    result = {"asked": 0, "answered": 0, "errors": 0}
    if not todo:
        return result
    headers = {"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"}
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=timeout), headers=headers) as session:
        for component, repo in todo:
            result["asked"] += 1
            try:
                async with session.get(f"{api}/repos/{repo}/releases/latest", allow_redirects=False) as resp:
                    if resp.status == 404:  # repository has no release
                        component["online"] = {"repository": repo, "latest_version": None, "published": None}
                        result["answered"] += 1
                        continue
                    if resp.status != 200:
                        result["errors"] += 1
                        if resp.status in (403, 429):  # rate limit: stop asking
                            break
                        continue
                    doc = await resp.json(content_type=None)
            except (aiohttp.ClientError, asyncio.TimeoutError, OSError, ValueError):
                result["errors"] += 1
                continue
            tag = doc.get("tag_name") if isinstance(doc, dict) else None
            published = doc.get("published_at") if isinstance(doc, dict) else None
            component["online"] = {
                "repository": repo,
                "latest_version": str(tag)[:40] if tag else None,
                "published": str(published)[:10] if published else None,
            }
            result["answered"] += 1
    return result
