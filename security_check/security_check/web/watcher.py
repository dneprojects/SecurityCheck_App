"""Runs of the watcher inside the web app: collect, compare with the known state, store and tell Home Assistant."""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta
from typing import Any

from .. import watch
from ..notify import NotifyError
from ..redact import mask_name
from ..scan import ScanOptions, run_scan

_LOGGER = logging.getLogger(__name__)
_MAX_LINES = 8  # events named in the notification
_MAX_NAMES = 16  # new devices a run asks the name of


async def run(sc: dict[str, Any], now: datetime, *, full: bool) -> list[dict[str, Any]]:
    """One run. full: also ports of the host, router and home network as the settings allow. Returns the new events."""
    store: watch.Watch = sc["watch"]
    state = await asyncio.to_thread(store.load)
    settings = state["settings"]
    in_addon = sc["supervisor"] is not None
    scope = sc["settings"].load()["scope"]
    options = ScanOptions(
        anonymize=scope["anonymize"],
        host_ports=in_addon and full,
        lan=in_addon and full and settings["lan"],
        router=in_addon and full and settings["router"],
    )
    if options.router:
        options.router_login = await asyncio.to_thread(sc["router_login"].load)
        options.tr064_target = sc["tr064_target"]
    if sc["options_hook"]:
        sc["options_hook"](options)
    facts = await run_scan(
        sc["config_dir"], sc["rules"], now=now, options=options, supervisor=sc["supervisor"]() if in_addon else None
    )
    options.router_login = None
    return await _take(sc, state, facts, now, full=full)


async def _take(sc: dict[str, Any], state: dict[str, Any], facts: dict[str, Any], now: datetime, *, full: bool) -> list[dict[str, Any]]:
    """Compare what was read with the known state, store it and tell Home Assistant."""
    store: watch.Watch = sc["watch"]
    arp = await asyncio.to_thread(sc["arp_reader"]) if sc["supervisor"] is not None else None
    seen = watch.snapshot(facts, arp, state["salt"])
    del facts
    await _name_new(sc, state, seen)
    events = watch.compare(state, seen, sc["rules"], now)
    state["last_quick"] = now.isoformat(timespec="seconds")
    if full:
        state["last_round"] = state["last_quick"]
    await asyncio.to_thread(store.save, state)
    if not events:
        return []
    added = await asyncio.to_thread(store.add_events, events, now)
    await _tell(sc, store, added, watch.notify_levels(state["settings"]))
    return added


async def _name_new(sc: dict[str, Any], state: dict[str, Any], seen: dict[str, Any]) -> None:
    """Devices not known yet and without a name: ask the name service of the home network."""
    known = (state.get("known") or {}).get("devices")
    if known is None or not seen.get("devices"):
        return
    kept = state.get("names") or {}
    todo = [item for key, item in seen["devices"].items() if key not in known and key not in kept and not item["name"]][:_MAX_NAMES]
    if not todo:
        return
    found = await asyncio.gather(*(sc["name_reader"](item["ip"]) for item in todo))
    short = sc["settings"].load()["scope"]["anonymize"]
    for item, name in zip(todo, found):
        if name:
            item["name"] = mask_name(name) if short else name


async def after_check(sc: dict[str, Any], facts: dict[str, Any], options: ScanOptions, now: datetime) -> list[dict[str, Any]] | None:
    """A check has just read the system: the watcher takes from it what its settings allow. None: the watcher is off."""
    async with sc["watch_lock"]:
        state = await asyncio.to_thread(sc["watch"].load)
        settings = state["settings"]
        if not settings["on"]:
            return None
        own = dict(facts)
        if not settings["lan"]:
            own["lan"] = None
        if not settings["router"]:
            own["router"] = None
        in_addon = sc["supervisor"] is not None
        # a round: the check has read all a round of the watcher reads
        full = all(done or not (in_addon and wanted) for done, wanted in ((options.host_ports, True), (options.lan, settings["lan"]), (options.router, settings["router"])))
        return await _take(sc, state, own, now, full=full)


async def _tell(sc: dict[str, Any], store: watch.Watch, added: list[dict[str, Any]], levels: tuple[str, ...]) -> None:
    """One event per finding, and the notification with everything open of the chosen levels."""
    if sc["notifier"] is None:
        return
    texts = sc["texts"]
    try:
        async with sc["notifier"]() as core:
            for event in added:
                await core.event({"kind": event["kind"], "level": event["level"], "text": watch.text(texts, event), "time": event["time"]})
            if any(event["level"] in levels for event in added):
                await core.notification(texts.t("watch.notify_title"), notification_text(texts, store.events(), levels))
    except NotifyError as err:
        _LOGGER.warning("watcher could not tell Home Assistant: %s", err)


def notification_text(texts: Any, events: list[dict[str, Any]], levels: tuple[str, ...]) -> str:
    open_events = [e for e in reversed(events) if not e.get("ack") and e.get("level") in levels]
    lines = [f"- {watch.text(texts, event)}" for event in open_events[:_MAX_LINES]]
    if len(open_events) > _MAX_LINES:
        lines.append(texts.t("watch.notify_more", count=len(open_events) - _MAX_LINES))
    return "\n".join([*lines, "", texts.t("watch.notify_where")])


async def refresh_notification(sc: dict[str, Any]) -> None:
    """After events were marked as known: shorten the notification or take it away."""
    if sc["notifier"] is None:
        return
    events = await asyncio.to_thread(sc["watch"].events)
    levels = watch.notify_levels(await asyncio.to_thread(sc["watch"].settings))
    still_open = any(not e.get("ack") and e.get("level") in levels for e in events)
    try:
        async with sc["notifier"]() as core:
            if still_open:
                await core.notification(sc["texts"].t("watch.notify_title"), notification_text(sc["texts"], events, levels))
            else:
                await core.dismiss()
    except NotifyError as err:
        _LOGGER.warning("watcher could not tell Home Assistant: %s", err)


async def tick(sc: dict[str, Any], now: datetime) -> list[dict[str, Any]] | None:
    """Called every few minutes. Runs when the watcher is on, a run is due and no check is running."""
    state = await asyncio.to_thread(sc["watch"].load)
    if not state["settings"]["on"] or sc["state"].state == "running" or sc["watch_lock"].locked():
        return None
    last = watch._time(state.get("last_quick"))
    full = watch.round_due(state, now)
    if not full and last is not None and now - last < timedelta(minutes=watch.QUICK_MINUTES):
        return None
    async with sc["watch_lock"]:
        return await run(sc, now, full=full)


async def loop(sc: dict[str, Any], *, pause: float = 60.0) -> None:
    """Background task of the app."""
    while True:
        await asyncio.sleep(pause)
        try:
            await tick(sc, datetime.now().astimezone())
        except asyncio.CancelledError:
            raise
        except Exception:  # the watcher must survive a failed run
            _LOGGER.exception("watcher run failed")

