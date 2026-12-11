"""Ingress web UI: overview, settings (questionnaire and scope), archive, report view, rules and the fix mode."""

from __future__ import annotations

import argparse
import asyncio
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
from datetime import datetime
from importlib import resources
from pathlib import Path
from typing import Any

from aiohttp import web
from jinja2 import Environment, PackageLoader, select_autoescape
from markupsafe import escape

from .. import fixes, watch
from ..collectors import QUESTION_KEYS, collect, normalize_answers
from ..collectors.netscan import read_arp, reverse_name
from ..collectors.router import RouterError, collect_tr064
from ..collectors.supervisor import SupervisorClient, own_ingress_port
from ..collectors.supervisor import gateway as router_address
from ..const import VERSION
from ..i18n import Texts
from ..notify import CoreNotifier
from ..redact import RedactFilter, redact
from ..report.render import render_html
from .. import updater
from ..rules import entry_tokens, load_rules
from ..rules import run as run_rules
from ..scan import ScanOptions, add_tr064, evaluate, run_scan
from . import docs, watcher
from .vault import RouterLogin

_LOGGER = logging.getLogger(__name__)

INGRESS_PEER = "172.30.32.2"  # Supervisor; the only client allowed inside the add-on
BRIDGE_ADDR = "172.30.32.1"  # hassio bridge address of the host (add-on runs in the host network)
KEEP_REPORTS = 10
_REPORT_ID = re.compile(r"\d{8}-\d{6}")
_FINDING_ID = re.compile(r"F-\d{4}")
_ENTRY_ID = re.compile(r"\d{8}-\d{6}-\d{1,3}")
_MSG_KEY = re.compile(r"[a-z0-9_]{1,40}")
_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; "
    "connect-src 'self'; frame-src 'self'; form-action 'self'; base-uri 'none'"
)
# progress bar: start and end percent per step
_STEPS = {
    "config": (2, 8),
    "supervisor": (8, 15),
    "host_ports": (15, 40),
    "lan_sweep": (40, 65),
    "lan_probe": (65, 90),
    "router": (90, 94),
    "online": (94, 96),
    "rules": (96, 99),
}

APP = web.AppKey("sc", dict)

# files the pages may load: name in the URL -> (path in the package, content type)
_STATIC = {
    "logo.png": ("web/static/habitron-logo.png", "image/png"),
    "mark.svg": ("web/static/habitron-mark.svg", "image/svg+xml"),
    "banner.svg": ("web/static/banner.svg", "image/svg+xml"),
}
# pictures of the documentation: web/static/doc-<name>.png
_DOC_PICTURE = re.compile(r"doc-[a-z0-9-]+\.png")
# The report inside the app: the page around it names and dates it, and it fills the frame. Print keeps the document head.
_EMBED_CSS = """<style>@media screen {
.sc-report .hb-pagehead { display: none; }
.sc-report .hb-pagehead + .hb-lead { display: none; }
body.hb.sc-report .hb-content { max-width: none; padding: 0 2px var(--hb-s2); }
}</style>"""
SCOPE_KEYS = ("lan", "router", "anonymize")
MARKABLE = ("LAN-02", "LAN-03", "LAN-05")  # findings whose devices the user can mark as harmless


def _created(report_id: str) -> str:
    return f"{report_id[6:8]}.{report_id[4:6]}.{report_id[0:4]} {report_id[9:11]}:{report_id[11:13]}"


class Settings:
    """settings.json in the data folder: what the user said about the system and how far a run may go."""

    def __init__(self, data_dir: Path) -> None:
        self.path = data_dir / "settings.json"

    def load(self) -> dict[str, Any]:
        try:
            doc = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            doc = {}
        doc = doc if isinstance(doc, dict) else {}
        raw = doc.get("answers") if isinstance(doc.get("answers"), dict) else {}
        try:
            answers = normalize_answers({str(key): str(value) for key, value in raw.items()})
        except ValueError:
            answers = normalize_answers(None)
        scope = doc.get("scope") if isinstance(doc.get("scope"), dict) else {}
        return {"answers": answers, "scope": {key: scope.get(key) is True for key in SCOPE_KEYS}}

    def save(self, answers: dict[str, str], scope: dict[str, bool]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        doc = {"answers": answers, "scope": {key: bool(scope.get(key)) for key in SCOPE_KEYS}}
        self.path.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8", newline="\n")


class Accepted:
    """accepted.json in the data folder: entries of findings the user marked as harmless."""

    def __init__(self, data_dir: Path) -> None:
        self.path = data_dir / "accepted.json"

    def entries(self) -> list[dict[str, str]]:
        try:
            doc = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        rows = doc.get("entries") if isinstance(doc, dict) else None
        return [row for row in rows or [] if isinstance(row, dict) and isinstance(row.get("id"), str)]

    def tokens(self) -> list[str]:
        return sorted({row["id"] for row in self.entries()})

    def change(self, add: dict[str, str], remove: set[str], now: datetime) -> None:
        """add: token -> label of its entry."""
        rows = [row for row in self.entries() if row["id"] not in remove and row["id"] not in add]
        rows += [{"id": token, "label": label, "since": now.isoformat(timespec="seconds")} for token, label in add.items()]
        self.path.parent.mkdir(parents=True, exist_ok=True)
        text = json.dumps({"entries": sorted(rows, key=lambda row: row["id"])}, ensure_ascii=False, indent=2)
        self.path.write_text(text, encoding="utf-8", newline="\n")


class Store:
    """Reports on disk: <id>.json and <id>.facts.json. The page is built from them on every view, in the current look."""

    def __init__(self, directory: Path) -> None:
        self.dir = directory

    def path(self, report_id: str, kind: str) -> Path:
        if not _REPORT_ID.fullmatch(report_id) or kind not in ("json", "facts.json"):
            raise web.HTTPNotFound
        return self.dir / f"{report_id}.{kind}"

    def exists(self, report_id: str) -> bool:
        return self.path(report_id, "json").is_file() and self.path(report_id, "facts.json").is_file()

    def drop_stored_pages(self) -> None:
        """Up to 0.6.1 the page was stored next to the data; it is rebuilt now."""
        if self.dir.is_dir():
            for page in self.dir.glob("*.html"):
                if _REPORT_ID.fullmatch(page.name[:15]) and self.exists(page.name[:15]):
                    page.unlink(missing_ok=True)

    def ids(self) -> list[str]:
        if not self.dir.is_dir():
            return []
        found = {p.name[:15] for p in self.dir.glob("*.facts.json") if _REPORT_ID.fullmatch(p.name[:15])}
        return sorted(found, reverse=True)

    def listing(self) -> list[dict[str, Any]]:
        rows = []
        for report_id in self.ids():
            try:
                doc = json.loads(self.path(report_id, "json").read_text(encoding="utf-8"))
                summary = doc["summary"]
            except (OSError, ValueError, KeyError):
                summary = None
            rows.append({"id": report_id, "created": _created(report_id), "summary": summary})
        return rows

    def save(self, report_id: str, report: dict[str, Any], facts: dict[str, Any]) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        for kind, doc in (("json", report), ("facts.json", redact(facts))):
            text = json.dumps(doc, ensure_ascii=False, indent=2)
            self.path(report_id, kind).write_text(text, encoding="utf-8", newline="\n")
        for old in self.ids()[KEEP_REPORTS:]:
            self.delete(old)

    def delete(self, report_id: str) -> None:
        for kind in ("json", "facts.json"):
            self.path(report_id, kind).unlink(missing_ok=True)
        (self.dir / f"{report_id}.html").unlink(missing_ok=True)  # page stored by an older version

    def html(self, report_id: str, texts: Texts, actions: dict[str, dict[str, str]] | None = None) -> str:
        return render_html(self.report(report_id), self.facts(report_id), texts, actions)

    def facts(self, report_id: str) -> dict[str, Any]:
        try:
            return json.loads(self.path(report_id, "facts.json").read_text(encoding="utf-8"))
        except (OSError, ValueError) as err:
            raise web.HTTPNotFound from err

    def report(self, report_id: str) -> dict[str, Any]:
        try:
            return json.loads(self.path(report_id, "json").read_text(encoding="utf-8"))
        except (OSError, ValueError) as err:
            raise web.HTTPNotFound from err

    def mark(self, report_id: str, finding_id: str, fixed: dict[str, str] | None, texts: Texts) -> None:
        """Note at a finding that it was fixed after the report (or take the note away). The score stays."""
        if not self.path(report_id, "json").is_file():
            return  # the report was deleted in the meantime
        report = self.report(report_id)
        for item in report["findings"]:
            if item["id"] == finding_id:
                item.pop("fixed", None)
                if fixed:
                    item["fixed"] = fixed
        text = json.dumps(report, ensure_ascii=False, indent=2)
        self.path(report_id, "json").write_text(text, encoding="utf-8", newline="\n")


class ScanState:
    def __init__(self) -> None:
        self.state = "idle"  # idle | running | done | error
        self.step = ""
        self.percent = 0
        self.report_id: str | None = None
        self.error = ""
        self.task: asyncio.Task[None] | None = None

    def progress(self, step: str, fraction: float) -> None:
        start, end = _STEPS.get(step, (0, 0))
        self.step = step
        self.percent = max(self.percent, round(start + (end - start) * max(0.0, min(1.0, fraction))))

    def as_dict(self, texts: Texts) -> dict[str, Any]:
        return {
            "state": self.state,
            "step": texts.t(f"web.step_{self.step}") if self.step else "",
            "percent": self.percent,
            "report_id": self.report_id,
            "error": self.error,
        }


OPTIONS_FILE = Path("/data/options.json")


def read_options() -> dict[str, Any]:
    """Options the user set for the add-on. Read at every use, so a change needs no restart of a scan."""
    try:
        options = json.loads(OPTIONS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return options if isinstance(options, dict) else {}


def _language(data_dir: Path) -> str:
    """report_language from the add-on options."""
    lang = read_options().get("report_language", "de")
    return lang if lang in ("de", "en") else "de"


async def refresh_rules(app: web.Application, *, force: bool = False) -> None:
    """Fetch a newer signed rule bundle if the option allows it. Any failure keeps the rules in use."""
    sc = app[APP]
    if not sc["read_options"]().get("rules_update"):
        return
    state = await updater.check(
        sc["data_dir"], sc["rules"], now=datetime.now().astimezone(), url=sc["rules_url"], force=force
    )
    if state.get("result") == "installed":
        sc["rules"] = await asyncio.to_thread(load_rules, sc["data_dir"])


_GO = re.compile(r"(critical|high|medium|low|info)(-(outside|inside))?|F-\d{4}")  # where the report opens: chip of the overview or one finding


def _router_message(texts: Texts, reason: str | None) -> str | None:
    """Why the router query failed, in words. Unknown reasons are named as they are."""
    if not reason or not _MSG_KEY.fullmatch(reason):
        return None
    known = texts.get(f"web.err_{reason}")
    if isinstance(known, str):
        return known
    if reason.startswith("upnp_"):
        return texts.t("web.err_upnp", code=reason[5:])
    if reason.startswith("http_"):
        return texts.t("web.err_http", code=reason[5:])
    return texts.t("web.err_generic", reason=reason)


async def _router_target(sc: dict[str, Any]) -> tuple[str, int | None] | None:
    if sc["tr064_target"]:
        return sc["tr064_target"]
    if sc["supervisor"] is None:
        return None
    async with sc["supervisor"]() as client:
        host = await router_address(client)
    return (host, None) if host else None


async def _query_router(sc: dict[str, Any], target: tuple[str, int | None] | None) -> dict[str, Any]:
    """TR-064 with the stored login. Raises RouterError."""
    if not target:
        raise RouterError("no_router")
    host, port = target
    try:
        if not sc["dev"] and not ipaddress.ip_address(host).is_private:
            raise ValueError
    except ValueError:
        raise RouterError("no_router") from None
    login = await asyncio.to_thread(sc["router_login"].load)
    if login is None:
        raise RouterError("no_login")
    try:
        return await collect_tr064(host, *login, sc["rules"]["thresholds"]["router_max_mappings"], **({"port": port} if port else {}))
    finally:
        del login


def _page(request: web.Request, template: str, **context: Any) -> web.Response:
    sc = request.app[APP]
    texts: Texts = sc["texts"]
    key = request.query.get("msg", "")
    message = texts.get(f"web.{key}") if _MSG_KEY.fullmatch(key) else None
    if message is None and key.startswith("err_fix_") and _MSG_KEY.fullmatch(key):
        message = texts.get(f"fixes.reasons.{key[8:]}")  # why a fix could not run
    latest = sc["store"].ids()[:1]
    html = sc["env"].get_template(template).render(
        t=texts.t,
        lang=texts.lang,
        css=sc["css"],
        hb_css=sc["hb_css"],
        hb_js=sc["hb_js"],
        csrf=sc["csrf"],
        version=VERSION,
        message=message if isinstance(message, str) else None,
        message_is_error=key.startswith("err_"),
        root="../" * (request.path.count("/") - 1) or "./",  # pages sit at different depths behind the ingress path
        latest=latest[0] if latest else None,
        pending=_pending(sc),
        offline=sc["supervisor"] is None,
        **context,
    )
    return web.Response(text=html, content_type="text/html")


@web.middleware
async def _guard(request: web.Request, handler: Any) -> web.StreamResponse:
    sc = request.app[APP]
    if not sc["dev"] and request.remote != INGRESS_PEER:
        raise web.HTTPForbidden
    if request.method == "POST":
        form = await request.post()
        token = str(form.get("csrf", ""))
        if not hmac.compare_digest(token, sc["csrf"]):
            raise web.HTTPSeeOther(("../" * (request.path.count("/") - 1) or "./") + "?msg=err_form")
    elif request.method not in ("GET", "HEAD"):
        raise web.HTTPMethodNotAllowed(request.method, ["GET", "POST"])
    response = await handler(request)
    response.headers["Content-Security-Policy"] = _CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers.setdefault("Cache-Control", "no-store")
    return response


async def static_file(request: web.Request) -> web.Response:
    name = request.match_info["name"]
    entry = _STATIC.get(name)
    if entry is None and _DOC_PICTURE.fullmatch(name):
        entry = (f"web/static/{name}", "image/png")
    if entry is None:
        raise web.HTTPNotFound
    file = resources.files("security_check").joinpath(*entry[0].split("/"))
    if not file.is_file():
        raise web.HTTPNotFound
    body = file.read_bytes()
    return web.Response(body=body, content_type=entry[1], headers={"Cache-Control": "max-age=3600"})


async def index(request: web.Request) -> web.Response:
    sc = request.app[APP]
    reports = sc["store"].listing()
    settings = sc["settings"].load()
    return _page(
        request,
        "index.html.j2",
        nav="overview",
        status=sc["state"].as_dict(sc["texts"]),
        last=reports[0] if reports else None,
        settings=settings,
        answered=sum(1 for key in QUESTION_KEYS if settings["answers"][key] != "unknown"),
        bundle=sc["rules"]["bundle"],
        live=await _live(sc),
    )


async def _live(sc: dict[str, Any]) -> dict[str, Any]:
    """Live score of the watcher for the overview."""
    state = await asyncio.to_thread(sc["watch"].load)
    events = await asyncio.to_thread(sc["watch"].events)
    return {
        **watch.rate(events, sc["rules"], datetime.now().astimezone()),
        "on": state["settings"]["on"],
        "learned": bool(state.get("last_quick")),
        "last": _when(state.get("last_quick")),
    }


async def archive(request: web.Request) -> web.Response:
    sc = request.app[APP]
    return _page(request, "archive.html.j2", nav="archive", reports=sc["store"].listing(), keep=KEEP_REPORTS)


async def settings_page(request: web.Request) -> web.Response:
    sc = request.app[APP]
    login = await asyncio.to_thread(sc["router_login"].load)
    test, sc["router_test"] = sc["router_test"], None  # shown once
    settings = sc["settings"].load()
    return _page(
        request,
        "settings.html.j2",
        nav="settings",
        settings=settings,
        answered=sum(1 for key in QUESTION_KEYS if settings["answers"][key] != "unknown"),
        options=sc["read_options"](),
        router_login=login is not None,
        router_user=login[0] if login else "",
        router_test=test,
        watch=sc["watch"].settings(),
        notify_from=watch.NOTIFY_FROM,
        marks=_marks(sc),
    )


async def settings_save(request: web.Request) -> web.Response:
    sc = request.app[APP]
    form = await request.post()
    try:
        answers = normalize_answers({key: str(form[key]) for key in (*QUESTION_KEYS, "audience") if key in form})
    except ValueError:
        raise web.HTTPSeeOther("./settings?msg=err_form") from None
    scope = {"lan": form.get("consent_lan") == "1", "router": form.get("consent_router") == "1", "anonymize": form.get("anonymize") == "1"}
    if sc["supervisor"] is None:  # the two boxes are locked outside the app: keep what was stored
        scope.update({key: sc["settings"].load()["scope"][key] for key in ("lan", "router")})
    await asyncio.to_thread(sc["settings"].save, answers, scope)
    watching = {key: form.get(f"watch_{key}") == "1" for key in watch.SETTING_KEYS}
    if sc["supervisor"] is None:
        watching.update({key: sc["watch"].settings()[key] for key in ("lan", "router")})
    await asyncio.to_thread(sc["watch"].save_settings, {**watching, "notify": str(form.get("watch_notify", ""))})
    raise web.HTTPSeeOther("./settings?msg=settings_saved")


def _marks(sc: dict[str, Any]) -> list[dict[str, Any]]:
    """Entries marked as harmless, one row per entry of a finding (an entry may span several ports)."""
    texts: Texts = sc["texts"]
    rows: dict[tuple[str, str], dict[str, Any]] = {}
    for item in sc["accepted"].entries():
        head = item["id"].split(":", 1)[0]  # check.variant
        label = str(item.get("label") or item["id"])
        row = rows.setdefault((head, label), {"value": f"{head}|{label}", "label": label, "tokens": [], "since": ""})
        row["tokens"].append(item["id"])
        row["since"] = min(filter(None, (row["since"], str(item.get("since") or ""))), default="")
    for (head, _), row in rows.items():
        check_id, _, key = head.partition(".")
        title = texts.get(f"findings.{check_id}.{key}.title")
        row["title"] = title if isinstance(title, str) else check_id
        row["since"] = _when(row["since"])[:10]
    return sorted(rows.values(), key=lambda row: (row["title"], row["label"]))


async def settings_marks(request: web.Request) -> web.Response:
    """Keep the ticked marks, drop the others. The newest report is judged anew at once."""
    sc = request.app[APP]
    kept = {str(value) for value in (await request.post()).getall("mark", [])}
    remove = {token for row in _marks(sc) if row["value"] not in kept for token in row["tokens"]}
    if remove:
        await asyncio.to_thread(sc["accepted"].change, {}, remove, datetime.now().astimezone())
        latest = sc["store"].ids()[:1]
        try:
            facts = sc["store"].facts(latest[0]) if latest else None
        except web.HTTPNotFound:
            facts = None
        if facts and set(facts.get("accepted") or []) & remove:
            facts["accepted"] = sorted(set(facts["accepted"]) - remove)
            await _evaluate_again(sc, latest[0], facts)
    raise web.HTTPSeeOther("../settings?msg=marks_saved#markiert")


async def settings_router(request: web.Request) -> web.Response:
    """Router login: stored encrypted, never shown again. action=test also tries it."""
    sc = request.app[APP]
    vault: RouterLogin = sc["router_login"]
    form = await request.post()
    action = form.get("action")
    if action == "clear":
        await asyncio.to_thread(vault.clear)
        raise web.HTTPSeeOther("../settings?msg=router_cleared#router")
    user, secret = str(form.get("user", "")).strip()[:128], str(form.get("secret", ""))[:256]
    if not secret:  # an empty field keeps the stored password
        stored = await asyncio.to_thread(vault.load)
        if stored is None:
            raise web.HTTPSeeOther("../settings?msg=err_router_empty#router")
        secret = stored[1]
    await asyncio.to_thread(vault.save, user, secret)
    del secret, form
    if action != "test":
        raise web.HTTPSeeOther("../settings?msg=router_saved#router")
    try:
        data = await _query_router(sc, await _router_target(sc))
        sc["router_test"] = {"ok": True, "model": data["model"], "version": data["software_version"], "count": len(data["mappings"])}
    except RouterError as err:
        _LOGGER.warning("router test failed: %s (%s)", err, err.detail)
        sc["router_test"] = {"ok": False, "message": _router_message(sc["texts"], str(err)), "detail": err.detail}
    raise web.HTTPSeeOther("../settings#router")


def _rule_counts(rules: dict[str, Any]) -> dict[str, int]:
    tables = rules["tables"]
    return {
        "checks": len(rules["checks"]),
        "devices": len(tables["cve"]["devices"]),
        "ha": len(tables["cve"]["homeassistant"]),
        "routers": len(tables["cve"]["router_firmware"]),
        "vendors": len(tables["vendors"]),
        "defaults": len(tables["defaults"]),
    }


async def rules_page(request: web.Request) -> web.Response:
    sc = request.app[APP]
    options = sc["read_options"]()
    return _page(
        request,
        "rules.html.j2",
        nav="rules",
        bundle=sc["rules"]["bundle"],
        counts=_rule_counts(sc["rules"]),
        rules_url=sc["rules_url"],
        update=(await asyncio.to_thread(updater.read_state, sc["data_dir"])) if options.get("rules_update") else None,
        online=bool(options.get("online_checks")),
    )


async def rules_check(request: web.Request) -> web.Response:
    """Look for a newer rule bundle now instead of once a day. Only with the option switched on."""
    sc = request.app[APP]
    if not sc["read_options"]().get("rules_update"):
        raise web.HTTPSeeOther("./rules?msg=update_off")
    if sc["state"].state == "running":
        raise web.HTTPSeeOther("./rules?msg=err_busy_scan")
    try:
        await refresh_rules(request.app, force=True)
    except Exception:  # the page must always get an answer
        _LOGGER.exception("rule update check failed")
        raise web.HTTPSeeOther("./rules?msg=update_download_failed") from None
    state = await asyncio.to_thread(updater.read_state, sc["data_dir"])
    raise web.HTTPSeeOther(f"./rules?msg=update_{state.get('result') or 'never'}")


async def help_page(request: web.Request) -> web.Response:
    # embed: the help panel shows the page without the frame
    return _page(request, "help.html.j2", nav="help", doc=request.app[APP]["docs"], bare=request.query.get("embed") == "1")


async def status(request: web.Request) -> web.Response:
    sc = request.app[APP]
    return web.json_response(sc["state"].as_dict(sc["texts"]))


async def start_scan(request: web.Request) -> web.Response:
    sc = request.app[APP]
    state: ScanState = sc["state"]
    if state.state == "running":
        raise web.HTTPSeeOther("./?msg=err_busy_scan")
    settings = sc["settings"].load()  # answers and scope come from the settings page
    in_addon = sc["supervisor"] is not None
    options = ScanOptions(
        answers=settings["answers"],
        anonymize=settings["scope"]["anonymize"],
        host_ports=in_addon,
        lan=in_addon and settings["scope"]["lan"],
        router=in_addon and settings["scope"]["router"],
        online=bool(sc["read_options"]().get("online_checks")),
        accepted=await asyncio.to_thread(sc["accepted"].tokens),
    )
    if options.router:
        options.router_login = await asyncio.to_thread(sc["router_login"].load)
        options.tr064_target = sc["tr064_target"]
    if sc["options_hook"]:
        sc["options_hook"](options)
    state.state, state.step, state.percent, state.error, state.report_id = "running", "config", 0, "", None
    state.task = asyncio.create_task(_run_scan(request.app, options))
    raise web.HTTPSeeOther("./")


async def _run_scan(app: web.Application, options: ScanOptions) -> None:
    sc = app[APP]
    state: ScanState = sc["state"]
    now = datetime.now().astimezone()
    try:
        await refresh_rules(app)
        facts = await run_scan(
            sc["config_dir"],
            sc["rules"],
            now=now,
            options=options,
            supervisor=sc["supervisor"]() if sc["supervisor"] else None,
            progress=state.progress,
        )
        _, report, _ = await asyncio.to_thread(evaluate, facts, sc["rules"], sc["texts"], now)
        report_id = now.strftime("%Y%m%d-%H%M%S")
        await asyncio.to_thread(sc["store"].save, report_id, report, facts)
        options.router_login = None
        try:
            await watcher.after_check(sc, facts, options, now)
        except Exception:  # the check has its report; the watcher catches up with its next run
            _LOGGER.exception("watcher run after the check failed")
        if options.router_error:
            sc["router_errors"] = {report_id: (options.router_error, options.router_error_detail)}
        state.report_id, state.percent, state.state = report_id, 100, "done"
    except Exception as err:  # the UI must always get an answer
        _LOGGER.exception("scan failed")
        state.error = sc["texts"].t("web.err_scan", detail=type(err).__name__)
        state.state = "error"


async def view(request: web.Request) -> web.Response:
    sc = request.app[APP]
    report_id = request.match_info["report_id"]
    if not sc["store"].exists(report_id):
        raise web.HTTPSeeOther("../?msg=err_not_found")
    facts = sc["store"].facts(report_id)
    gateway = (facts.get("network") or {}).get("gateway")
    target = sc["tr064_target"] or ((gateway, None) if gateway else None)
    reason, detail = sc["router_errors"].get(report_id, (None, ""))
    return _page(
        request,
        "view.html.j2",
        nav="report" if report_id == sc["store"].ids()[0] else "archive",
        report_id=report_id,
        created=_created(report_id),
        router_host=target[0] if target else None,
        has_tr064=bool((facts.get("router") or {}).get("tr064")),
        router_login=(await asyncio.to_thread(sc["router_login"].load)) is not None,
        router_error=_router_message(sc["texts"], reason),
        router_detail=detail,
        go=request.query.get("go", "") if _GO.fullmatch(request.query.get("go", "")) else "",
    )


async def _report_html(sc: dict[str, Any], report_id: str, *, buttons: bool = False) -> str:
    """The page of a stored report, built now. A report this version cannot draw gets a short note instead.

    buttons: every finding the fix mode can help with gets a button to its page.
    """
    if not sc["store"].exists(report_id):
        raise web.HTTPNotFound
    try:
        actions = _actions(sc, report_id) if buttons else None
        return await asyncio.to_thread(sc["store"].html, report_id, sc["texts"], actions)
    except web.HTTPException:
        raise
    except Exception:
        _LOGGER.exception("report %s cannot be rendered", report_id)
        note = escape(sc["texts"].t("web.err_old_report"))
        return f'<!doctype html><html lang="{sc["texts"].lang}"><head><meta charset="utf-8"></head><body><main><p>{note}</p></main></body></html>'


async def report(request: web.Request) -> web.Response:
    embed = request.query.get("embed") == "1"
    html = await _report_html(request.app[APP], request.match_info["report_id"], buttons=embed)
    if embed:
        html = html.replace("</head>", _EMBED_CSS + "</head>", 1)
        # the shared script sorts the inventory tables; the download carries none
        head, end, tail = html.rpartition("</body>")
        if end:
            html = f'{head}<script>{request.app[APP]["hb_js"]}</script>{end}{tail}'
    return web.Response(text=html, content_type="text/html")


async def download(request: web.Request) -> web.Response:
    report_id, kind = request.match_info["report_id"], request.match_info["kind"]
    if kind not in ("html", "json"):
        raise web.HTTPNotFound
    sc = request.app[APP]
    if kind == "html":
        body = (await _report_html(sc, report_id)).encode("utf-8")
    else:
        path = sc["store"].path(report_id, kind)
        if not path.is_file():
            raise web.HTTPNotFound
        body = path.read_bytes()
    return web.Response(
        body=body,
        content_type="text/html" if kind == "html" else "application/json",
        charset="utf-8",
        headers={"Content-Disposition": f'attachment; filename="security-check-{report_id}.{kind}"'},
    )


async def delete(request: web.Request) -> web.Response:
    request.app[APP]["store"].delete(request.match_info["report_id"])
    raise web.HTTPSeeOther("../archive")


async def router_step(request: web.Request) -> web.Response:
    """Separate step: TR-064 with the router login from the settings. A failure is shown in the card of the report."""
    sc = request.app[APP]
    report_id = request.match_info["report_id"]
    back = f"../view/{report_id}"
    facts = sc["store"].facts(report_id)
    gateway = (facts.get("network") or {}).get("gateway")
    target = sc["tr064_target"] or ((gateway, None) if gateway else None)
    try:
        data = await _query_router(sc, target)
    except RouterError as err:
        _LOGGER.warning("TR-064 query failed: %s (%s)", err, err.detail)
        sc["router_errors"] = {report_id: (str(err), err.detail)}
        raise web.HTTPSeeOther(f"{back}#router") from None
    sc["router_errors"] = {}
    add_tr064(facts, data)
    await _evaluate_again(sc, report_id, facts)
    raise web.HTTPSeeOther(f"{back}?msg=tr064_done")


async def _evaluate_again(sc: dict[str, Any], report_id: str, facts: dict[str, Any]) -> dict[str, Any]:
    """Judge changed facts of a stored report anew and store both."""
    now = datetime.fromisoformat(facts["scan_id"])
    marks = {(f["check_id"], f["key"], f["title"]): f["fixed"] for f in sc["store"].report(report_id)["findings"] if f.get("fixed")}
    _, report_doc, _ = await asyncio.to_thread(evaluate, facts, sc["rules"], sc["texts"], now)
    for item in report_doc["findings"]:  # notes about fixes survive the new evaluation
        if (item["check_id"], item["key"], item["title"]) in marks:
            item["fixed"] = marks[(item["check_id"], item["key"], item["title"])]
    await asyncio.to_thread(sc["store"].save, report_id, report_doc, facts)
    return report_doc


# ---------------------------------------------------------------- fix mode


def _pending(sc: dict[str, Any]) -> int:
    """Changes that wait for the confirmation after the restart."""
    return sum(1 for entry in sc["fixlog"].entries() if entry.get("state") == "pending_confirm")


def _actions(sc: dict[str, Any], report_id: str) -> dict[str, dict[str, str]]:
    """Button for every finding the fix mode can help with: its own change or a step list."""
    actions = {}
    for item in sc["store"].report(report_id)["findings"]:
        if item["status"] != "finding":
            continue
        kind = "auto" if fixes.find(item) else "guide" if fixes.guide(item, sc["texts"], sc["rules"]) else None
        if kind:
            actions[item["id"]] = {"href": f"../fix/{report_id}/{item['id']}", "label": sc["texts"].t(f"web.fix_button_{kind}")}
    return actions


def _finding(request: web.Request) -> tuple[str, dict[str, Any], dict[str, Any]]:
    sc = request.app[APP]
    report_id, finding_id = request.match_info["report_id"], request.match_info["finding_id"]
    if not _FINDING_ID.fullmatch(finding_id):
        raise web.HTTPNotFound
    report_doc = sc["store"].report(report_id)
    item = next((f for f in report_doc["findings"] if f["id"] == finding_id), None)
    if item is None or item["status"] != "finding":
        raise web.HTTPNotFound
    return report_id, report_doc, item


def _env(request: web.Request, report_id: str | None) -> fixes.Env:
    sc = request.app[APP]
    report_doc: dict[str, Any] = {}
    facts: dict[str, Any] = {}
    if report_id and sc["store"].path(report_id, "json").is_file():
        report_doc, facts = sc["store"].report(report_id), sc["store"].facts(report_id)
    return fixes.Env(
        texts=sc["texts"],
        rules=sc["rules"],
        core=sc["core"],
        supervisor=sc["fix_supervisor"],
        user_id=request.headers.get("X-Remote-User-Id") or None,
        network=facts.get("network"),
        anonymize=bool(report_doc.get("anonymized")),
    )


def _error_key(err: fixes.FixError, texts: Texts) -> str:
    known = texts.get(f"web.err_fix_{err.key}") or texts.get(f"fixes.reasons.{err.key}")
    return f"err_fix_{err.key}" if known else "err_fix_failed"


async def fix_page(request: web.Request) -> web.Response:
    sc = request.app[APP]
    report_id, _, item = _finding(request)
    fix = fixes.find(item)
    guide = None if fix else fixes.guide(item, sc["texts"], sc["rules"], sc["store"].facts(report_id))
    if fix is None and guide is None:
        raise web.HTTPNotFound
    plan = None
    if fix is not None:
        if sc["core"] is None:
            plan = fixes.Plan(possible=False, reason="only_in_app")
        else:
            try:
                plan = await fix.plan(_env(request, report_id))
            except fixes.FixError as err:
                _LOGGER.warning("fix preview %s failed: %s %s", fix.fix_id, err.key, err.detail)
                plan = fixes.Plan(possible=False, reason=err.key)
    reason = None
    if plan is not None and not plan.possible:
        reason = sc["texts"].get(f"fixes.reasons.{plan.reason}") or sc["texts"].t("fixes.reasons.failed")
    return _page(
        request,
        "fix.html.j2",
        nav="report" if report_id == sc["store"].ids()[0] else "archive",
        report_id=report_id,
        finding=item,
        fix=fix,
        plan=plan,
        reason=reason,
        guide=guide,
        # a report of an older version lists the devices without the marks
        needs_scan=item["check_id"] in MARKABLE and "entries" not in item,
    )


async def accept(request: web.Request) -> web.Response:
    """Mark entries of a finding as harmless or take the mark away. The report is judged anew at once."""
    sc = request.app[APP]
    report_id, _, item = _finding(request)
    entries = item.get("entries") or []
    if not entries:
        raise web.HTTPNotFound
    form = await request.post()
    ticked = {str(value) for value in form.getall("entry", [])}
    add: dict[str, str] = {}
    remove: set[str] = set()
    for entry in entries:  # only what the stored finding lists
        for token in entry_tokens(str(entry["id"])):
            if entry["id"] in ticked:
                add[token] = str(entry["label"])
            else:
                remove.add(token)
    remove -= set(add)
    await asyncio.to_thread(sc["accepted"].change, add, remove, datetime.now().astimezone())
    facts = sc["store"].facts(report_id)
    facts["accepted"] = sorted((set(facts.get("accepted") or []) - remove) | set(add))
    report_doc = await _evaluate_again(sc, report_id, facts)
    same = next(
        (f for f in report_doc["findings"] if f["status"] == "finding" and (f["check_id"], f["key"]) == (item["check_id"], item["key"])),
        None,
    )
    if same is None:
        raise web.HTTPSeeOther(f"../../view/{report_id}?msg=accept_saved")
    raise web.HTTPSeeOther(f"../../fix/{report_id}/{same['id']}?msg=accept_saved")


async def fix_apply(request: web.Request) -> web.Response:
    sc = request.app[APP]
    report_id, _, item = _finding(request)
    back = f"../../fix/{report_id}/{item['id']}"
    fix = fixes.find(item)
    if fix is None or sc["core"] is None:
        raise web.HTTPSeeOther(f"{back}?msg=err_fix_failed")
    form = await request.post()
    if form.get("understood") != "1":
        raise web.HTTPSeeOther(f"{back}?msg=err_fix_confirm")
    values: dict[str, Any] = {key: str(form[key])[:256] for key in form if key not in ("csrf", "understood", "choice")}
    values["choice"] = [str(v)[:20] for v in form.getall("choice", [])]
    now = datetime.now().astimezone()
    try:
        outcome = await fix.apply(_env(request, report_id), values)
    except fixes.FixError as err:
        _LOGGER.warning("fix %s failed: %s %s", fix.fix_id, err.key, err.detail)
        raise web.HTTPSeeOther(f"{back}?msg={_error_key(err, sc['texts'])}") from None
    finally:
        del values, form
    sc["fixlog"].add(now, fix.fix_id, item, report_id, outcome)
    if outcome.state == "applied":
        await asyncio.to_thread(sc["store"].mark, report_id, item["id"], {"at": now.isoformat(timespec="seconds"), "by": "fix"}, sc["texts"])
    raise web.HTTPSeeOther(f"../../fixes?msg=fix_{outcome.message}")


async def fix_recheck(request: web.Request) -> web.Response:
    """Guided fix: read the files again and see whether the finding is gone."""
    sc = request.app[APP]
    report_id, report_doc, item = _finding(request)
    back = f"../../fix/{report_id}/{item['id']}"
    guide = fixes.guide(item, sc["texts"], sc["rules"])
    if guide is None or not guide["recheck"]:
        raise web.HTTPNotFound
    now = datetime.now().astimezone()

    def look() -> bool:
        facts = collect(
            sc["config_dir"], sc["rules"], now=now, answers=report_doc["questionnaire"], anonymize=report_doc["anonymized"]
        )
        results = run_rules(facts, sc["rules"], sc["texts"], now)
        return any(f.check_id == item["check_id"] and f.status == "finding" and f.key == item["key"] for f in results)

    if await asyncio.to_thread(look):
        raise web.HTTPSeeOther(f"{back}?msg=fix_recheck_open")
    outcome = fixes.Outcome(state="applied", message="recheck_ok")
    sc["fixlog"].add(now, guide["fix_id"], item, report_id, outcome)
    await asyncio.to_thread(sc["store"].mark, report_id, item["id"], {"at": now.isoformat(timespec="seconds"), "by": "recheck"}, sc["texts"])
    raise web.HTTPSeeOther(f"{back}?msg=fix_recheck_ok")


async def fix_log(request: web.Request) -> web.Response:
    sc = request.app[APP]
    from ..fixes.catalog import REGISTRY

    rows = []
    for entry in reversed(sc["fixlog"].entries()):
        fix = REGISTRY.get(str(entry.get("fix_id")))
        rows.append(
            {
                **entry,
                "when": str(entry.get("time", ""))[:16].replace("T", " "),
                "can_undo": entry.get("state") == "applied" and bool(entry.get("undo")) and fix is not None,
                "can_confirm": entry.get("state") == "pending_confirm" and fix is not None,
            }
        )
    return _page(request, "fixes.html.j2", nav="changes", entries=rows, in_app=sc["core"] is not None)


def _when(value: Any) -> str:
    """ISO time as shown in lists."""
    raw = str(value or "")
    return f"{raw[8:10]}.{raw[5:7]}.{raw[0:4]} {raw[11:16]}" if len(raw) >= 16 else ""


async def watch_page(request: web.Request) -> web.Response:
    sc = request.app[APP]
    texts: Texts = sc["texts"]
    state = await asyncio.to_thread(sc["watch"].load)
    rows = [
        {"id": e["id"], "level": e.get("level") if e.get("level") in watch.LEVELS else "info", "when": _when(e.get("time")),
         "text": watch.text(texts, e), "ack": bool(e.get("ack")), "details": watch.details(texts, e), "about": watch.about(texts, e)}
        for e in reversed(await asyncio.to_thread(sc["watch"].events))
    ]
    known = state["known"]
    return _page(
        request,
        "watch.html.j2",
        nav="watch",
        watch=state["settings"],
        open_events=[row for row in rows if not row["ack"]],
        done_events=[row for row in rows if row["ack"]][:100],
        learned=bool(state.get("last_quick")),
        counts={part: len(items) for part, items in known.items() if isinstance(items, dict)},
        last_quick=_when(state.get("last_quick")),
        last_round=_when(state.get("last_round")),
    )


async def watch_ack(request: web.Request) -> web.Response:
    sc = request.app[APP]
    ids = {str(value) for value in (await request.post()).getall("id", [])}
    await asyncio.to_thread(sc["watch"].acknowledge, None if "all" in ids else ids)
    await watcher.refresh_notification(sc)
    raise web.HTTPSeeOther("../watch")


async def _second_step(request: web.Request, action: str) -> web.Response:
    sc = request.app[APP]
    from ..fixes.catalog import REGISTRY

    entry_id = request.match_info["entry_id"]
    entry = sc["fixlog"].get(entry_id) if _ENTRY_ID.fullmatch(entry_id) else None
    fix = REGISTRY.get(str((entry or {}).get("fix_id")))
    wanted = "applied" if action == "undo" else "pending_confirm"
    if entry is None or fix is None or sc["core"] is None or entry.get("state") != wanted:
        raise web.HTTPSeeOther("../fixes?msg=err_fix_failed")
    env = _env(request, str(entry.get("report_id")))
    now = datetime.now().astimezone()
    try:
        outcome = await (fix.undo(env, entry) if action == "undo" else fix.confirm(env, entry))
    except fixes.FixError as err:
        _LOGGER.warning("%s of %s failed: %s %s", action, fix.fix_id, err.key, err.detail)
        raise web.HTTPSeeOther(f"../fixes?msg={_error_key(err, sc['texts'])}") from None
    sc["fixlog"].set_state(entry_id, outcome.state, now)
    report_id, finding_id = str(entry.get("report_id")), str(entry.get("finding_id"))
    if _REPORT_ID.fullmatch(report_id) and _FINDING_ID.fullmatch(finding_id):
        fixed = {"at": now.isoformat(timespec="seconds"), "by": "fix"} if outcome.state == "applied" else None
        await asyncio.to_thread(sc["store"].mark, report_id, finding_id, fixed, sc["texts"])
    raise web.HTTPSeeOther(f"../fixes?msg=fix_{outcome.message}")


async def fix_undo(request: web.Request) -> web.Response:
    return await _second_step(request, "undo")


async def fix_confirm(request: web.Request) -> web.Response:
    return await _second_step(request, "confirm")


def create_app(
    config_dir: Path,
    data_dir: Path,
    *,
    dev: bool = False,
    supervisor: Any = None,
    core: Any = None,
    fix_supervisor: Any = None,
    lang: str = "de",
    options_hook: Any = None,
    tr064_target: tuple[str, int | None] | None = None,
    private_dir: Path | None = None,
    options_reader: Any = read_options,
    rules_url: str = updater.RULES_UPDATE_URL,
    notifier: Any = None,
    arp_reader: Any = read_arp,
    name_reader: Any = reverse_name,
) -> web.Application:
    """supervisor: factory returning a SupervisorClient, or None outside the add-on.

    core, fix_supervisor: factories for the two clients the fix mode writes with; None switches the fix mode off.
    private_dir: folder no share shows (/data in the app) for the encrypted router login.
    notifier: factory for the client the watcher tells Home Assistant with; None keeps its findings inside the app.
    """
    app = web.Application(middlewares=[_guard], client_max_size=64 * 1024)
    env = Environment(
        loader=PackageLoader("security_check", "web/templates"),
        autoescape=select_autoescape(default=True, default_for_string=True),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    static = resources.files("security_check") / "report" / "static"
    shared = resources.files("security_check") / "web" / "templates"
    app[APP] = {
        "config_dir": config_dir,
        "data_dir": data_dir,
        "store": Store(data_dir / "reports"),
        "settings": Settings(data_dir),
        "accepted": Accepted(data_dir),
        "state": ScanState(),
        "rules": load_rules(data_dir),
        "read_options": options_reader,
        "rules_url": rules_url,
        "texts": Texts(lang),
        "env": env,
        "css": (static / "report.css").read_text(encoding="utf-8"),
        "hb_css": (shared / "habitron-ui.css").read_text(encoding="utf-8"),
        "hb_js": (shared / "habitron-ui.js").read_text(encoding="utf-8"),
        "docs": docs.load(),
        "csrf": secrets.token_urlsafe(32),
        "dev": dev,
        "supervisor": supervisor,
        "core": core if fix_supervisor is not None else None,
        "fix_supervisor": fix_supervisor if core is not None else None,
        "fixlog": fixes.FixLog(data_dir),
        "options_hook": options_hook,
        "tr064_target": tr064_target,
        "router_login": RouterLogin(private_dir or data_dir / "private"),
        "router_errors": {},  # report id -> (reason, detail) of the last failed router query
        "router_test": None,  # result of the test in the settings
        "watch": watch.Watch(data_dir),
        "watch_lock": asyncio.Lock(),
        "notifier": notifier,
        "arp_reader": arp_reader,
        "name_reader": name_reader,
    }
    app[APP]["store"].drop_stored_pages()
    app.add_routes(
        [
            web.get("/", index),
            web.get("/static/{name}", static_file),
            web.get("/archive", archive),
            web.get("/settings", settings_page),
            web.post("/settings", settings_save),
            web.post("/settings/router", settings_router),
            web.post("/settings/marks", settings_marks),
            web.get("/rules", rules_page),
            web.post("/rules", rules_check),
            web.get("/help", help_page),
            web.get("/status", status),
            web.post("/scan", start_scan),
            web.get("/view/{report_id}", view),
            web.get("/report/{report_id}", report),
            web.get("/download/{report_id}/{kind}", download),
            web.post("/delete/{report_id}", delete),
            web.post("/router/{report_id}", router_step),
            web.get("/fix/{report_id}/{finding_id}", fix_page),
            web.post("/fix/{report_id}/{finding_id}", fix_apply),
            web.post("/recheck/{report_id}/{finding_id}", fix_recheck),
            web.post("/accept/{report_id}/{finding_id}", accept),
            web.get("/fixes", fix_log),
            web.post("/undo/{entry_id}", fix_undo),
            web.post("/confirm/{entry_id}", fix_confirm),
            web.get("/watch", watch_page),
            web.post("/watch/ack", watch_ack),
        ]
    )
    return app


async def _ingress_port() -> int | None:
    """Ask the Supervisor which port it assigned (ingress_port: 0)."""
    for _ in range(10):
        async with SupervisorClient() as client:
            port = await own_ingress_port(client)
        if port:
            return port
        await asyncio.sleep(3)
    return None


async def _serve(args: argparse.Namespace) -> None:
    in_addon = bool(os.environ.get("SUPERVISOR_TOKEN")) and not args.dev
    if in_addon:
        port = await _ingress_port()
        if port is None:
            raise SystemExit("Supervisor did not report an ingress port")
        hosts = [BRIDGE_ADDR, "0.0.0.0"]  # second entry only if the bridge address cannot be bound
    else:
        port, hosts = args.port, ["127.0.0.1"]
    app = create_app(
        args.config,
        args.data,
        dev=not in_addon,
        supervisor=SupervisorClient if in_addon else None,
        core=fixes.CoreClient if in_addon else None,
        fix_supervisor=fixes.SupervisorAdmin if in_addon else None,
        lang=_language(args.data),
        private_dir=OPTIONS_FILE.parent if in_addon else None,
        notifier=CoreNotifier if in_addon else None,
    )
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    try:
        await refresh_rules(app)
    except Exception:  # the UI must come up even if the update check breaks
        _LOGGER.exception("rule update check failed")
    for host in hosts:
        try:
            await web.TCPSite(runner, host, port).start()
        except OSError:
            _LOGGER.warning("cannot bind %s:%s", host, port)
            continue
        _LOGGER.warning("Security Check %s listening on %s:%s", VERSION, host, port)
        break
    else:
        raise SystemExit("no address to listen on")
    await watcher.loop(app[APP])


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="security_check.web")
    parser.add_argument("--config", type=Path, default=Path("/homeassistant"))
    parser.add_argument("--data", type=Path, default=Path("/config"))
    parser.add_argument("--port", type=int, default=8098, help="only outside the add-on")
    parser.add_argument("--dev", action="store_true", help="run without Supervisor on 127.0.0.1")
    args = parser.parse_args(argv)
    handler = logging.StreamHandler()
    handler.addFilter(RedactFilter())
    logging.basicConfig(level=logging.WARNING, handlers=[handler], format="%(levelname)s %(name)s: %(message)s")
    asyncio.run(_serve(args))


if __name__ == "__main__":
    main()
