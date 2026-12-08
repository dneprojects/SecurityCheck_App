"""Fix mode: every automatic fix against a stand-in Home Assistant and Supervisor, then the pages of the UI."""

from __future__ import annotations

import asyncio
import json
import re
from contextlib import asynccontextmanager

import jsonschema
import pytest
from aiohttp.test_utils import TestClient, TestServer
from conftest import HUMANS, SECRETS, write_store
from fakes import (
    ADDON_SECRETS,
    AGENT_SERIAL,
    BACKUP_KEY,
    DETAILS,
    POSTS,
    TOKEN,
    core_app,
    core_state,
    serve,
    supervisor_app,
    supervisor_data,
)

from security_check import fixes
from security_check.fixes.catalog import REGISTRY
from security_check.i18n import Texts
from security_check.web.app import APP, create_app

NETWORK = {"subnet": "192.168.1.0/24", "address": "192.168.1.10", "gateway": "192.168.1.1", "prefix": 24}


@asynccontextmanager
async def stage(rules, *, data=None, user_id=None, anonymize=False):
    """Stand-in services plus an Env that points the fixes at them."""
    state = core_state()
    core = await serve(core_app(state))
    supervisor = await serve(supervisor_app(data))
    env = fixes.Env(
        texts=Texts("de"),
        rules=rules,
        core=lambda: fixes.CoreClient(str(core.make_url("/core/websocket")).replace("http", "ws", 1), TOKEN),
        supervisor=lambda: fixes.SupervisorAdmin(str(supervisor.make_url("")), TOKEN),
        user_id=user_id,
        network=dict(NETWORK),
        anonymize=anonymize,
    )
    try:
        yield env, state, supervisor.app
    finally:
        await core.close()
        await supervisor.close()


def run(coro):
    return asyncio.run(coro)


def _error(coro) -> str:
    with pytest.raises(fixes.FixError) as caught:
        run(coro)
    return caught.value.key


# --- FIX-ACC-03 -------------------------------------------------------------

def test_login_threshold_needs_restart_and_confirmation(rules):
    fix = REGISTRY["FIX-ACC-03"]

    async def go():
        async with stage(rules) as (env, state, _):
            plan = await fix.plan(env)
            assert plan.possible and [row["before"] for row in plan.rows] == ["unbegrenzt (-1)", "ja"]
            assert plan.inputs[0]["value"] == 5 and any("startet sofort neu" in line for line in plan.warnings)

            outcome = await fix.apply(env, {"threshold": "4"})
            assert outcome.state == "pending_confirm" and outcome.expect == {"login_attempts_threshold": 4}
            sent = state["calls"][-1]
            assert sent["type"] == "http/config/configure"
            # the whole confirmed configuration goes back, without the bookkeeping fields
            assert sent["config"] == {
                "server_port": 8123, "cors_allowed_origins": ["https://cast.home-assistant.io"], "login_attempts_threshold": 4,
                "ip_ban_enabled": True, "ssl_profile": "intermediate_v6", "use_x_frame_options": True,
                "ssl_peer_certificate_remote": False,
            }
            entry = {"expect": outcome.expect}

            # Home Assistant has not restarted yet
            with pytest.raises(fixes.FixError) as early:
                await fix.confirm(env, entry)
            assert early.value.key == "not_restarted"
            # a second change must wait
            assert (await fix.plan(env)).reason == "http_pending"

            state["http"]["active_config_type"] = "pending"  # after the restart
            done = await fix.confirm(env, entry)
            assert done.state == "applied" and state["calls"][-1]["type"] == "http/config/promote"
            assert state["http"]["stable"]["login_attempts_threshold"] == 4 and state["http"]["pending"] is None
            assert (await fix.plan(env)).reason == "already_fixed"
            # confirming again, e.g. after the user did it in Home Assistant itself, is harmless
            assert (await fix.confirm(env, entry)).state == "applied"

    run(go())


def test_login_threshold_reverted_by_home_assistant(rules):
    fix = REGISTRY["FIX-ACC-03"]

    async def go():
        async with stage(rules) as (env, state, _):
            outcome = await fix.apply(env, {"threshold": "5"})
            state["http"]["pending"]["error"] = "not_promoted"
            assert (await fix.confirm(env, {"expect": outcome.expect})).state == "reverted"
            state["http"]["pending"] = None  # gone, stable still has the old value
            assert (await fix.confirm(env, {"expect": outcome.expect})).state == "reverted"

    run(go())


@pytest.mark.parametrize("value", ["2", "21", "abc", ""])
def test_login_threshold_rejects_other_values(rules, value):
    async def go():
        async with stage(rules) as (env, state, _):
            try:
                await REGISTRY["FIX-ACC-03"].apply(env, {"threshold": value})
            finally:
                assert state["calls"] == []

    assert _error(go()) == "bad_input"


def test_login_threshold_on_versions_without_the_command(rules):
    async def go():
        async with stage(rules) as (env, state, _):
            state["http_supported"] = False
            plan_error = None
            try:
                await REGISTRY["FIX-ACC-03"].plan(env)
            except fixes.FixError as err:
                plan_error = err.key
            assert plan_error == "http_not_supported"
            state["http_supported"] = True
            state["http"]["active_config_type"] = "default"
            assert (await REGISTRY["FIX-ACC-03"].plan(env)).reason == "http_not_stable"

    run(go())


# --- FIX-BAK-01 -------------------------------------------------------------

def test_backup_encryption_and_undo(rules):
    fix = REGISTRY["FIX-BAK-01"]
    agent = f"synology_dsm.{AGENT_SERIAL}"

    async def go():
        async with stage(rules) as (env, state, _):
            plan = await fix.plan(env)
            assert plan.rows == [{"label": "synology_dsm", "before": "unverschlüsselt", "after": "verschlüsselt"}]
            outcome = await fix.apply(env, {})
            assert state["backup"]["agents"][agent]["protected"] is True
            assert state["calls"][-1] == {"id": 2, "type": "backup/config/update", "agents": {agent: {"protected": True}}}
            assert outcome.state == "applied"
            assert AGENT_SERIAL not in json.dumps([outcome.changes, outcome.undo]) and BACKUP_KEY not in str(outcome)
            assert (await fix.plan(env)).reason == "already_fixed"

            undone = await fix.undo(env, {"undo": outcome.undo})
            assert undone.state == "undone" and state["backup"]["agents"][agent]["protected"] is False

            state["backup"]["create_backup"]["password"] = None
            assert (await fix.plan(env)).reason == "no_backup_key"

    run(go())


# --- FIX-ACC-02 -------------------------------------------------------------

def test_admin_rights_never_touch_owner_or_own_account(rules):
    fix = REGISTRY["FIX-ACC-02"]

    async def go():
        async with stage(rules, user_id="aaaa0004") as (env, state, _):
            plan = await fix.plan(env)
            assert [c["label"] for c in plan.choices] == ["Tom"]  # not the owner, not the account in use
            tom = plan.choices[0]["id"]
            assert re.fullmatch(r"u_[0-9a-f]{6}", tom)

            for bad in ([], ["u_000000"]):
                with pytest.raises(fixes.FixError):
                    await fix.apply(env, {"choice": bad})
            assert state["calls"] == []

            outcome = await fix.apply(env, {"choice": [tom]})
            groups = {u["name"]: u["group_ids"] for u in state["users"]}
            assert groups["Tom"] == ["system-users"]
            assert groups["Anna Beispiel"] == groups["Service Admin"] == groups["Supervisor"] == ["system-admin"]
            assert outcome.changes == [{"label": "Tom", "before": "Administrator", "after": "Benutzer"}]
            assert "aaaa0002" not in json.dumps(outcome.undo)

            await fix.undo(env, {"undo": outcome.undo})
            assert {u["name"]: u["group_ids"] for u in state["users"]}["Tom"] == ["system-admin"]

    run(go())


def test_admin_rights_without_candidates_and_anonymized(rules):
    fix = REGISTRY["FIX-ACC-02"]

    async def go():
        async with stage(rules, anonymize=True) as (env, state, _):
            assert [c["label"] for c in (await fix.plan(env)).choices] == ["Tom***", "Ser***"]
            for user in state["users"]:
                if not user["is_owner"]:
                    user["group_ids"] = ["system-users"]
            assert (await fix.plan(env)).reason == "no_candidates"

    run(go())


# --- FIX-ACC-08 -------------------------------------------------------------

def _installer() -> dict:
    return {"id": "bbbb0002", "username": "habitron_installer", "name": "Installateur", "is_owner": False, "is_active": True, "local_only": False, "system_generated": False, "group_ids": ["system-admin"]}


def test_installer_account_local_only_or_off_with_undo(rules):
    fix = REGISTRY["FIX-ACC-08"]

    async def go():
        async with stage(rules, user_id="aaaa0001") as (env, state, _):
            assert (await fix.plan(env)).reason == "already_fixed"  # no such account
            state["users"].append(_installer())
            user = state["users"][-1]
            plan = await fix.plan(env)
            assert plan.rows == [{"label": "Installateur", "before": "aktiv, Anmeldung von überall", "after": "nach Auswahl"}]
            assert [(o["value"], o["label"]) for o in plan.inputs[0]["options"]] == [("local", "nur im Heimnetz"), ("off", "abgeschaltet")]

            for bad in ({}, {"mode": "delete"}):
                with pytest.raises(fixes.FixError):
                    await fix.apply(env, bad)
            assert state["calls"] == []

            outcome = await fix.apply(env, {"mode": "local"})
            assert (user["local_only"], user["is_active"]) == (True, True)
            assert outcome.changes == [{"label": "Installateur", "before": "aktiv, Anmeldung von überall", "after": "nur im Heimnetz"}]
            assert "bbbb0002" not in json.dumps(outcome.undo)
            assert (await fix.plan(env)).reason == "already_fixed"
            await fix.undo(env, {"undo": outcome.undo})
            assert (user["local_only"], user["is_active"]) == (False, True)

            outcome = await fix.apply(env, {"mode": "off"})
            assert (user["local_only"], user["is_active"]) == (False, False)
            await fix.undo(env, {"undo": outcome.undo})
            assert user["is_active"] is True
            # nobody else was touched
            assert {call["user_id"] for call in state["calls"]} == {"bbbb0002"}

    run(go())


def test_installer_account_in_use_or_owner(rules):
    fix = REGISTRY["FIX-ACC-08"]

    async def go():
        async with stage(rules, user_id="bbbb0002") as (env, state, _):
            state["users"].append(_installer())
            assert (await fix.plan(env)).reason == "own_account"
            with pytest.raises(fixes.FixError):
                await fix.apply(env, {"mode": "off"})
            assert state["calls"] == []
        async with stage(rules, anonymize=True) as (env, state, _):
            state["users"][0].update(username="Habitron_Installer")  # the owner cannot be switched off
            plan = await fix.plan(env)
            assert plan.rows[0]["label"] == "Ann***" and [o["value"] for o in plan.inputs[0]["options"]] == ["local"]
            with pytest.raises(fixes.FixError):
                await fix.apply(env, {"mode": "off"})
            assert state["calls"] == []

    run(go())


# --- FIX-ADD-01 -------------------------------------------------------------

def test_ssh_password_off_only_with_a_key(rules):
    fix = REGISTRY["FIX-ADD-01"]

    async def go():
        async with stage(rules) as (env, _, supervisor):
            plan = await fix.plan(env)
            assert plan.rows == [{"label": "Terminal & SSH", "before": "Passwort und Schlüssel", "after": "nur Schlüssel (1 hinterlegt)"}]
            outcome = await fix.apply(env, {})
            options = supervisor[DETAILS]["core_ssh"]["options"]
            assert options["password"] == "" and options["authorized_keys"] == [ADDON_SECRETS["ssh_key"]]
            assert options["server"] == {"tcp_forwarding": True}  # everything else stays
            assert supervisor[POSTS] == [("core_ssh", "options"), ("core_ssh", "restart")]
            assert outcome.undo is None and ADDON_SECRETS["ssh_password"] not in str(outcome)
            assert (await fix.plan(env)).reason == "already_fixed"

    run(go())


def test_ssh_password_stays_without_a_key(rules):
    data = supervisor_data()
    data["addon_info"]["core_ssh"]["options"]["authorized_keys"] = []

    async def go():
        async with stage(rules, data=data) as (env, _, supervisor):
            assert (await REGISTRY["FIX-ADD-01"].plan(env)).reason == "ssh_no_keys"
            try:
                await REGISTRY["FIX-ADD-01"].apply(env, {})
            finally:
                assert supervisor[POSTS] == []

    assert _error(go()) == "ssh_no_keys"


# --- FIX-ADD-03 -------------------------------------------------------------

def test_samba_hosts_and_undo(rules):
    fix = REGISTRY["FIX-ADD-03"]

    async def go():
        async with stage(rules) as (env, _, supervisor):
            plan = await fix.plan(env)
            assert [f["name"] for f in plan.inputs] == ["allow_hosts"]  # a password is already set
            assert plan.inputs[0]["value"] == "192.168.1.0/24"
            assert plan.rows[0]["before"] == "4 Einträge, davon 4 ganze Netzbereiche"

            for bad in ("", "10.0.0.0/8", "8.8.8.8", "192.168.1.0/24, nonsense", "0.0.0.0/0"):
                with pytest.raises(fixes.FixError) as caught:
                    await fix.apply(env, {"allow_hosts": bad})
                assert caught.value.key == "bad_hosts", bad
            assert supervisor[POSTS] == []

            outcome = await fix.apply(env, {"allow_hosts": "192.168.1.0/24, 192.168.1.77"})
            options = supervisor[DETAILS]["core_samba"]["options"]
            assert options["allow_hosts"] == ["192.168.1.0/24", "192.168.1.77"]
            assert options["password"] == ADDON_SECRETS["samba_password"] and options["username"] == "homeassistant"
            assert supervisor[POSTS] == [("core_samba", "options"), ("core_samba", "restart")]
            assert outcome.undo == {"allow_hosts": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fe80::/10"]}
            assert (await fix.plan(env)).reason == "already_fixed"

            undone = await fix.undo(env, {"undo": outcome.undo})
            assert undone.message == "undone_hosts"
            assert supervisor[DETAILS]["core_samba"]["options"]["allow_hosts"][0] == "10.0.0.0/8"

    run(go())


def test_samba_password_is_entered_and_never_kept(rules):
    fix = REGISTRY["FIX-ADD-03"]
    data = supervisor_data()
    data["addon_info"]["core_samba"]["options"]["password"] = ""
    new_password = "NEW-SAMBA-PASS-never-in-log"

    async def go():
        async with stage(rules, data=data) as (env, _, supervisor):
            plan = await fix.plan(env)
            assert [f["name"] for f in plan.inputs] == ["password", "password2", "allow_hosts"]
            form = {"allow_hosts": "192.168.1.0/24", "password": new_password, "password2": new_password}
            for change, key in (({"password2": "other"}, "password_mismatch"), ({"password": "short", "password2": "short"}, "password_short")):
                with pytest.raises(fixes.FixError) as caught:
                    await fix.apply(env, {**form, **change})
                assert caught.value.key == key
            assert supervisor[POSTS] == []
            outcome = await fix.apply(env, form)
            assert supervisor[DETAILS]["core_samba"]["options"]["password"] == new_password
            assert new_password not in json.dumps([outcome.changes, outcome.undo])

    run(go())


# --- clients ----------------------------------------------------------------

def test_core_client_reports_refusals_without_the_message(rules):
    async def go():
        async with stage(rules) as (env, _, _):
            url = env.core().url
            async with env.core() as core:
                with pytest.raises(fixes.FixError) as caught:
                    await core.call("config/auth/update", user_id="ffff0001", group_ids=["system-users"])
            assert (caught.value.key, caught.value.detail) == ("core_refused", "cannot_modify_system_generated")
            with pytest.raises(fixes.FixError) as denied:
                async with fixes.CoreClient(url, "wrong-token"):
                    pass
            assert denied.value.key == "core_auth"
        with pytest.raises(fixes.FixError) as gone:
            async with fixes.CoreClient(url, TOKEN):
                pass
        assert gone.value.key == "core_unreachable"

    run(go())


def test_every_fix_of_the_catalog_has_texts_and_a_home(rules):
    texts = Texts("de")
    modes = {f"FIX-{c['id']}": c["fix"] for c in rules["checks"]}
    for fix_id, fix in REGISTRY.items():
        assert modes[fix_id] == "auto", fix_id
        assert isinstance(texts.get(f"fixes.{fix_id}.what"), str)
    for check in rules["checks"]:
        fix_id = f"FIX-{check['id']}"
        if check["fix"] == "auto":
            assert fix_id in REGISTRY, f"{fix_id} is announced as automatic"
    for key in ("FIX-ACC-01", "FIX-ACC-05", "FIX-CFG-01"):
        assert modes[key] == "guided" and isinstance(texts.get(f"fixes.{key}.steps"), list)
    # every reason and error a fix can raise has a text
    source = "".join(p.read_text(encoding="utf-8") for p in __import__("pathlib").Path(fixes.__file__).parent.glob("*.py"))
    for key in set(re.findall(r'FixError\("([a-z_]+)"', source)):
        assert texts.get(f"web.err_fix_{key}") or texts.get(f"fixes.reasons.{key}"), key
    for key in set(re.findall(r'blocked\("([a-z_]+)"\)', source)):
        assert texts.get(f"fixes.reasons.{key}"), key


# --- UI ---------------------------------------------------------------------

def _csrf(html: str) -> str:
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


async def _scan(client: TestClient) -> tuple[str, dict]:
    html = await (await client.get("/")).text()
    await client.post("/scan", data={"csrf": _csrf(html)}, allow_redirects=False)
    for _ in range(200):
        status = await (await client.get("/status")).json()
        if status["state"] != "running":
            break
        await asyncio.sleep(0.1)
    assert status["state"] == "done", status
    report_id = status["report_id"]
    return report_id, json.loads(await (await client.get(f"/download/{report_id}/json")).text())


def _finding(doc: dict, check_id: str, key: str) -> dict:
    return next(f for f in doc["findings"] if f["check_id"] == check_id and f["key"] == key)


def test_ui_fix_backup_encryption_with_log_and_undo(config, tmp_path, rules):
    async def go():
        state = core_state()
        core = await serve(core_app(state))
        supervisor = await serve(supervisor_app())
        app = create_app(
            config, tmp_path / "data", dev=True,
            core=lambda: fixes.CoreClient(str(core.make_url("/core/websocket")).replace("http", "ws", 1), TOKEN),
            fix_supervisor=lambda: fixes.SupervisorAdmin(str(supervisor.make_url("")), TOKEN),
        )
        try:
            async with TestClient(TestServer(app)) as client:
                report_id, doc = await _scan(client)
                item = _finding(doc, "BAK-01", "agent_unprotected")
                # the button sits in the card of the finding, inside the app only
                view = await (await client.get(f"/view/{report_id}")).text()
                assert "/fix/" not in view
                cards = await (await client.get(f"/report/{report_id}?embed=1")).text()
                assert f'href="../fix/{report_id}/{item["id"]}" target="_parent">Beheben</a>' in cards
                mfa = _finding(doc, "ACC-01", "no_mfa")
                assert f'href="../fix/{report_id}/{mfa["id"]}" target="_parent">Anleitung</a>' in cards
                assert cards.count('<a class="hb-btn" ') == sum(1 for f in doc["findings"] if fixes.find(f) or fixes.guide(f, Texts("de"), client.app[APP]["rules"]))
                assert 'class="hb-btn"' not in await (await client.get(f"/download/{report_id}/html")).text()
                back = await (await client.get(f"/fix/{report_id}/{mfa["id"]}")).text()
                assert f'href="../../view/{report_id}?go={mfa["id"]}"' in back
                assert f'#go-{mfa["id"]}"' in await (await client.get(f"/view/{report_id}?go={mfa["id"]}")).text()

                page = await (await client.get(f"/fix/{report_id}/{item['id']}")).text()
                assert "synology_dsm" in page and "unverschlüsselt" in page and "Jetzt ändern" in page
                assert AGENT_SERIAL not in page and BACKUP_KEY not in page

                url = f"/fix/{report_id}/{item['id']}"
                unconfirmed = await client.post(url, data={"csrf": _csrf(page)}, allow_redirects=False)
                assert unconfirmed.headers["Location"].endswith("?msg=err_fix_confirm") and state["calls"] == []
                forged = await client.post(url, data={"csrf": "x", "understood": "1"}, allow_redirects=False)
                assert forged.headers["Location"] == "../../?msg=err_form" and state["calls"] == []

                done = await client.post(url, data={"csrf": _csrf(page), "understood": "1"}, allow_redirects=False)
                assert done.headers["Location"] == "../../fixes?msg=fix_applied"
                assert state["backup"]["agents"][f"synology_dsm.{AGENT_SERIAL}"]["protected"] is True

                log_page = await (await client.get("/fixes?msg=fix_applied")).text()
                assert "Geändert und geprüft." in log_page and "Rückgängig" in log_page and "synology_dsm" in log_page
                stored = (tmp_path / "data" / "fixlog.json").read_text(encoding="utf-8")
                assert AGENT_SERIAL not in stored and BACKUP_KEY not in stored

                report = await (await client.get(f"/report/{report_id}")).text()
                assert "behoben am" in report and "nach diesem Bericht behoben" in report
                marked = json.loads(await (await client.get(f"/download/{report_id}/json")).text())
                assert _finding(marked, "BAK-01", "agent_unprotected")["fixed"]["by"] == "fix"
                assert marked["summary"] == doc["summary"]  # the report keeps its score
                schema = json.loads((__import__("pathlib").Path(fixes.__file__).parents[1] / "model" / "schema" / "report.schema.json").read_text(encoding="utf-8"))
                jsonschema.validate(marked, schema)

                entry_id = json.loads(stored)[0]["id"]
                undone = await client.post(f"/undo/{entry_id}", data={"csrf": _csrf(log_page)}, allow_redirects=False)
                assert undone.headers["Location"] == "../fixes?msg=fix_undone"
                assert state["backup"]["agents"][f"synology_dsm.{AGENT_SERIAL}"]["protected"] is False
                assert "behoben am" not in await (await client.get(f"/report/{report_id}")).text()
                again = await client.post(f"/undo/{entry_id}", data={"csrf": _csrf(log_page)}, allow_redirects=False)
                assert again.headers["Location"] == "../fixes?msg=err_fix_failed"
        finally:
            await core.close()
            await supervisor.close()

    run(go())


def test_ui_installer_account_with_choice(config, tmp_path, rules):
    from conftest import _user, edit_store

    def add(data):
        data["users"].append(_user("bbbb0002", "Installateur", admin=True))
        data["credentials"].append({"id": "cred-bbbb0002", "user_id": "bbbb0002", "auth_provider_type": "homeassistant",
                                    "auth_provider_id": None, "data": {"username": "habitron_installer"}})

    edit_store(config, "auth", add)

    async def go():
        state = core_state()
        state["users"].append(_installer())
        core = await serve(core_app(state))
        supervisor = await serve(supervisor_app())
        app = create_app(
            config, tmp_path / "data", dev=True,
            core=lambda: fixes.CoreClient(str(core.make_url("/core/websocket")).replace("http", "ws", 1), TOKEN),
            fix_supervisor=lambda: fixes.SupervisorAdmin(str(supervisor.make_url("")), TOKEN),
        )
        try:
            async with TestClient(TestServer(app)) as client:
                report_id, doc = await _scan(client)
                item = _finding(doc, "ACC-08", "active")
                url = f"/fix/{report_id}/{item['id']}"
                page = await (await client.get(url)).text()
                assert '<label for="f-mode">' in page and '<select id="f-mode" name="mode" required>' in page
                assert '<option value="local" selected>nur im Heimnetz</option>' in page
                assert '<option value="off">abgeschaltet</option>' in page
                done = await client.post(url, data={"csrf": _csrf(page), "understood": "1", "mode": "off"}, allow_redirects=False)
                assert done.headers["Location"] == "../../fixes?msg=fix_applied"
                assert state["users"][-1]["is_active"] is False
                log_page = await (await client.get("/fixes")).text()
                assert "Installateur" in log_page and "abgeschaltet" in log_page and "Rückgängig" in log_page
                entry_id = json.loads((tmp_path / "data" / "fixlog.json").read_text(encoding="utf-8"))[0]["id"]
                undone = await client.post(f"/undo/{entry_id}", data={"csrf": _csrf(log_page)}, allow_redirects=False)
                assert undone.headers["Location"] == "../fixes?msg=fix_undone"
                assert state["users"][-1]["is_active"] is True
        finally:
            await core.close()
            await supervisor.close()

    run(go())


def test_ui_login_threshold_waits_for_confirmation(config, tmp_path, rules):
    async def go():
        state = core_state()
        core = await serve(core_app(state))
        supervisor = await serve(supervisor_app())
        app = create_app(
            config, tmp_path / "data", dev=True,
            core=lambda: fixes.CoreClient(str(core.make_url("/core/websocket")).replace("http", "ws", 1), TOKEN),
            fix_supervisor=lambda: fixes.SupervisorAdmin(str(supervisor.make_url("")), TOKEN),
        )
        try:
            async with TestClient(TestServer(app)) as client:
                report_id, doc = await _scan(client)
                item = _finding(doc, "ACC-03", "no_threshold")
                url = f"/fix/{report_id}/{item['id']}"
                page = await (await client.get(url)).text()
                assert 'name="threshold"' in page and "startet sofort neu" in page
                sent = await client.post(url, data={"csrf": _csrf(page), "understood": "1", "threshold": "6"}, allow_redirects=False)
                assert sent.headers["Location"] == "../../fixes?msg=fix_restarting"
                assert "behoben am" not in await (await client.get(f"/report/{report_id}")).text()

                index = await (await client.get("/")).text()
                assert "wartet auf Bestätigung" in index
                log_page = await (await client.get("/fixes")).text()
                entry_id = json.loads((tmp_path / "data" / "fixlog.json").read_text(encoding="utf-8"))[0]["id"]
                early = await client.post(f"/confirm/{entry_id}", data={"csrf": _csrf(log_page)}, allow_redirects=False)
                assert early.headers["Location"] == "../fixes?msg=err_fix_not_restarted"

                state["http"]["active_config_type"] = "pending"
                confirmed = await client.post(f"/confirm/{entry_id}", data={"csrf": _csrf(log_page)}, allow_redirects=False)
                assert confirmed.headers["Location"] == "../fixes?msg=fix_confirmed"
                assert state["http"]["stable"]["login_attempts_threshold"] == 6
                assert "behoben am" in await (await client.get(f"/report/{report_id}")).text()
                assert "wartet auf Bestätigung" not in await (await client.get("/")).text()
        finally:
            await core.close()
            await supervisor.close()

    run(go())


def test_ui_guided_fix_with_recheck_and_no_writes_outside_the_app(config, tmp_path):
    async def go():
        app = create_app(config, tmp_path / "data", dev=True)
        async with TestClient(TestServer(app)) as client:
            report_id, doc = await _scan(client)
            mfa = _finding(doc, "ACC-01", "no_mfa")
            url = f"/fix/{report_id}/{mfa['id']}"
            page = await (await client.get(url)).text()
            assert "Zweiten Faktor einrichten" in page and 'href="/profile/security" target="_top"' in page
            assert "Erneut prüfen" in page and "Jetzt ändern" not in page

            still = await client.post(f"/recheck/{report_id}/{mfa['id']}", data={"csrf": _csrf(page)}, allow_redirects=False)
            assert still.headers["Location"].endswith("?msg=fix_recheck_open")
            write_store(config, "auth_module.totp", {"users": {uid: SECRETS["totp"] for uid in HUMANS}})
            gone = await client.post(f"/recheck/{report_id}/{mfa['id']}", data={"csrf": _csrf(page)}, allow_redirects=False)
            assert gone.headers["Location"].endswith("?msg=fix_recheck_ok")
            assert "behoben am" in await (await client.get(f"/report/{report_id}")).text()
            assert SECRETS["totp"] not in (tmp_path / "data" / "fixlog.json").read_text(encoding="utf-8")

            # outside the app nothing can be changed
            auto = _finding(doc, "BAK-01", "agent_unprotected")
            page = await (await client.get(f"/fix/{report_id}/{auto['id']}")).text()
            assert "nur in der App" in page and "Jetzt ändern" not in page
            token = _csrf(await (await client.get("/")).text())
            refused = await client.post(f"/fix/{report_id}/{auto['id']}", data={"csrf": token, "understood": "1"}, allow_redirects=False)
            assert refused.headers["Location"].endswith("?msg=err_fix_failed")
            # findings without a fix have no page
            other = next(f for f in doc["findings"] if f["status"] == "finding" and f["check_id"] == "CFG-07")
            assert (await client.get(f"/fix/{report_id}/{other['id']}")).status == 404
            assert (await client.get(f"/fix/{report_id}/F-9999")).status == 404
            assert app[APP]["core"] is None

    run(go())


def test_guide_only_for_the_variants_it_fits(rules):
    texts = Texts("de")
    base = {"check_id": "CFG-01", "status": "finding", "fix": {"fix_id": "FIX-CFG-01"}}
    assert fixes.guide({**base, "key": "plain"}, texts, rules)["recheck"] is True
    assert fixes.guide({**base, "key": "commented"}, texts, rules)
    assert fixes.guide({**base, "key": "contact"}, texts, rules) is None
    assert fixes.guide({**base, "key": "plain", "status": "ok"}, texts, rules) is None
