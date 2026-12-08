"""The automatic fixes. Each one reads the live state again before it changes anything."""

from __future__ import annotations

import copy
import ipaddress
import re
from typing import Any

from ..collectors.storage import short_id
from ..collectors.supervisor import _wide_networks
from ..const import ADMIN_GROUP
from ..redact import mask_agent_id, mask_name
from . import Env, Fix, Outcome, Plan, blocked
from .clients import CoreClient, FixError

USER_GROUP = "system-users"


def _yn(env: Env, flag: bool) -> str:
    return env.texts.t("ui.yes") if flag else env.texts.t("ui.no")


async def _accounts(core: CoreClient) -> list[dict[str, Any]]:
    users = await core.call("config/auth/list")
    if not isinstance(users, list):
        raise FixError("core_refused", "auth")
    return [u for u in users if isinstance(u, dict) and u.get("id") and not u.get("system_generated")]


def _account_name(env: Env, user: dict[str, Any]) -> str:
    name = str(user.get("name") or user.get("username") or "?")
    return mask_name(name) if env.anonymize else name[:80]


# ---------------------------------------------------------------- FIX-ACC-03


class LoginThreshold(Fix):
    """Lock an address after failed logins. Home Assistant restarts and tries the setting for five minutes."""

    fix_id = "FIX-ACC-03"
    keys = ("no_threshold", "ban_off")
    default, lowest, highest = 5, 3, 20
    _meta = ("created_at", "error", "error_message")

    async def _read(self, core: CoreClient) -> dict[str, Any]:
        try:
            data = await core.call("http/config")
        except FixError as err:
            if err.key == "core_refused":  # older versions keep these settings in configuration.yaml only
                raise FixError("http_not_supported") from None
            raise
        if not isinstance(data, dict) or not isinstance(data.get("stable"), dict):
            raise FixError("http_not_supported")
        return data

    def _check(self, data: dict[str, Any]) -> str:
        pending = data.get("pending")
        if isinstance(pending, dict) and pending.get("error") is None:
            return "http_pending"
        if data.get("active_config_type") != "stable":
            return "http_not_stable"
        stable = data["stable"]
        if self._active(stable):
            return "already_fixed"
        return ""

    @staticmethod
    def _active(config: dict[str, Any]) -> bool:
        threshold = config.get("login_attempts_threshold", -1)
        return isinstance(threshold, int) and threshold > 0 and bool(config.get("ip_ban_enabled", True))

    async def plan(self, env: Env) -> Plan:
        async with env.core() as core:
            data = await self._read(core)
        reason = self._check(data)
        if reason:
            return blocked(reason)
        stable = data["stable"]
        threshold = stable.get("login_attempts_threshold", -1)
        active = isinstance(threshold, int) and threshold > 0
        return Plan(
            rows=[
                {
                    "label": self.t(env, "row_threshold"),
                    "before": str(threshold) if active else env.texts.t("ui.unlimited", value=threshold),
                    "after": self.t(env, "as_entered"),
                },
                {
                    "label": self.t(env, "row_ban"),
                    "before": _yn(env, bool(stable.get("ip_ban_enabled", True))),
                    "after": _yn(env, True),
                },
            ],
            inputs=[
                {
                    "name": "threshold",
                    "type": "number",
                    "label": self.t(env, "input_threshold"),
                    "value": threshold if active else self.default,
                    "min": self.lowest,
                    "max": self.highest,
                }
            ],
            warnings=[self.t(env, "warn_restart"), self.t(env, "warn_confirm"), self.t(env, "warn_lockout")],
        )

    async def apply(self, env: Env, form: dict[str, Any]) -> Outcome:
        try:
            value = int(str(form.get("threshold", self.default)))
        except ValueError:
            raise FixError("bad_input") from None
        if not self.lowest <= value <= self.highest:
            raise FixError("bad_input")
        async with env.core() as core:
            data = await self._read(core)
            reason = self._check(data)
            if reason:
                raise FixError(reason)
            stable = data["stable"]
            # the command takes the whole configuration: everything else stays as confirmed before
            config = {key: item for key, item in stable.items() if key not in self._meta}
            config.update(login_attempts_threshold=value, ip_ban_enabled=True)
            await core.call("http/config/configure", config=config)
        old = stable.get("login_attempts_threshold", -1)
        return Outcome(
            state="pending_confirm",
            changes=[{"label": self.t(env, "row_threshold"), "before": str(old), "after": str(value)}],
            expect={"login_attempts_threshold": value},
            message="restarting",
        )

    async def confirm(self, env: Env, entry: dict[str, Any]) -> Outcome:
        expected = (entry.get("expect") or {}).get("login_attempts_threshold")
        async with env.core() as core:
            data = await self._read(core)
            pending, stable = data.get("pending"), data["stable"]
            if not isinstance(pending, dict):
                if stable.get("login_attempts_threshold") == expected and self._active(stable):
                    return Outcome(state="applied", message="confirmed")
                return Outcome(state="reverted", message="reverted")
            if pending.get("error") is not None:
                return Outcome(state="reverted", message="reverted")
            if pending.get("login_attempts_threshold") != expected:
                raise FixError("http_pending")
            if data.get("active_config_type") != "pending":
                raise FixError("not_restarted")
            await core.call("http/config/promote")
        return Outcome(state="applied", message="confirmed")


# ---------------------------------------------------------------- FIX-BAK-01


class BackupEncryption(Fix):
    """Encrypt the copies at every backup location. Needs the encryption key that is already set."""

    fix_id = "FIX-BAK-01"
    keys = ("agent_unprotected",)

    @staticmethod
    async def _read(core: CoreClient) -> tuple[bool, list[str], dict[str, Any]]:
        info = await core.call("backup/config/info")
        config = (info or {}).get("config") if isinstance(info, dict) else None
        if not isinstance(config, dict):
            raise FixError("core_refused", "backup")
        create = config.get("create_backup") or {}
        agents = config.get("agents") or {}
        used = [str(a) for a in create.get("agent_ids") or []]
        return bool(create.get("password")), used, agents

    @staticmethod
    def _open(used: list[str], agents: dict[str, Any]) -> list[str]:
        return [a for a in used if (agents.get(a) or {}).get("protected", True) is False]

    async def plan(self, env: Env) -> Plan:
        async with env.core() as core:
            has_key, used, agents = await self._read(core)
        if not has_key:
            return blocked("no_backup_key")
        targets = self._open(used, agents)
        if not targets:
            return blocked("already_fixed")
        return Plan(
            rows=[
                {"label": mask_agent_id(a), "before": self.t(env, "plain"), "after": self.t(env, "encrypted")}
                for a in targets
            ],
            warnings=[self.t(env, "warn_new_only"), self.t(env, "warn_key")],
        )

    async def apply(self, env: Env, form: dict[str, Any]) -> Outcome:
        async with env.core() as core:
            has_key, used, agents = await self._read(core)
            if not has_key:
                raise FixError("no_backup_key")
            targets = self._open(used, agents)
            if not targets:
                raise FixError("already_fixed")
            await core.call("backup/config/update", agents={a: {"protected": True} for a in targets})
            _, used, agents = await self._read(core)
            if self._open(used, agents):
                raise FixError("not_verified")
        return Outcome(
            state="applied",
            changes=[
                {"label": mask_agent_id(a), "before": self.t(env, "plain"), "after": self.t(env, "encrypted")}
                for a in targets
            ],
            # ids of backup locations can end in a serial number: only a short hash is kept
            undo={"agents": [short_id(a, "a") for a in targets]},
            message="applied",
        )

    async def undo(self, env: Env, entry: dict[str, Any]) -> Outcome:
        wanted = set((entry.get("undo") or {}).get("agents") or [])
        async with env.core() as core:
            _, used, agents = await self._read(core)
            targets = [a for a in {*used, *agents} if short_id(a, "a") in wanted]
            if not targets:
                raise FixError("undo_gone")
            await core.call("backup/config/update", agents={a: {"protected": False} for a in targets})
        return Outcome(state="undone", message="undone")


# ---------------------------------------------------------------- FIX-ACC-02


class AdminRights(Fix):
    """Turn chosen administrators into normal users. Never the owner, never the account in use."""

    fix_id = "FIX-ACC-02"
    keys = ("many_admins",)

    def _candidates(self, env: Env, users: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            u
            for u in users
            if u.get("is_active", True)
            and ADMIN_GROUP in (u.get("group_ids") or [])
            and not u.get("is_owner")
            and u["id"] != env.user_id
        ]

    async def plan(self, env: Env) -> Plan:
        async with env.core() as core:
            users = await _accounts(core)
        candidates = self._candidates(env, users)
        if not candidates:
            return blocked("no_candidates")
        return Plan(
            choices=[
                {
                    "id": short_id(u["id"], "u"),
                    "label": _account_name(env, u),
                    "before": self.t(env, "admin"),
                    "after": self.t(env, "user"),
                }
                for u in candidates
            ],
            warnings=[self.t(env, "warn_rights"), self.t(env, "warn_excluded")],
        )

    async def apply(self, env: Env, form: dict[str, Any]) -> Outcome:
        chosen = {str(item) for item in form.get("choice") or []}
        if not chosen:
            raise FixError("nothing_chosen")
        async with env.core() as core:
            targets = [u for u in self._candidates(env, await _accounts(core)) if short_id(u["id"], "u") in chosen]
            if len(targets) != len(chosen):
                raise FixError("bad_input")
            for user in targets:
                groups = [g for g in user.get("group_ids") or [] if g != ADMIN_GROUP]
                await core.call("config/auth/update", user_id=user["id"], group_ids=groups or [USER_GROUP])
            still = {u["id"] for u in self._candidates(env, await _accounts(core))}
            if still & {u["id"] for u in targets}:
                raise FixError("not_verified")
        return Outcome(
            state="applied",
            changes=[
                {"label": _account_name(env, u), "before": self.t(env, "admin"), "after": self.t(env, "user")}
                for u in targets
            ],
            undo={"users": [short_id(u["id"], "u") for u in targets]},
            message="applied",
        )

    async def undo(self, env: Env, entry: dict[str, Any]) -> Outcome:
        wanted = set((entry.get("undo") or {}).get("users") or [])
        async with env.core() as core:
            targets = [u for u in await _accounts(core) if short_id(u["id"], "u") in wanted]
            if not targets:
                raise FixError("undo_gone")
            for user in targets:
                await core.call("config/auth/update", user_id=user["id"], group_ids=[ADMIN_GROUP])
        return Outcome(state="undone", message="undone")


# ---------------------------------------------------------------- FIX-ACC-08


class InstallerAccess(Fix):
    """Limit the installer's account to the home network or switch it off. Never the account in use."""

    fix_id = "FIX-ACC-08"
    keys = ("active",)
    changes = {"local": {"local_only": True}, "off": {"is_active": False}}
    reverse = {"local": {"local_only": False}, "off": {"is_active": True}}

    @staticmethod
    def _installers(env: Env, users: list[dict[str, Any]]) -> list[dict[str, Any]]:
        roles = {str(login).casefold(): role for login, role in (env.rules.get("service_accounts") or {}).items()}

        def match(user: dict[str, Any]) -> bool:
            names = (user.get("username"), user.get("name"))
            return any(isinstance(n, str) and roles.get(n.strip().casefold()) == "installer" for n in names)

        return [u for u in users if match(u) and u.get("is_active", True) and not u.get("local_only")]

    def _candidates(self, env: Env, users: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [u for u in self._installers(env, users) if u["id"] != env.user_id]

    def _modes(self, targets: list[dict[str, Any]]) -> list[str]:
        # Home Assistant never switches the owner off
        return ["local"] if any(u.get("is_owner") for u in targets) else ["local", "off"]

    async def plan(self, env: Env) -> Plan:
        async with env.core() as core:
            users = await _accounts(core)
        candidates = self._candidates(env, users)
        if not candidates:
            return blocked("own_account" if self._installers(env, users) else "already_fixed")
        return Plan(
            rows=[
                {"label": _account_name(env, u), "before": self.t(env, "open"), "after": self.t(env, "as_chosen")}
                for u in candidates
            ],
            inputs=[
                {
                    "name": "mode",
                    "type": "select",
                    "label": self.t(env, "input_mode"),
                    "value": "local",
                    "options": [{"value": m, "label": self.t(env, f"mode_{m}")} for m in self._modes(candidates)],
                }
            ],
            warnings=[self.t(env, "warn_local"), self.t(env, "warn_off"), self.t(env, "warn_password")],
        )

    async def apply(self, env: Env, form: dict[str, Any]) -> Outcome:
        mode = str(form.get("mode") or "")
        async with env.core() as core:
            targets = self._candidates(env, await _accounts(core))
            if not targets:
                raise FixError("already_fixed")
            if mode not in self._modes(targets):
                raise FixError("bad_input")
            for user in targets:
                await core.call("config/auth/update", user_id=user["id"], **self.changes[mode])
            still = {u["id"] for u in self._candidates(env, await _accounts(core))}
            if still & {u["id"] for u in targets}:
                raise FixError("not_verified")
        return Outcome(
            state="applied",
            changes=[
                {"label": _account_name(env, u), "before": self.t(env, "open"), "after": self.t(env, f"mode_{mode}")}
                for u in targets
            ],
            undo={"users": [short_id(u["id"], "u") for u in targets], "mode": mode},
            message="applied",
        )

    async def undo(self, env: Env, entry: dict[str, Any]) -> Outcome:
        undo = entry.get("undo") or {}
        wanted, mode = set(undo.get("users") or []), undo.get("mode")
        if mode not in self.reverse:
            raise FixError("undo_gone")
        async with env.core() as core:
            targets = [u for u in await _accounts(core) if short_id(u["id"], "u") in wanted]
            if not targets:
                raise FixError("undo_gone")
            for user in targets:
                await core.call("config/auth/update", user_id=user["id"], **self.reverse[mode])
        return Outcome(state="undone", message="undone")


# ---------------------------------------------------------------- FIX-ADD-01


class SshPassword(Fix):
    """Switch off the password login of the SSH app. Only if a key is stored, otherwise the user is locked out."""

    fix_id = "FIX-ADD-01"
    keys = ("password", "password_internal")

    @staticmethod
    def _section(kind: str, options: dict[str, Any]) -> dict[str, Any]:
        if kind == "ssh":
            return options
        section = options.get("ssh")
        return section if isinstance(section, dict) else {}

    async def _apps(self, env: Env, client: Any) -> list[dict[str, Any]]:
        found = []
        for slug, kind in env.rules["addon_kinds"].items():
            if kind not in ("ssh", "ssh_community") or not re.fullmatch(r"[a-z0-9_]+", slug):
                continue
            info = await client.get(f"/addons/{slug}/info")
            if not isinstance(info, dict) or not isinstance(info.get("options"), dict):
                continue
            section = self._section(kind, info["options"])
            if info.get("state") == "started" and section.get("password"):
                found.append(
                    {
                        "slug": slug,
                        "kind": kind,
                        "name": str(info.get("name") or slug)[:80],
                        "keys": len(section.get("authorized_keys") or []),
                        "options": info["options"],
                    }
                )
        return found

    async def plan(self, env: Env) -> Plan:
        async with env.supervisor() as client:
            apps = await self._apps(env, client)
        if not apps:
            return blocked("already_fixed")
        usable = [a for a in apps if a["keys"]]
        if not usable:
            return blocked("ssh_no_keys")
        return Plan(
            rows=[
                {"label": a["name"], "before": self.t(env, "with_password"), "after": self.t(env, "keys_only", n=a["keys"])}
                for a in usable
            ],
            warnings=[self.t(env, "warn_restart"), self.t(env, "warn_no_undo")],
        )

    async def apply(self, env: Env, form: dict[str, Any]) -> Outcome:
        async with env.supervisor() as client:
            usable = [a for a in await self._apps(env, client) if a["keys"]]
            if not usable:
                raise FixError("ssh_no_keys")
            for app in usable:
                options = copy.deepcopy(app["options"])
                self._section(app["kind"], options)["password"] = ""
                await client.post(f"/addons/{app['slug']}/options", {"options": options})
                await client.post(f"/addons/{app['slug']}/restart")
                del options
            if [a for a in await self._apps(env, client) if a["keys"]]:
                raise FixError("not_verified")
        return Outcome(
            state="applied",
            changes=[
                {"label": a["name"], "before": self.t(env, "with_password"), "after": self.t(env, "keys_only", n=a["keys"])}
                for a in usable
            ],
            message="applied",
        )


# ---------------------------------------------------------------- FIX-ADD-03


class SambaAccess(Fix):
    """Set a password the user enters and limit the allowed addresses of the Samba app."""

    fix_id = "FIX-ADD-03"
    keys = ("no_password", "wide_hosts")
    min_password = 10
    max_hosts = 8

    @staticmethod
    def _slug(env: Env) -> str:
        return next((slug for slug, kind in env.rules["addon_kinds"].items() if kind == "samba"), "core_samba")

    async def _read(self, env: Env, client: Any) -> dict[str, Any]:
        info = await client.get(f"/addons/{self._slug(env)}/info")
        if not isinstance(info, dict) or not isinstance(info.get("options"), dict):
            raise FixError("supervisor_refused", "info")
        return info

    @staticmethod
    def _hosts_text(env: Env, fix: Fix, hosts: Any) -> str:
        total, wide = _wide_networks(hosts)
        return fix.t(env, "hosts_state", n=total, wide=wide)

    def _suggestion(self, env: Env, hosts: Any) -> str:
        narrow = [str(h) for h in hosts if _wide_networks([h])[1] == 0] if isinstance(hosts, list) else []
        subnet = (env.network or {}).get("subnet")
        if subnet and _wide_networks([subnet])[1] == 0 and subnet not in narrow:
            narrow.insert(0, str(subnet))
        return ", ".join(narrow[: self.max_hosts])

    def _parse_hosts(self, raw: Any) -> list[str]:
        parts = [p for p in re.split(r"[\s,;]+", str(raw or "")) if p]
        if not 1 <= len(parts) <= self.max_hosts:
            raise FixError("bad_hosts")
        hosts = []
        for part in parts:
            try:
                net = ipaddress.ip_network(part, strict=False)
            except ValueError:
                raise FixError("bad_hosts") from None
            if not net.is_private or net.is_loopback or _wide_networks([str(net)])[1]:
                raise FixError("bad_hosts")
            hosts.append(str(net) if net.num_addresses > 1 else str(net.network_address))
        return hosts

    async def plan(self, env: Env) -> Plan:
        async with env.supervisor() as client:
            options = (await self._read(env, client))["options"]
        has_password = bool(options.get("password"))
        _, wide = _wide_networks(options.get("allow_hosts"))
        if has_password and not wide:
            return blocked("already_fixed")
        plan = Plan(warnings=[self.t(env, "warn_restart"), self.t(env, "warn_clients")])
        if not has_password:
            plan.rows.append({"label": self.t(env, "row_password"), "before": self.t(env, "missing"), "after": self.t(env, "as_entered")})
            plan.inputs.append({"name": "password", "type": "password", "label": self.t(env, "input_password", n=self.min_password)})
            plan.inputs.append({"name": "password2", "type": "password", "label": self.t(env, "input_password2")})
            plan.warnings.append(self.t(env, "warn_password"))
        plan.rows.append(
            {
                "label": self.t(env, "row_hosts"),
                "before": self._hosts_text(env, self, options.get("allow_hosts")),
                "after": self.t(env, "as_entered"),
            }
        )
        plan.inputs.append(
            {
                "name": "allow_hosts",
                "type": "text",
                "label": self.t(env, "input_hosts"),
                "value": self._suggestion(env, options.get("allow_hosts")),
            }
        )
        return plan

    async def apply(self, env: Env, form: dict[str, Any]) -> Outcome:
        hosts = self._parse_hosts(form.get("allow_hosts"))
        async with env.supervisor() as client:
            info = await self._read(env, client)
            options = copy.deepcopy(info["options"])
            previous = [str(h) for h in options.get("allow_hosts") or []]
            needs_password = not options.get("password")
            changes = []
            if needs_password:
                first, second = str(form.get("password") or ""), str(form.get("password2") or "")
                if first != second:
                    raise FixError("password_mismatch")
                if len(first) < self.min_password:
                    raise FixError("password_short")
                options["password"] = first
                changes.append({"label": self.t(env, "row_password"), "before": self.t(env, "missing"), "after": self.t(env, "set")})
                del first, second
            options["allow_hosts"] = hosts
            changes.append(
                {"label": self.t(env, "row_hosts"), "before": self._hosts_text(env, self, previous), "after": ", ".join(hosts)}
            )
            slug = self._slug(env)
            await client.post(f"/addons/{slug}/options", {"options": options})
            del options
            if info.get("state") == "started":
                await client.post(f"/addons/{slug}/restart")
            after = (await self._read(env, client))["options"]
            if not after.get("password") or _wide_networks(after.get("allow_hosts"))[1]:
                raise FixError("not_verified")
        # the password is never kept; the old address list is no secret and allows the way back
        return Outcome(state="applied", changes=changes, undo={"allow_hosts": previous}, message="applied")

    async def undo(self, env: Env, entry: dict[str, Any]) -> Outcome:
        previous = (entry.get("undo") or {}).get("allow_hosts")
        if not isinstance(previous, list) or not previous:
            raise FixError("undo_gone")
        async with env.supervisor() as client:
            info = await self._read(env, client)
            options = copy.deepcopy(info["options"])
            options["allow_hosts"] = [str(h) for h in previous]
            slug = self._slug(env)
            await client.post(f"/addons/{slug}/options", {"options": options})
            del options
            if info.get("state") == "started":
                await client.post(f"/addons/{slug}/restart")
        return Outcome(state="undone", message="undone_hosts")


REGISTRY: dict[str, Fix] = {
    fix.fix_id: fix
    for fix in (LoginThreshold(), BackupEncryption(), AdminRights(), InstallerAccess(), SshPassword(), SambaAccess())
}
