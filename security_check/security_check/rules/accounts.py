"""Accounts and login: ACC-01 .. ACC-07."""

from __future__ import annotations

from datetime import datetime

from ..model.finding import Finding
from . import Ctx, rule

_LEGACY_PROVIDERS = {"legacy_api_password"}


def _remote_reachable(ctx: Ctx) -> bool:
    cloud = ctx.facts.get("cloud") or {}
    urls = ctx.facts.get("urls") or {}
    via_cloud = bool(cloud.get("remote_enabled")) and cloud.get("logged_in") is not False
    return via_cloud or urls.get("external_url") in ("http", "https", "other")


def _password_accounts(ctx: Ctx) -> list[dict]:
    return [a for a in ctx.facts["accounts"] if a["is_active"] and a["providers"]]


@rule("ACC-01")
def mfa_per_account(ctx: Ctx) -> list[Finding]:
    if ctx.facts.get("accounts") is None:
        return [ctx.not_checked("ACC-01", "file_missing", file=".storage/auth")]
    results: list[Finding] = []
    if ctx.facts["auth_providers"].get("mfa_modules_configured") == []:
        results.append(ctx.finding("ACC-01", "mfa_disabled", "high"))
    accounts = _password_accounts(ctx)
    missing = [a for a in accounts if not a["mfa"]]
    remote = [a for a in missing if not a["local_only"]]
    local = [a for a in missing if a["local_only"]]
    reachable = _remote_reachable(ctx)
    if remote:
        results.append(
            ctx.finding(
                "ACC-01",
                "no_mfa",
                "critical" if reachable else "high",
                affected=[a["name"] for a in remote],
                n=len(remote),
                total=len(accounts),
                with_mfa=len(accounts) - len(missing),
                remote=ctx.texts.t("ui.yes") if reachable else ctx.texts.t("ui.no"),
            )
        )
    if local:
        results.append(ctx.finding("ACC-01", "no_mfa_local", "medium", affected=[a["name"] for a in local], n=len(local)))
    return results or [ctx.ok("ACC-01", total=len(accounts))]


@rule("ACC-02")
def admin_count(ctx: Ctx) -> list[Finding]:
    if ctx.facts.get("accounts") is None:
        return [ctx.not_checked("ACC-02", "file_missing", file=".storage/auth")]
    accounts = [a for a in ctx.facts["accounts"] if a["is_active"]]
    admins = [a for a in accounts if a["is_admin"]]
    if len(admins) > ctx.th["admins_medium"]:
        severity = "high" if len(admins) > ctx.th["admins_high"] else "medium"
        return [
            ctx.finding(
                "ACC-02", "many_admins", severity, affected=[a["name"] for a in admins], n=len(admins), total=len(accounts)
            )
        ]
    return [ctx.ok("ACC-02", n=len(admins))]


@rule("ACC-03")
def login_threshold(ctx: Ctx) -> list[Finding]:
    http = ctx.facts["http"]
    threshold = http["login_attempts_threshold"]
    ban = bool(http["ip_ban_enabled"])
    try:
        active = int(threshold) > 0
    except (TypeError, ValueError):
        active = False
    if active and ban:
        return [ctx.ok("ACC-03", threshold=threshold)]
    params = {
        "threshold_text": threshold if active else ctx.texts.t("ui.unlimited", value=threshold),
        "ban": ctx.texts.t("ui.yes") if ban else ctx.texts.t("ui.no"),
        "source": http["source"],
    }
    return [ctx.finding("ACC-03", "ban_off" if active else "no_threshold", "medium", **params)]


@rule("ACC-04")
def auth_providers(ctx: Ctx) -> list[Finding]:
    yaml_info = ctx.facts["yaml"]
    if yaml_info["available"] and not yaml_info["parsed"]:
        return [ctx.not_checked("ACC-04", "yaml_error")]
    configured = ctx.facts["auth_providers"].get("configured") or []
    results: list[Finding] = []
    legacy = [p["type"] for p in configured if p["type"] in _LEGACY_PROVIDERS]
    if legacy:
        results.append(ctx.finding("ACC-04", "legacy", "high", types=", ".join(legacy)))
    for provider in configured:
        if provider["type"] != "trusted_networks":
            continue
        nets = provider.get("networks", [])
        listed = ", ".join(n["network"] for n in nets) or "-"
        if any(n["public"] for n in nets):
            results.append(ctx.finding("ACC-04", "public", "critical", networks=listed))
        elif provider.get("allow_bypass_login"):
            results.append(ctx.finding("ACC-04", "bypass", "critical", networks=listed))
        else:
            # single fixed addresses are the documented, narrow use
            severity = "high" if any(n["wide"] for n in nets) else "medium"
            results.append(ctx.finding("ACC-04", "trusted_networks", severity, networks=listed))
    return results or [ctx.ok("ACC-04")]


def _days_since(ctx: Ctx, iso: str | None) -> int | None:
    try:
        stamp = datetime.fromisoformat(iso) if iso else None
    except ValueError:
        stamp = None
    if stamp is None:
        return None
    ref = ctx.now if stamp.tzinfo else ctx.now.replace(tzinfo=None)
    return max(0, (ref - stamp).days)


@rule("ACC-05")
def long_lived_tokens(ctx: Ctx) -> list[Finding]:
    tokens = ctx.facts.get("tokens")
    if tokens is None:
        return [ctx.not_checked("ACC-05", "file_missing", file=".storage/auth")]
    details = tokens["long_lived_details"]
    limit = ctx.th["token_unused_days"]
    unused = []
    for token in details:
        # a token that was never used counts from its creation
        days = _days_since(ctx, token["last_used_at"] or token["created_at"])
        if days is not None and days >= limit:
            unused.append(f"{token['client_name'] or '?'} ({token['user'] or '?'}, {days} {ctx.texts.t('ui.days')})")
    results: list[Finding] = []
    if len(details) > ctx.th["tokens_many"]:
        results.append(ctx.finding("ACC-05", "many", "medium", n=len(details), limit=ctx.th["tokens_many"]))
    if unused:
        results.append(
            ctx.finding("ACC-05", "unused", "low", affected=unused, n=len(unused), total=len(details), days=limit)
        )
    return results or [ctx.ok("ACC-05", n=len(details), days=limit)]


@rule("ACC-06")
def inactive_accounts(ctx: Ctx) -> list[Finding]:
    accounts = ctx.facts.get("accounts")
    if accounts is None:
        return [ctx.not_checked("ACC-06", "file_missing", file=".storage/auth")]
    inactive = [a["name"] for a in accounts if not a["is_active"]]
    no_login = [a["name"] for a in accounts if a["is_active"] and not a["providers"]]
    results: list[Finding] = []
    if inactive:
        results.append(ctx.finding("ACC-06", "inactive", "info", affected=inactive, n=len(inactive)))
    if no_login:
        results.append(ctx.finding("ACC-06", "no_login", "info", affected=no_login, n=len(no_login)))
    local = sum(1 for a in accounts if a["local_only"])
    return results or [ctx.ok("ACC-06", total=len(accounts), local=local)]


@rule("ACC-07")
def setup_finished(ctx: Ctx) -> list[Finding]:
    accounts = ctx.facts.get("accounts")
    if accounts is None:
        return [ctx.not_checked("ACC-07", "file_missing", file=".storage/auth")]
    done = (ctx.facts.get("onboarding") or {}).get("done", [])
    # Home Assistant itself treats the first step as done once an owner exists
    if any(a["is_owner"] for a in accounts) or "user" in done:
        return [ctx.ok("ACC-07")]
    return [ctx.finding("ACC-07", "no_owner", "critical")]
