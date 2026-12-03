"""Reads the YAML configuration.

Two passes: a line scan for clear-text secrets (stores key, line, kind, length,
never the value) and a structured parse for the few settings the rules need.
secrets.yaml is never opened.
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any

import yaml

from .storage import proxy_flags

_INCLUDE = re.compile(r"!include(_dir_(?:list|named|merge_list|merge_named))?\s+[\"']?([^\s\"'#]+)")
_LINE = re.compile(
    r"^\s*(?P<comment>#+\s*)?(?:-\s+)?(?P<key>[A-Za-z_][\w-]*)\s*:\s+(?P<value>\S.*?)\s*$"
)
_ITEM = re.compile(r"^\s*(?P<comment>#+\s*)?-\s+(?P<value>[^\s#].*?)\s*$")
_TOKEN_VALUE = re.compile(
    r"^(?:eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_.-]{8,}"
    r"|[0-9a-fA-F]{32,}"
    r"|(?=[A-Za-z0-9+/_-]*[a-z])(?=[A-Za-z0-9+/_-]*[A-Z])(?=[A-Za-z0-9+/_-]*\d)[A-Za-z0-9+/_-]{40,}={0,2})$"
)
_PHONE = re.compile(r"^(?:\+|00)\d[\d\s/-]{7,17}$")
_EMAIL = re.compile(r"^[\w.+-]+@[\w-]+(?:\.[\w-]+)+$")
_SKIP_PREFIX = ("!secret", "!env_var", "!input", "!include")
_SKIP_LITERAL = {"|", ">", "|-", ">-", "|+", ">+", "true", "false", "null", "none", "~", "on", "off", "yes", "no"}
_FIXED_FILES = ("automations.yaml", "scripts.yaml", "scenes.yaml")


def _clean(value: str) -> str:
    """Strip a trailing comment and surrounding quotes."""
    if value[:1] in "\"'":
        end = value.find(value[0], 1)
        return value[1:end] if end > 0 else value[1:]
    return re.split(r"\s+#", value, maxsplit=1)[0].strip()


def discover_files(config_dir: Path, max_files: int, max_bytes: int) -> list[Path]:
    """configuration.yaml, everything it includes, and the standard UI-managed files."""
    root = config_dir / "configuration.yaml"
    found: list[Path] = []
    seen: set[Path] = set()
    queue = [root] + [config_dir / name for name in _FIXED_FILES]
    while queue and len(found) < max_files:
        path = queue.pop(0)
        try:
            resolved = path.resolve()
        except OSError:
            continue
        if resolved in seen or not path.is_file() or path.name == "secrets.yaml":
            continue
        # stay inside the config directory
        if config_dir.resolve() not in resolved.parents:
            continue
        seen.add(resolved)
        if path.stat().st_size > max_bytes:
            continue
        found.append(path)
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for is_dir, target in _INCLUDE.findall(text):
            ref = path.parent / target
            if is_dir:
                if ref.is_dir():
                    queue.extend(sorted(ref.rglob("*.yaml")))
            else:
                queue.append(ref)
    return found


def scan_file(path: Path, rel: str, rules: dict[str, Any]) -> list[dict[str, Any]]:
    """Line scan of one file. Values are inspected but not returned."""
    secret_key = re.compile(rules["yaml"]["secret_key_pattern"])
    id_key = re.compile(rules["yaml"]["id_key_pattern"])
    min_len = rules["thresholds"]["yaml_min_value_length"]
    hits: list[dict[str, Any]] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return hits
    for number, line in enumerate(lines, 1):
        match = _LINE.match(line)
        key = ""
        if match:
            key = match["key"]
            value = _clean(match["value"])
        else:
            match = _ITEM.match(line)
            if not match:
                continue
            value = _clean(match["value"])
        commented = bool(match["comment"])
        if (
            len(value) < min_len
            or value.lower() in _SKIP_LITERAL
            or value.startswith(_SKIP_PREFIX)
            or "{{" in value
            or "{%" in value
        ):
            continue
        kind = None
        if key and secret_key.search(key):
            kind = "plain"
        elif key and not id_key.search(key) and _TOKEN_VALUE.match(value):
            kind = "token_value"
        elif _PHONE.match(value):
            kind = "phone"
        elif _EMAIL.match(value):
            kind = "email"
        if kind is None:
            continue
        if commented:
            if kind in ("phone", "email"):
                continue
            kind = "commented"
        hits.append({"file": rel, "line": number, "key": key or "-", "kind": kind, "length": len(value)})
    return hits


_SECRET_REF = re.compile(r"^[^#]*!secret[ ]+[A-Za-z0-9_-]")


def count_secret_refs(path: Path) -> int:
    """Lines that take a value from secrets.yaml. Only the count is used."""
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return 0
    return sum(1 for line in lines if _SECRET_REF.match(line))


class _Secret:
    """Placeholder for !secret; never resolved."""


def _make_loader(base: Path, config_dir: Path, depth: int) -> type[yaml.SafeLoader]:
    class Loader(yaml.SafeLoader):
        pass

    def include(loader: yaml.SafeLoader, node: yaml.Node) -> Any:
        return _load(base / str(loader.construct_scalar(node)), config_dir, depth + 1)

    def include_dir(mode: str):
        def construct(loader: yaml.SafeLoader, node: yaml.Node) -> Any:
            folder = base / str(loader.construct_scalar(node))
            files = sorted(folder.rglob("*.yaml")) if folder.is_dir() else []
            docs = [(f, _load(f, config_dir, depth + 1)) for f in files if f.name != "secrets.yaml"]
            if mode == "named":
                return {f.stem: d for f, d in docs}
            if mode == "merge_named":
                merged: dict[str, Any] = {}
                for _, doc in docs:
                    if isinstance(doc, dict):
                        merged.update(doc)
                return merged
            if mode == "merge_list":
                return [x for _, doc in docs if isinstance(doc, list) for x in doc]
            return [d for _, d in docs]

        return construct

    Loader.add_constructor("!secret", lambda loader, node: _Secret())
    Loader.add_constructor("!include", include)
    for mode in ("list", "named", "merge_list", "merge_named"):
        Loader.add_constructor(f"!include_dir_{mode}", include_dir(mode))
    # any other tag (!env_var, !input, ...) becomes None
    Loader.add_multi_constructor("!", lambda loader, suffix, node: None)
    return Loader


def _load(path: Path, config_dir: Path, depth: int = 0) -> Any:
    if depth > 5 or path.name == "secrets.yaml" or not path.is_file():
        return None
    try:
        if config_dir.resolve() not in path.resolve().parents:
            return None
    except OSError:
        return None
    with path.open(encoding="utf-8", errors="replace") as fh:
        return yaml.load(fh, Loader=_make_loader(path.parent, config_dir, depth))  # noqa: S506 - SafeLoader subclass


def _find_key(node: Any, key: str) -> list[Any]:
    """All values stored under a key anywhere in the tree."""
    found: list[Any] = []
    if isinstance(node, dict):
        for k, v in node.items():
            if k == key:
                found.append(v)
            found.extend(_find_key(v, key))
    elif isinstance(node, (list, tuple)):
        for v in node:
            found.extend(_find_key(v, key))
    return found


# EZSP decision bitmask (bellows EzspDecisionBitmask)
_EZSP_POLICY_BITS = {"ALLOW_UNSECURED_REJOINS": 0x0002, "SEND_KEY_IN_CLEAR": 0x0004}


def _policy_flag(zha: Any, name: str) -> bool:
    """One bit of the ZHA trust center policy, given as number or as flag names."""
    for value in _find_key(zha, "TRUST_CENTER_POLICY"):
        if isinstance(value, bool):
            continue
        if isinstance(value, int) and value & _EZSP_POLICY_BITS[name]:
            return True
        if isinstance(value, str) and name in value.upper():
            return True
    return False


def _network_info(raw: Any) -> dict[str, Any]:
    text = str(raw)
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return {"network": text, "public": False, "wide": False}
    public = not net.is_private or net.prefixlen == 0
    wide = net.num_addresses > 1
    return {"network": str(net), "public": public, "wide": wide}


def _auth_providers(section: Any) -> list[dict[str, Any]] | None:
    """Configured auth providers; None means the default provider is used."""
    if not isinstance(section, list):
        return None
    result = []
    for item in section:
        if not isinstance(item, dict):
            continue
        entry: dict[str, Any] = {"type": str(item.get("type", ""))}
        if entry["type"] == "trusted_networks":
            nets = item.get("trusted_networks") or []
            entry["networks"] = [_network_info(n) for n in nets if not isinstance(n, _Secret)]
            entry["allow_bypass_login"] = bool(item.get("allow_bypass_login"))
            entry["trusted_users"] = bool(item.get("trusted_users"))
        result.append(entry)
    return result


def collect_yaml(config_dir: Path, rules: dict[str, Any]) -> dict[str, Any]:
    """Facts from the YAML configuration."""
    out: dict[str, Any] = {
        "yaml": {
            "available": (config_dir / "configuration.yaml").is_file(),
            "parsed": False,
            "error": None,
            "files_scanned": 0,
            "secrets_yaml_exists": (config_dir / "secrets.yaml").is_file(),
            "secret_refs": 0,
        },
        "yaml_findings": [],
        "auth_providers_configured": None,
        "mfa_modules_configured": None,
        "http_yaml": None,
        "unsecured_rejoins": None,
        "key_in_clear": None,
    }
    if not out["yaml"]["available"]:
        return out

    files = discover_files(config_dir, rules["yaml"]["max_files"], rules["yaml"]["max_file_bytes"])
    out["yaml"]["files_scanned"] = len(files)
    for path in files:
        rel = path.relative_to(config_dir).as_posix()
        out["yaml_findings"].extend(scan_file(path, rel, rules))
        out["yaml"]["secret_refs"] += count_secret_refs(path)

    try:
        doc = _load(config_dir / "configuration.yaml", config_dir)
    except (yaml.YAMLError, OSError, RecursionError) as err:
        out["yaml"]["error"] = type(err).__name__
        return out
    if not isinstance(doc, dict):
        out["yaml"]["error"] = "not a mapping"
        return out
    out["yaml"]["parsed"] = True

    # top-level sections, overlaid by packages
    sections: list[dict[str, Any]] = [doc]
    core = doc.get("homeassistant") if isinstance(doc.get("homeassistant"), dict) else {}
    packages = core.get("packages")
    if isinstance(packages, dict):
        sections.extend(p for p in packages.values() if isinstance(p, dict))

    out["auth_providers_configured"] = _auth_providers(core.get("auth_providers"))
    mfa = core.get("auth_mfa_modules")
    if isinstance(mfa, list):
        out["mfa_modules_configured"] = [str(m.get("type", "")) for m in mfa if isinstance(m, dict)]

    rejoin = clear_key = False
    for section in sections:
        http = section.get("http")
        if isinstance(http, dict) and out["http_yaml"] is None:
            in_secrets = isinstance(http.get("trusted_proxies"), _Secret)
            proxies = proxy_flags(None if in_secrets else http.get("trusted_proxies"))
            if in_secrets:
                proxies["count"] = 1  # set, but kept in secrets.yaml
            out["http_yaml"] = {
                "login_attempts_threshold": http.get("login_attempts_threshold", -1),
                "ip_ban_enabled": http.get("ip_ban_enabled", True),
                "use_x_forwarded_for": bool(http.get("use_x_forwarded_for", False)),
                "trusted_proxies_count": proxies["count"],
                "trusted_proxies_any": proxies["any"],
                "trusted_proxies_wide": proxies["wide"],
                "use_x_frame_options": bool(http.get("use_x_frame_options", True)),
                "cors_any_origin": "*" in (http.get("cors_allowed_origins") or []),
                "ssl_certificate_set": bool(http.get("ssl_certificate")),
                "server_port": http.get("server_port", 8123),
            }
        if "zha" in section:
            rejoin = rejoin or _policy_flag(section["zha"], "ALLOW_UNSECURED_REJOINS")
            clear_key = clear_key or _policy_flag(section["zha"], "SEND_KEY_IN_CLEAR")
    out["unsecured_rejoins"] = rejoin
    out["key_in_clear"] = clear_key
    del doc, sections
    return out
