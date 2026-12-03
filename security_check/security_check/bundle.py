"""Rule bundle: rules.json plus the tables for devices, vendors and factory passwords.

The image ships one bundle. A newer one can be installed from a signed archive (updater.py).
A bundle holds data only: thresholds, lists, texts of table entries. New checks need a new app version.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import logging
import os
import re
import tarfile
from importlib import resources
from pathlib import Path
from typing import Any

from .const import SEVERITIES, SIDES, VERSION

_LOGGER = logging.getLogger(__name__)

FILES = ("rules.json", "cve_table.json", "vendors.json", "defaults.json")
MANIFEST = "manifest.json"
SIGNATURE = "manifest.sig"
MAX_FILE_BYTES = 2_000_000
_BUNDLE_VERSION = re.compile(r"^(\d{4})\.(\d{1,2})\.(\d{1,4})$")
_VERSION_MODES = ("dotted", "numbers", "fritzos", "date", "none")
_CLOUD_KINDS = ("required", "optional", "none")


class BundleError(Exception):
    """A bundle was refused. reason is a short key for the UI, detail goes to the log."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


def parse_version(text: Any) -> tuple[int, int, int]:
    """Bundle version JJJJ.MM.N."""
    match = _BUNDLE_VERSION.match(str(text))
    if not match:
        raise BundleError("bad_version", str(text)[:40])
    year, month, number = (int(part) for part in match.groups())
    return year, month, number


def _dotted(text: Any) -> tuple[int, ...]:
    parts = re.findall(r"\d+", str(text))
    if not parts:
        raise BundleError("bad_version", str(text)[:40])
    return tuple(int(part) for part in parts[:6])


# ---------------------------------------------------------------- validation


def _need(condition: bool, name: str, detail: str) -> None:
    if not condition:
        raise BundleError("bad_content", f"{name}: {detail}")


def _regex(value: Any, name: str, *, optional: bool = True) -> None:
    if value is None and optional:
        return
    _need(isinstance(value, str) and 0 < len(value) <= 200, name, "pattern must be a short string")
    try:
        re.compile(value)
    except re.error as err:
        raise BundleError("bad_content", f"{name}: {err}") from err


def _text(value: Any, name: str, *, optional: bool = False, limit: int = 400) -> None:
    if value is None and optional:
        return
    _need(isinstance(value, str) and 0 < len(value) <= limit, name, "text missing or too long")


def _source(value: Any, name: str) -> None:
    _need(isinstance(value, str) and value.startswith("https://") and len(value) <= 300, name, "source must be an https URL")


def _severity(value: Any, name: str) -> None:
    _need(value in SEVERITIES[:4], name, "unknown severity")


def _match(value: Any, name: str, keys: tuple[str, ...]) -> None:
    _need(isinstance(value, dict), name, "match must be an object")
    _need(set(value) <= set(keys), name, "unknown match key")
    for key in keys:
        if key in ("sw_version_lt", "version_parse"):  # checked by the caller
            continue
        _regex(value.get(key), f"{name}.{key}")


def _validate_cve(doc: Any) -> None:
    from .tables import parse_device_version

    _need(isinstance(doc, dict), "cve_table", "must be an object")
    for section in ("devices", "homeassistant", "router_firmware"):
        _need(isinstance(doc.get(section), list), "cve_table", f"{section} must be a list")
    for number, item in enumerate(doc["devices"]):
        name = f"cve_table.devices[{number}]"
        _need(isinstance(item, dict), name, "must be an object")
        _text(item.get("id"), f"{name}.id", limit=60)
        _match(item.get("match"), f"{name}.match", ("manufacturer", "model", "hw_version", "sw_version_lt", "version_parse"))
        _regex(item["match"].get("manufacturer"), f"{name}.match.manufacturer", optional=False)
        mode = item["match"].get("version_parse", "none")
        _need(mode in _VERSION_MODES, name, "unknown version_parse")
        fixed = item["match"].get("sw_version_lt")
        if fixed is not None:
            versions = fixed if isinstance(fixed, list) else [fixed]
            _need(bool(versions) and len(versions) <= 12 and mode != "none", name, "sw_version_lt needs a version_parse")
            for version in versions:
                _need(isinstance(version, str) and parse_device_version(version, mode) is not None, name, "sw_version_lt does not parse")
        _severity(item.get("severity"), f"{name}.severity")
        _need(item.get("cvss") is None or isinstance(item["cvss"], (int, float)), name, "cvss must be a number")
        _text(item.get("title_de"), f"{name}.title_de", limit=120)
        _text(item.get("advice_de"), f"{name}.advice_de")
        _source(item.get("source"), f"{name}.source")
    for number, item in enumerate(doc["homeassistant"]):
        name = f"cve_table.homeassistant[{number}]"
        _need(isinstance(item, dict), name, "must be an object")
        _text(item.get("id"), f"{name}.id", limit=60)
        _need(item.get("component") in ("core", "supervisor", "os"), name, "unknown component")
        _need(parse_device_version(item.get("fixed_in"), "dotted") is not None, name, "fixed_in does not parse")
        _severity(item.get("severity"), f"{name}.severity")
        _text(item.get("title_de"), f"{name}.title_de", limit=120)
        _text(item.get("advice_de"), f"{name}.advice_de")
        _source(item.get("source"), f"{name}.source")
    for number, item in enumerate(doc["router_firmware"]):
        name = f"cve_table.router_firmware[{number}]"
        _need(isinstance(item, dict), name, "must be an object")
        _match(item.get("match"), f"{name}.match", ("manufacturer", "model"))
        _regex(item["match"].get("manufacturer"), f"{name}.match.manufacturer", optional=False)
        mode = item.get("version_parse", "dotted")
        _need(mode in _VERSION_MODES[:4], name, "unknown version_parse")
        _need(parse_device_version(item.get("latest"), mode) is not None, name, "latest does not parse")
        _source(item.get("source"), f"{name}.source")


def _validate_vendors(doc: Any) -> None:
    _need(isinstance(doc, list), "vendors", "must be a list")
    for number, item in enumerate(doc):
        name = f"vendors[{number}]"
        _need(isinstance(item, dict), name, "must be an object")
        _text(item.get("vendor"), f"{name}.vendor", limit=60)
        domains = item.get("domains")
        _need(isinstance(domains, list) and domains and all(isinstance(d, str) and d for d in domains), name, "domains missing")
        _need(item.get("cloud") in _CLOUD_KINDS, name, "unknown cloud kind")
        _text(item.get("country"), f"{name}.country", optional=True, limit=8)
        _text(item.get("note_de"), f"{name}.note_de")
        _text(item.get("advice_de"), f"{name}.advice_de", optional=True)
        incidents = item.get("incidents", [])
        _need(isinstance(incidents, list), name, "incidents must be a list")
        for incident in incidents:
            _need(isinstance(incident, dict) and isinstance(incident.get("year"), int), name, "incident needs a year")
            _text(incident.get("text_de"), f"{name}.incident")
            _source(incident.get("source"), f"{name}.incident.source")


def _validate_defaults(doc: Any) -> None:
    _need(isinstance(doc, list), "defaults", "must be a list")
    for number, item in enumerate(doc):
        name = f"defaults[{number}]"
        _need(isinstance(item, dict), name, "must be an object")
        _match(item.get("match"), f"{name}.match", ("title", "server"))
        _need(any(item["match"].get(key) for key in ("title", "server")), name, "needs title or server")
        _text(item.get("device_de"), f"{name}.device_de", limit=80)
        _text(item.get("note_de"), f"{name}.note_de")


def _validate_rules(doc: Any, reference: dict[str, Any] | None) -> None:
    _need(isinstance(doc, dict), "rules", "must be an object")
    parse_version(doc.get("version"))
    weights = doc.get("weights")
    _need(isinstance(weights, dict) and set(weights) == set(SEVERITIES), "rules", "weights incomplete")
    _need(all(isinstance(v, int) and 0 <= v <= 100 for v in weights.values()), "rules", "weights out of range")
    budgets = doc.get("score_budgets")
    _need(isinstance(budgets, dict) and set(budgets) == set(SEVERITIES[:4]), "rules", "score_budgets incomplete")
    _need(all(isinstance(v, int) and v >= 0 for v in budgets.values()) and sum(budgets.values()) == 100, "rules", "score_budgets must add up to 100")
    _need(all(weights[s] <= budgets[s] for s in budgets), "rules", "a weight exceeds its budget")
    if reference is None:
        return
    # The code reads these keys. An update may change values, never the shape.
    for key, value in reference.items():
        if key in ("tables", "bundle"):
            continue
        _need(key in doc, "rules", f"key {key} missing")
        _need(type(doc[key]) is type(value), "rules", f"key {key} has another type")
    for key, value in reference["thresholds"].items():
        got = doc["thresholds"].get(key)
        _need(isinstance(got, (int, float)) and not isinstance(got, bool), "rules", f"threshold {key} missing")
        _need(type(value) is not int or isinstance(got, int), "rules", f"threshold {key} must be a whole number")
    _need(
        [c.get("id") for c in doc["checks"]] == [c["id"] for c in reference["checks"]],
        "rules",
        "check catalog differs (new checks need a new app version)",
    )
    for check in doc["checks"]:
        _need(isinstance(check.get("needs"), list) and check.get("fix") in ("auto", "guided", "manual", "none"), "rules", "bad check")
        _need(check.get("side") in (None, *SIDES), "rules", "bad side")
    for name in ("secret_key_pattern", "id_key_pattern"):
        _regex(doc["yaml"].get(name), f"rules.yaml.{name}", optional=False)


def validate(docs: dict[str, Any], reference: dict[str, Any] | None = None) -> None:
    """Structure and patterns of all four files. reference: the rules the code was built with."""
    for name in FILES:
        _need(name in docs, name, "file missing")
    _validate_rules(docs["rules.json"], reference)
    _validate_cve(docs["cve_table.json"])
    _validate_vendors(docs["vendors.json"])
    _validate_defaults(docs["defaults.json"])


# ---------------------------------------------------------------- loading


def assemble(docs: dict[str, Any], source: str, created: str | None) -> dict[str, Any]:
    """One rules document the checks work with."""
    rules = docs["rules.json"]
    rules["tables"] = {
        "cve": docs["cve_table.json"],
        "vendors": docs["vendors.json"],
        "defaults": docs["defaults.json"],
    }
    rules["bundle"] = {"version": rules["version"], "source": source, "created": created or rules.get("created")}
    return rules


def load_image() -> dict[str, Any]:
    """The bundle built into this version."""
    base = resources.files("security_check") / "rules_data"
    docs = {name: json.loads((base / name).read_text(encoding="utf-8")) for name in FILES}
    return assemble(docs, "image", None)


def public_key() -> bytes | None:
    """PEM of the key that signs updates, None while no key has been issued."""
    ref = resources.files("security_check") / "keys" / "rules_pub.pem"
    try:
        return ref.read_bytes()
    except (FileNotFoundError, OSError):
        return None


# ---------------------------------------------------------------- verification


def read_archive(data: bytes) -> dict[str, bytes]:
    """Members of a bundle archive. Only the fixed file names, only plain files, never written to disk here."""
    wanted = {*FILES, MANIFEST, SIGNATURE}
    files: dict[str, bytes] = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            for member in archive:
                if member.name not in wanted or not member.isreg():
                    raise BundleError("bad_archive", f"unexpected member {member.name[:60]}")
                if member.size > MAX_FILE_BYTES:
                    raise BundleError("bad_archive", f"{member.name} too large")
                handle = archive.extractfile(member)
                if handle is None or member.name in files:
                    raise BundleError("bad_archive", member.name)
                files[member.name] = handle.read(MAX_FILE_BYTES + 1)
    except (tarfile.TarError, EOFError, OSError) as err:
        raise BundleError("bad_archive", type(err).__name__) from err
    if set(files) != wanted:
        raise BundleError("bad_archive", "files missing")
    return files


def verify(
    files: dict[str, bytes],
    *,
    key_pem: bytes | None,
    current: str,
    reference: dict[str, Any] | None,
    app_version: str = VERSION,
) -> dict[str, Any]:
    """Check a bundle in a fixed order and return its documents. Raises BundleError at the first failure."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    if not key_pem:
        raise BundleError("no_key")
    try:
        key = load_pem_public_key(key_pem)
    except (ValueError, TypeError) as err:
        raise BundleError("no_key", "public key unreadable") from err
    if not isinstance(key, Ed25519PublicKey):
        raise BundleError("no_key", "not an Ed25519 key")
    # 1. signature over the exact bytes of the manifest
    try:
        key.verify(base64.b64decode(files[SIGNATURE], validate=True), files[MANIFEST])
    except (InvalidSignature, ValueError, KeyError) as err:
        raise BundleError("bad_signature") from err
    # 2. the manifest vouches for every file
    try:
        manifest = json.loads(files[MANIFEST])
        hashes = manifest["files"]
    except (ValueError, KeyError, TypeError) as err:
        raise BundleError("bad_manifest") from err
    if not isinstance(hashes, dict) or set(hashes) != set(FILES):
        raise BundleError("bad_manifest", "file list")
    for name in FILES:
        if hashlib.sha256(files[name]).hexdigest() != hashes[name]:
            raise BundleError("bad_hash", name)
    # 3. fits this app version, 4. newer than what is in use
    try:
        if _dotted(manifest["min_addon_version"]) > _dotted(app_version):
            raise BundleError("needs_newer_app", str(manifest["min_addon_version"])[:20])
        version = parse_version(manifest["version"])
    except KeyError as err:
        raise BundleError("bad_manifest", str(err)) from err
    if version <= parse_version(current):
        raise BundleError("not_newer", str(manifest["version"]))
    # 5. content
    try:
        docs = {name: json.loads(files[name]) for name in FILES}
    except ValueError as err:
        raise BundleError("bad_content", "not JSON") from err
    validate(docs, reference)
    if docs["rules.json"]["version"] != manifest["version"]:
        raise BundleError("bad_manifest", "version differs from rules.json")
    docs[MANIFEST] = manifest
    return docs


# ---------------------------------------------------------------- installed updates


def _root(data_dir: Path) -> Path:
    return data_dir / "rules"


def install(files: dict[str, bytes], version: str, data_dir: Path) -> None:
    """Store a verified bundle and make it the active one. The pointer changes last and in one step."""
    parse_version(version)
    target = _root(data_dir) / version
    target.mkdir(parents=True, exist_ok=True)
    for name in (*FILES, MANIFEST, SIGNATURE):
        (target / name).write_bytes(files[name])
    pointer = _root(data_dir) / "current"
    temp = pointer.with_suffix(".tmp")
    temp.write_text(version, encoding="utf-8")
    os.replace(temp, pointer)
    # keep the active bundle and its predecessor
    stored = []
    for item in _root(data_dir).iterdir():
        try:
            stored.append((parse_version(item.name), item))
        except BundleError:
            continue  # not a bundle folder: leave it alone
    for _, folder in sorted(stored, key=lambda pair: pair[0], reverse=True)[2:]:
        if folder.is_dir() and folder.name != version:
            for item in folder.iterdir():
                item.unlink()
            folder.rmdir()


def load_active(data_dir: Path | None) -> dict[str, Any]:
    """Installed update if it is valid and newer than the image, otherwise the image bundle."""
    image = load_image()
    if data_dir is None:
        return image
    pointer = _root(data_dir) / "current"
    try:
        version = pointer.read_text(encoding="utf-8").strip()
        parse_version(version)
        folder = _root(data_dir) / version
        files = {name: (folder / name).read_bytes() for name in (*FILES, MANIFEST, SIGNATURE)}
    except FileNotFoundError:
        return image
    except (OSError, BundleError) as err:
        _LOGGER.warning("installed rules unreadable, using the built-in ones: %s", err)
        return image
    try:
        # verified again at every start: the folder is writable from the share
        docs = verify(files, key_pem=public_key(), current=image["version"], reference=image)
    except BundleError as err:
        if err.reason != "not_newer":
            _LOGGER.warning("installed rules refused (%s), using the built-in ones", err)
        return image
    manifest = docs.pop(MANIFEST)
    return assemble(docs, "update", manifest.get("created"))
