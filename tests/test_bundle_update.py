"""Rule bundle: validation, signature chain, installation and the updater."""

from __future__ import annotations

import asyncio
import base64
import copy
import importlib.util
import io
import json
import tarfile
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from aiohttp import web
from conftest import NOW
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fakes import serve

from security_check import bundle, updater
from security_check.bundle import BundleError

ROOT = Path(__file__).resolve().parent.parent


def _tool(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


build_bundle = _tool("build_bundle")


@pytest.fixture(scope="module")
def keys() -> tuple[bytes, bytes]:
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return private, public


def _docs(version: str = "2099.1.1") -> dict[str, dict | list]:
    docs = {name: json.loads((ROOT / "security_check" / "security_check" / "rules_data" / name).read_text(encoding="utf-8")) for name in bundle.FILES}
    docs["rules.json"]["version"] = version
    return docs


def _archive(private: bytes, docs: dict, *, min_app: str = "0.1.0", tamper: str | None = None, extra: str | None = None) -> bytes:
    """Signed archive from documents; optional damage after signing."""
    key = serialization.load_pem_private_key(private, password=None)
    files = {name: json.dumps(doc).encode() for name, doc in docs.items()}
    manifest = {
        "version": docs["rules.json"]["version"],
        "created": "2099-01-01T00:00:00+00:00",
        "min_addon_version": min_app,
        "files": {name: __import__("hashlib").sha256(data).hexdigest() for name, data in files.items()},
    }
    files[bundle.MANIFEST] = json.dumps(manifest).encode()
    files[bundle.SIGNATURE] = base64.b64encode(key.sign(files[bundle.MANIFEST]))
    if tamper == "file":
        files["vendors.json"] = files["vendors.json"] + b" "
    if tamper == "manifest":
        files[bundle.MANIFEST] = files[bundle.MANIFEST].replace(b"2099", b"2098", 1)
    if tamper == "signature":
        files[bundle.SIGNATURE] = base64.b64encode(bytes(64))
    if extra:
        files[extra] = b"x"
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def _verify(archive: bytes, public: bytes, **kwargs):
    kwargs.setdefault("current", "2026.12.1")
    kwargs.setdefault("reference", bundle.load_image())
    return bundle.verify(bundle.read_archive(archive), key_pem=public, **kwargs)


def test_shipped_tables_are_valid():
    image = bundle.load_image()
    docs = {name: json.loads((ROOT / "security_check" / "security_check" / "rules_data" / name).read_text(encoding="utf-8")) for name in bundle.FILES}
    bundle.validate(docs, image)
    assert image["bundle"] == {"version": image["version"], "source": "image", "created": image["created"]}
    assert set(image["tables"]) == {"cve", "vendors", "defaults"}
    for entry in image["tables"]["cve"]["devices"]:  # a table entry without a source is worthless
        assert entry["source"].startswith("https://") and entry["title_de"] and entry["advice_de"]


def test_good_bundle_passes_every_step(keys):
    private, public = keys
    docs = _verify(_archive(private, _docs()), public)
    assert docs[bundle.MANIFEST]["version"] == "2099.1.1"


@pytest.mark.parametrize(
    ("damage", "reason"),
    [
        ({"tamper": "signature"}, "bad_signature"),
        ({"tamper": "manifest"}, "bad_signature"),  # the signature covers the manifest bytes
        ({"tamper": "file"}, "bad_hash"),
        ({"min_app": "99.0.0"}, "needs_newer_app"),
        ({"extra": "evil.py"}, "bad_archive"),
        ({"extra": "../outside.json"}, "bad_archive"),
    ],
)
def test_damaged_bundles_are_refused(keys, damage, reason):
    private, public = keys
    with pytest.raises(BundleError) as err:
        _verify(_archive(private, _docs(), **damage), public)
    assert err.value.reason == reason


def test_bundle_from_another_key_is_refused(keys):
    _, public = keys
    other = Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    with pytest.raises(BundleError) as err:
        _verify(_archive(other, _docs()), public)
    assert err.value.reason == "bad_signature"
    with pytest.raises(BundleError) as err:
        _verify(_archive(other, _docs()), None)
    assert err.value.reason == "no_key"


def test_older_or_same_version_is_refused(keys):
    private, public = keys
    for version in ("2026.12.1", "2026.11.9", "2025.12.30"):
        with pytest.raises(BundleError) as err:
            _verify(_archive(private, _docs(version)), public, current="2026.12.1")
        assert err.value.reason == "not_newer"
    assert _verify(_archive(private, _docs("2026.12.2")), public, current="2026.12.1")
    assert bundle.parse_version("2026.12.10") > bundle.parse_version("2026.12.9")  # numbers, not text


@pytest.mark.parametrize(
    "change",
    [
        lambda d: d["rules.json"]["thresholds"].pop("lan_max_hosts"),
        lambda d: d["rules.json"]["thresholds"].update(lan_max_hosts="many"),
        lambda d: d["rules.json"].pop("control_ports"),
        lambda d: d["rules.json"].update(login_signatures="login"),
        lambda d: d["rules.json"]["checks"].append({"id": "NEW-01", "group": "x", "needs": [], "effort": "woche", "fix": "none"}),
        lambda d: d["rules.json"]["weights"].update(critical=1000),
        lambda d: d["rules.json"]["checks"][0].update(side="both"),
        lambda d: d["cve_table.json"]["devices"].append({"id": "X", "match": {"manufacturer": "("}, "severity": "high"}),
        lambda d: d["cve_table.json"]["devices"].append(
            {"id": "X-1", "match": {"manufacturer": "a", "model": None, "sw_version_lt": "abc", "version_parse": "dotted"},
             "severity": "high", "cvss": None, "title_de": "t", "advice_de": "a", "source": "https://example.org/x"}),
        lambda d: d["cve_table.json"]["devices"].append(
            {"id": "X-2", "match": {"manufacturer": "a"}, "severity": "severe", "cvss": None, "title_de": "t",
             "advice_de": "a", "source": "https://example.org/x"}),
        lambda d: d["cve_table.json"]["devices"].append(
            {"id": "X-3", "match": {"manufacturer": "a"}, "severity": "high", "cvss": None, "title_de": "t",
             "advice_de": "a", "source": "http://example.org/plain"}),
        lambda d: d["vendors.json"].append({"vendor": "V", "domains": [], "cloud": "required", "note_de": "n"}),
        lambda d: d["defaults.json"].append({"match": {"title": None, "server": None}, "device_de": "d", "note_de": "n"}),
        lambda d: d.update({"cve_table.json": []}),
    ],
)
def test_signed_but_broken_content_is_refused(keys, change):
    """Even a correctly signed bundle must not be able to break the checks."""
    private, public = keys
    docs = _docs()
    change(docs)
    with pytest.raises(BundleError) as err:
        _verify(_archive(private, docs), public)
    assert err.value.reason == "bad_content"


def test_install_and_load_active(keys, tmp_path, monkeypatch):
    private, public = keys
    monkeypatch.setattr(bundle, "public_key", lambda: public)
    image = bundle.load_image()
    assert bundle.load_active(tmp_path)["bundle"]["source"] == "image"  # nothing installed

    docs = _docs("2099.1.1")
    docs["rules.json"]["thresholds"]["admins_high"] = 7
    files = bundle.read_archive(_archive(private, docs))
    bundle.install(files, "2099.1.1", tmp_path)
    active = bundle.load_active(tmp_path)
    assert active["bundle"] == {"version": "2099.1.1", "source": "update", "created": "2099-01-01T00:00:00+00:00"}
    assert active["thresholds"]["admins_high"] == 7 and active["tables"]["vendors"] == docs["vendors.json"]

    # the folder is reachable through the share: a changed file must not be trusted
    target = tmp_path / "rules" / "2099.1.1" / "rules.json"
    target.write_text(target.read_text(encoding="utf-8").replace('"admins_high": 7', '"admins_high": 99'), encoding="utf-8")
    assert bundle.load_active(tmp_path)["version"] == image["version"]

    # a pointer to something else falls back as well
    (tmp_path / "rules" / "current").write_text("../../etc", encoding="utf-8")
    assert bundle.load_active(tmp_path)["bundle"]["source"] == "image"


def test_install_keeps_two_versions(keys, tmp_path):
    private, _ = keys
    for version in ("2099.1.1", "2099.1.2", "2099.2.1"):
        bundle.install(bundle.read_archive(_archive(private, _docs(version))), version, tmp_path)
    (tmp_path / "rules" / "notes").mkdir()
    bundle.install(bundle.read_archive(_archive(private, _docs("2099.3.1"))), "2099.3.1", tmp_path)
    assert sorted(p.name for p in (tmp_path / "rules").iterdir()) == ["2099.2.1", "2099.3.1", "current", "notes"]
    assert (tmp_path / "rules" / "current").read_text(encoding="utf-8") == "2099.3.1"


def test_build_tool_output_verifies(keys, monkeypatch):
    private, public = keys
    monkeypatch.setattr(bundle, "public_key", lambda: public)
    archive = build_bundle.build(private, min_app="0.1.0")
    manifest = build_bundle.check(archive)
    assert manifest["version"] == bundle.load_image()["version"] and set(manifest["files"]) == set(bundle.FILES)
    names = tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz").getnames()
    assert sorted(names) == sorted([*bundle.FILES, bundle.MANIFEST, bundle.SIGNATURE])
    # what the release workflow checks
    assert build_bundle.check(archive, same_as_repo=True, expect_version=manifest["version"])["version"] == manifest["version"]
    with pytest.raises(bundle.BundleError) as refused:
        build_bundle.check(archive, expect_version="2000.1.1")
    assert refused.value.reason == "bad_version"
    other = _archive(private, _docs(manifest["version"]))  # same data, other bytes than the files in the repository
    with pytest.raises(bundle.BundleError) as refused:
        build_bundle.check(other, same_as_repo=True)
    assert refused.value.reason == "bad_content"
    assert build_bundle.main(["--verify", str(ROOT / "release" / "missing.tar.gz")]) == 1


def _release_app(payload: dict) -> web.Application:
    async def handler(request: web.Request) -> web.Response:
        payload["calls"] = payload.get("calls", 0) + 1
        if payload.get("status", 200) != 200:
            return web.Response(status=payload["status"])
        return web.Response(body=payload["archive"], content_type="application/gzip")

    app = web.Application()
    app.router.add_get("/rules-bundle.tar.gz", handler)
    return app


def test_updater_installs_once_and_survives_bad_releases(keys, tmp_path):
    private, public = keys
    image = bundle.load_image()
    payload: dict = {"archive": _archive(private, _docs("2099.1.1"))}

    async def go():
        server = await serve(_release_app(payload))
        url = str(server.make_url("/rules-bundle.tar.gz"))
        try:
            results = []
            first = await updater.check(tmp_path, image, now=NOW, url=url, key_pem=public)
            results.append(first["result"])
            # same day: no second request
            results.append((await updater.check(tmp_path, image, now=NOW + timedelta(hours=3), url=url, key_pem=public))["result"])
            calls_after_two = payload["calls"]
            # next day, release with a broken signature
            payload["archive"] = _archive(private, _docs("2099.2.1"), tamper="signature")
            results.append((await updater.check(tmp_path, image, now=NOW + timedelta(days=1), url=url, key_pem=public))["result"])
            # server down
            payload["status"] = 404
            results.append((await updater.check(tmp_path, image, now=NOW + timedelta(days=2), url=url, key_pem=public))["result"])
            # not an archive at all
            payload.update(status=200, archive=b"<html>not found</html>")
            results.append((await updater.check(tmp_path, image, now=NOW + timedelta(days=3), url=url, key_pem=public))["result"])
            return results, calls_after_two
        finally:
            await server.close()

    results, calls_after_two = asyncio.run(go())
    assert results == ["installed", "not_due", "bad_signature", "download_failed", "bad_archive"]
    assert calls_after_two == 1
    assert (tmp_path / "rules" / "current").read_text(encoding="utf-8") == "2099.1.1"  # the good one stays active
    assert not (tmp_path / "rules" / "2099.2.1").exists()
    assert updater.read_state(tmp_path)["result"] == "bad_archive"


def test_updater_without_key_never_downloads(tmp_path, monkeypatch):
    monkeypatch.setattr(bundle, "public_key", lambda: None)
    payload: dict = {"archive": b""}

    async def go():
        server = await serve(_release_app(payload))
        try:
            return await updater.check(tmp_path, bundle.load_image(), now=NOW, url=str(server.make_url("/rules-bundle.tar.gz")))
        finally:
            await server.close()

    assert asyncio.run(go())["result"] == "no_key"
    assert "calls" not in payload


def test_state_file_is_plain(tmp_path):
    assert updater.due(tmp_path, NOW) is True
    updater._write_state(tmp_path, NOW, "not_newer", None)
    assert updater.due(tmp_path, NOW + timedelta(hours=23)) is False
    assert updater.due(tmp_path, NOW + timedelta(hours=24)) is True
    (tmp_path / "rules" / "state.json").write_text("[]", encoding="utf-8")
    assert updater.read_state(tmp_path) == {} and updater.due(tmp_path, NOW) is True
    assert isinstance(NOW, datetime) and copy.copy(NOW) == NOW


def test_ui_fetches_rules_before_a_scan_when_the_option_is_on(config, keys, tmp_path, monkeypatch):
    from aiohttp.test_utils import TestClient, TestServer
    from test_scan_web import _client_app, _csrf, _wait_done

    from security_check.web.app import APP

    private, public = keys
    monkeypatch.setattr(bundle, "public_key", lambda: public)
    docs = _docs("2099.1.1")
    docs["vendors.json"] = [{"vendor": "Testcloud", "domains": ["habitron"], "cloud": "required", "country": "DE",
                             "note_de": "Steuerung über die Cloud.", "advice_de": None, "incidents": []}]
    payload: dict = {"archive": _archive(private, docs)}
    options = {"rules_update": False, "online_checks": False}

    async def go():
        release = await serve(_release_app(payload))
        app = _client_app(config, tmp_path, options_reader=lambda: options, rules_url=str(release.make_url("/rules-bundle.tar.gz")))
        try:
            async with TestClient(TestServer(app)) as client:
                html = await (await client.get("/")).text()
                assert "mit der App geliefert" in html
                page = await (await client.get("/rules")).text()
                assert "Das Nachladen ist ausgeschaltet." in page and "Online-Abfragen sind ausgeschaltet." in page
                assert "/rules-bundle.tar.gz" in page and "Jetzt nach einem neuen Regelwerk suchen" not in page
                refused = await client.post("/rules", data={"csrf": _csrf(html)}, allow_redirects=False)
                assert refused.headers["Location"] == "./rules?msg=update_off"
                await client.post("/scan", data={"csrf": _csrf(html)}, allow_redirects=False)
                first = await _wait_done(client)
                assert "calls" not in payload  # option off: no request leaves the house

                await asyncio.sleep(1.1)  # report ids have a resolution of one second
                options["rules_update"] = True
                assert "noch nicht geprüft" in await (await client.get("/rules")).text()
                await client.post("/scan", data={"csrf": _csrf(html)}, allow_redirects=False)
                second = await _wait_done(client)
                html = await (await client.get("/")).text()
                assert "Regelwerk 2099.1.1 (per Update" in html
                page = await (await client.get("/rules")).text()
                assert "neue Fassung installiert" in page and "per Update geladen" in page and "1 Hersteller" in page
                # the button on the page looks again at once; the same bundle is not newer
                again = await client.post("/rules", data={"csrf": _csrf(page)}, allow_redirects=False)
                assert again.headers["Location"] == "./rules?msg=update_not_newer"
                reports = [json.loads(await (await client.get(f"/download/{s['report_id']}/json")).text()) for s in (first, second)]
                return reports, app[APP]["rules"]["bundle"], payload["calls"]
        finally:
            await release.close()

    (before, after), active, calls = asyncio.run(go())
    assert calls == 2 and active["source"] == "update"  # one fetch before the scan, one from the button
    assert before["scanner"]["rules_source"] == "image"
    assert after["scanner"] == {**after["scanner"], "rules_version": "2099.1.1", "rules_source": "update"}
    cloud = [f for f in after["findings"] if f["check_id"] == "GEN-02" and f["status"] == "finding"]
    assert [f["key"] for f in cloud] == ["cloud"]  # the new table is in use for this very scan
