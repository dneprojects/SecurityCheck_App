"""Line scan for clear-text secrets (CFG-01)."""

from __future__ import annotations

import pytest

from security_check.collectors.yaml_config import collect_yaml, discover_files, scan_file

HEX32 = "0123456789abcdef0123456789abcdef"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJmYWtlIn0.c2lnbmF0dXJl"
MIXED = "Ab1" + "Zz9Qw8Er7Ty6Ui5Op4As3Df2Gh1Jk0Lm9Nb8Vc7Xz6"


def _kinds(tmp_path, rules, text: str) -> list[tuple[str, str]]:
    path = tmp_path / "test.yaml"
    path.write_text(text, encoding="utf-8")
    return [(hit["key"], hit["kind"]) for hit in scan_file(path, "test.yaml", rules)]


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("password: hunter22", [("password", "plain")]),
        ("  api_key: 'abcd1234'", [("api_key", "plain")]),
        ("  - client_secret: abcdef12", [("client_secret", "plain")]),
        ("mqtt_password: geheim99", [("mqtt_password", "plain")]),
        ("access_token: abcdefgh", [("access_token", "plain")]),
        ("apikey: abcdefgh", [("apikey", "plain")]),
        (f"something: {JWT}", [("something", "token_value")]),
        (f"custom: {HEX32}", [("custom", "token_value")]),
        (f"custom: {MIXED}", [("custom", "token_value")]),
        ("# password: hunter22", [("password", "commented")]),
        (f"#   access_token: {MIXED}", [("access_token", "commented")]),
        ('number: "+4915112345678"', [("number", "phone")]),
        ("  - +49 151 1234 5678", [("-", "phone")]),
        ("  - someone@example.org", [("-", "email")]),
    ],
)
def test_detected(tmp_path, rules, line, expected):
    assert _kinds(tmp_path, rules, line + "\n") == expected


@pytest.mark.parametrize(
    "line",
    [
        "password: !secret mqtt_password",
        "password: !env_var MQTT_PASSWORD",
        "token: !input my_token",
        "api_key: \"{{ states('input_text.key') }}\"",
        "password:",
        "password: ''",
        "pin: 17",
        "token: true",
        f"device_id: {HEX32}",
        f"entity_id: {HEX32}",
        f"webhook_id: {HEX32}",
        f"  - {HEX32}",
        "name: Wohnzimmer",
        "url: http://192.168.1.5:8080/api",
        "passive: true",
        "tokenizer: simple",
        "icon: mdi:key",
        "# A comment about the password policy",
        "#number: +4915112345678",
        "version: 2026.11.3",
    ],
)
def test_not_detected(tmp_path, rules, line):
    assert _kinds(tmp_path, rules, line + "\n") == []


def test_hit_carries_no_value(tmp_path, rules):
    path = tmp_path / "test.yaml"
    path.write_text("a: 1\npassword: hunter22 # note\n", encoding="utf-8")
    hits = scan_file(path, "test.yaml", rules)
    assert hits == [{"file": "test.yaml", "line": 2, "key": "password", "kind": "plain", "length": 8}]


def test_includes_are_followed_and_secrets_yaml_is_skipped(tmp_path, rules):
    root = tmp_path / "config"
    (root / "packages").mkdir(parents=True)
    (root / "configuration.yaml").write_text(
        "sensor: !include sensors.yaml\n"
        "homeassistant:\n  packages: !include_dir_named packages\n"
        "bad: !include secrets.yaml\n"
        "outside: !include ../outside.yaml\n",
        encoding="utf-8",
    )
    (root / "sensors.yaml").write_text("- platform: rest\n  password: hunter22\n", encoding="utf-8")
    (root / "packages" / "one.yaml").write_text("thing:\n  api_key: abcdefgh\n", encoding="utf-8")
    (root / "secrets.yaml").write_text("password: realsecret\n", encoding="utf-8")
    (root / "scripts.yaml").write_text("x:\n  token: abcdefgh\n", encoding="utf-8")
    (tmp_path / "outside.yaml").write_text("password: outside99\n", encoding="utf-8")

    names = sorted(p.relative_to(root).as_posix() for p in discover_files(root, 500, 2_000_000))
    assert names == ["configuration.yaml", "packages/one.yaml", "scripts.yaml", "sensors.yaml"]

    facts = collect_yaml(root, rules)
    assert facts["yaml"]["parsed"] is True
    assert facts["yaml"]["secrets_yaml_exists"] is True
    assert sorted((h["file"], h["key"]) for h in facts["yaml_findings"]) == [
        ("packages/one.yaml", "api_key"),
        ("scripts.yaml", "token"),
        ("sensors.yaml", "password"),
    ]


def test_missing_configuration_yaml(tmp_path, rules):
    facts = collect_yaml(tmp_path, rules)
    assert facts["yaml"]["available"] is False
    assert facts["yaml_findings"] == []
