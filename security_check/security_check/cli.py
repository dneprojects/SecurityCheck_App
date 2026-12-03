"""Command line: python -m security_check --config <dir> --out report.html"""

from __future__ import annotations

import argparse
import json
import logging
from datetime import datetime
from pathlib import Path

from . import VERSION
from .collectors import collect
from .i18n import Texts
from .redact import RedactFilter, redact
from .report.render import build_report, render_html
from .rules import load_rules, run


def _parse_answers(pairs: list[str]) -> dict[str, str]:
    answers = {}
    for pair in pairs:
        key, sep, value = pair.partition("=")
        if not sep:
            raise argparse.ArgumentTypeError(f"expected key=value, got {pair!r}")
        answers[key.strip()] = value.strip()
    return answers


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="security_check", description="Habitron Security Check für Home Assistant")
    parser.add_argument("--config", required=True, type=Path, help="Home-Assistant-Konfigurationsordner (lokale Kopie)")
    parser.add_argument("--out", required=True, type=Path, help="Zieldatei für den HTML-Bericht")
    parser.add_argument("--json", type=Path, help="Bericht zusätzlich als JSON schreiben")
    parser.add_argument("--facts", type=Path, help="Geschwärzte Fakten als JSON schreiben (Fehlersuche)")
    parser.add_argument("--lang", default="de", choices=("de", "en"), help="Berichtssprache")
    parser.add_argument("--anonymize", action="store_true", help="Kontonamen kürzen")
    parser.add_argument(
        "--answer",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Fragebogen: third_parties, indoor_cameras, remote_access, shared_network = yes|no|unknown; audience = owner|installer",
    )
    parser.add_argument("--now", help="Zeitpunkt des Laufs (ISO 8601), für Tests")
    parser.add_argument("--version", action="version", version=VERSION)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handler = logging.StreamHandler()
    handler.addFilter(RedactFilter())
    logging.basicConfig(level=logging.WARNING, handlers=[handler], format="%(levelname)s %(name)s: %(message)s")

    config_dir: Path = args.config
    if not (config_dir / ".storage").is_dir() and not (config_dir / "configuration.yaml").is_file():
        parser.error(f"{config_dir} ist kein Home-Assistant-Konfigurationsordner")
    try:
        answers = _parse_answers(args.answer)
        now = datetime.fromisoformat(args.now) if args.now else datetime.now().astimezone()
        rules = load_rules()
        texts = Texts(args.lang)
        facts = collect(config_dir, rules, now=now, answers=answers, anonymize=args.anonymize)
    except (argparse.ArgumentTypeError, ValueError) as err:
        parser.error(str(err))

    findings = run(facts, rules, texts, now)
    report = build_report(facts, findings, rules)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(render_html(report, facts, texts), encoding="utf-8", newline="\n")
    if args.json:
        args.json.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8", newline="\n")
    if args.facts:
        args.facts.write_text(json.dumps(redact(facts), ensure_ascii=False, indent=2), encoding="utf-8", newline="\n")

    summary = report["summary"]
    print(
        f"{texts.t('ui.light_' + summary['light'])}, {summary['score']} {texts.t('ui.score')}: "
        f"{summary['findings']} {texts.t('ui.findings')}, "
        f"{summary['checks_not_checked']} {texts.t('ui.not_checked').lower()} -> {args.out}"
    )
    return 0
