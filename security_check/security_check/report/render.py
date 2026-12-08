"""Builds the report document and renders it to standalone HTML."""

from __future__ import annotations

import base64
from importlib import resources
from typing import Any

from jinja2 import ChainableUndefined, Environment, PackageLoader, select_autoescape
from markupsafe import Markup

from ..const import EFFORTS, SCHEMA_VERSION, SEVERITIES, SIDES
from ..i18n import Texts
from ..model.finding import Finding
from ..redact import redact, redact_text
from ..rules import device_names
from ..scoring import summarize


def build_report(facts: dict[str, Any], findings: list[Finding], rules: dict[str, Any]) -> dict[str, Any]:
    """Machine-readable report; redacted as a whole before it leaves."""
    report = {
        "schema_version": SCHEMA_VERSION,
        "scan_id": facts["scan_id"],
        "scanner": facts["scanner"],
        "mode": facts["mode"],
        "sources": facts["sources"],
        "anonymized": facts["anonymized"],
        "instance": facts["instance"],
        "questionnaire": facts["questionnaire"],
        "summary": summarize(
            findings,
            len(rules["checks"]),
            rules["score_budgets"],
            green_min=rules["thresholds"]["light_green_min"],
            yellow_min=rules["thresholds"]["light_yellow_min"],
            inside_factor=rules["thresholds"]["inside_factor"],
            inside_factor_open=rules["thresholds"]["inside_factor_open"],
        ),
        "findings": [f.to_dict() for f in findings],
    }
    return redact(report)


def _finalize(value: Any) -> Any:
    """Last filter: every rendered string passes the redaction patterns."""
    if isinstance(value, Markup):
        return value
    if isinstance(value, str):
        return redact_text(value)
    return value


def _asset(name: str) -> bytes:
    return (resources.files("security_check") / "report" / "static" / name).read_bytes()


def _sorted_by_severity(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(items, key=lambda f: (SEVERITIES.index(f["severity"]), f["check_id"]))


def _merge_measures(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One line per distinct recommendation, with all checks that ask for it."""
    merged: dict[str, dict[str, Any]] = {}
    for item in items:
        row = merged.setdefault(
            item["recommendation"],
            {"recommendation": item["recommendation"], "key": f"{item['check_id']}:{item['key']}", "ids": []},
        )
        if item["check_id"] not in row["ids"]:
            row["ids"].append(item["check_id"])
    return list(merged.values())


def render_html(
    report: dict[str, Any], facts: dict[str, Any], texts: Texts, actions: dict[str, dict[str, str]] | None = None
) -> str:
    """The report as one page. actions: finding id -> href and label of a button in its card (inside the app only)."""
    env = Environment(
        loader=PackageLoader("security_check", "report/templates"),
        autoescape=select_autoescape(default=True, default_for_string=True),
        finalize=_finalize,
        undefined=ChainableUndefined,  # a report of an older version lacks newer fields
        trim_blocks=True,
        lstrip_blocks=True,
    )
    findings = report["findings"]
    open_all = _sorted_by_severity([f for f in findings if f["status"] == "finding"])
    open_findings = [f for f in open_all if f["severity"] != "info"]
    notes = [f for f in open_all if f["severity"] == "info"]
    summary = report["summary"]

    lines = []
    if summary["findings"]:
        lines.append(
            texts.t("ui.sum_findings", n=summary["findings"], critical=summary["counts"]["critical"], high=summary["counts"]["high"])
        )
    else:
        lines.append(texts.t("ui.sum_no_findings"))
    checked = summary["checks_ok"] + summary["checks_with_finding"]
    lines.append(texts.t("ui.sum_checked", ok=summary["checks_ok"], checked=checked))
    lines.append(texts.t("ui.sum_not_checked", n=summary["checks_not_checked"], total=summary["checks_total"]))

    measures = [
        (effort, _merge_measures([f for f in open_findings if f["effort"] == effort]))
        for effort in EFFORTS
    ]
    checked_ids = sorted({f["check_id"] for f in findings if f["status"] in ("ok", "finding")})
    limits = [
        {"id": cid, "name": texts.t(f"checks.{cid}.name"), "limits": texts.get(f"checks.{cid}.limits")}
        for cid in checked_ids
        if texts.get(f"checks.{cid}.limits")
    ]
    extra = [src for src in ("supervisor", "host_net", "lan", "router") if src in report["sources"]]
    scope = ", ".join(texts.t(f"ui.src_{src}") for src in ["files", *extra])
    method_lines = [texts.t(f"ui.method_{src}") for src in extra]
    router = facts.get("router") or {}
    names = device_names(facts)
    mappings = [
        {**m, "source": source, "name": names.get(m["internal_client"], "")}
        for source in ("igd", "tr064")
        for m in ((router.get(source) or {}).get("mappings") or [])
    ]
    logo = "data:image/png;base64," + base64.b64encode(_asset("habitron_logo.png")).decode("ascii")

    template = env.get_template("report.html.j2")
    return template.render(
        lang=texts.lang,
        t=texts.t,
        yn=lambda flag: texts.t("ui.yes") if flag else texts.t("ui.no"),
        check_name=lambda cid: texts.t(f"checks.{cid}.name"),
        hb_css=(resources.files("security_check") / "web" / "templates" / "habitron-ui.css").read_text(encoding="utf-8"),
        css=_asset("report.css").decode("utf-8"),
        logo=logo,
        report=report,
        facts=redact(facts),
        s=summary,
        severities=SEVERITIES,
        sides=SIDES,
        summary_lines=lines,
        top=open_findings[:3],
        open_findings=open_findings,
        notes=notes,
        measures=[(effort, items) for effort, items in measures if items],
        passed=[f for f in findings if f["status"] == "ok"],
        not_checked=[f for f in findings if f["status"] == "not_checked"],
        not_applicable=[f for f in findings if f["status"] == "not_applicable"],
        limits=limits,
        scope=scope,
        method_lines=method_lines,
        mappings=mappings,
        names=names,
        actions=actions or {},
        fixed_count=sum(1 for f in open_all if f.get("fixed")),
        accepted_count=sum(len(f.get("accepted") or []) for f in open_all),
        day=lambda iso: f"{iso[8:10]}.{iso[5:7]}.{iso[0:4]}",
        service=lambda key: texts.t(f"services.{key}") if texts.get(f"services.{key}") else key,
    )
