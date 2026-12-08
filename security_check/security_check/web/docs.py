"""The app's documentation (DOCS.md) as a page: a small Markdown subset, every text escaped.

Known: headings, paragraphs, lists, tables, bold, code, links to http(s). Anything else stays text.
"""

from __future__ import annotations

import re
from html import escape
from importlib import resources
from pathlib import Path
from typing import Any

_UMLAUTS = str.maketrans({"ä": "ae", "ö": "oe", "ü": "ue", "ß": "ss"})
_INLINE = re.compile(r"\*\*(.+?)\*\*|`([^`]+)`|\[([^\]]+)\]\((https?://[^\s()]+)\)")
_HEADING = re.compile(r"(#{1,3}) +(.+)")
_ITEM = re.compile(r"(-|\d+\.) +(.+)")
_RULE = re.compile(r"\|(\s*:?-+:?\s*\|)+")


def path() -> Path:
    package = Path(str(resources.files("security_check")))
    inside = package / "DOCS.md"  # the image build copies it into the package
    return inside if inside.is_file() else package.parent / "DOCS.md"


def anchor(title: str) -> str:
    """Heading as anchor: lower case, umlauts spelled out, words joined by hyphens."""
    return re.sub(r"[^a-z0-9]+", "-", title.lower().translate(_UMLAUTS)).strip("-")


def _inline(text: str) -> str:
    out, pos = [], 0
    for match in _INLINE.finditer(text):
        out.append(escape(text[pos : match.start()]))
        bold, code, label, href = match.groups()
        if bold is not None:
            out.append(f"<b>{_inline(bold)}</b>")
        elif code is not None:
            out.append(f"<code>{escape(code)}</code>")
        else:
            out.append(f'<a href="{escape(href)}" target="_blank" rel="noopener noreferrer">{escape(label)}</a>')
        pos = match.end()
    out.append(escape(text[pos:]))
    return "".join(out)


def _cells(line: str) -> list[str]:
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def _table(rows: list[str]) -> str:
    head, body = _cells(rows[0]), [_cells(row) for row in rows[2:]]
    out = ['<div class="hb-tablewrap"><table class="hb-table hb-roomy"><thead><tr>']
    out += [f"<th>{_inline(cell)}</th>" for cell in head]
    out.append("</tr></thead><tbody>")
    for row in body:
        out.append("<tr>" + "".join(f"<td>{_inline(cell)}</td>" for cell in row) + "</tr>")
    out.append("</tbody></table></div>")
    return "".join(out)


def render(markdown: str) -> list[dict[str, Any]]:
    """Sections of the page: one per heading of level 1 or 2, each with anchor, title and body."""
    sections: list[dict[str, Any]] = []
    seen: set[str] = set()
    body: list[str] = []
    para: list[str] = []
    items: list[str] = []
    table: list[str] = []
    kind = ""

    def unique(title: str) -> str:
        name = anchor(title)
        if not name or name in seen:
            raise ValueError(f"heading without a unique anchor: {title}")
        seen.add(name)
        return name

    def flush() -> None:
        nonlocal kind
        if para:
            body.append(f"<p>{_inline(' '.join(para))}</p>")
        if items:
            body.append(f"<{kind}>" + "".join(f"<li>{_inline(item)}</li>" for item in items) + f"</{kind}>")
        if table:
            body.append(_table(table) if len(table) > 1 and _RULE.fullmatch(table[1]) else "".join(f"<p>{_inline(row)}</p>" for row in table))
        para.clear(), items.clear(), table.clear()
        kind = ""

    for raw in markdown.splitlines():
        line = raw.strip()
        heading, item = _HEADING.fullmatch(line), _ITEM.fullmatch(line)
        if not line:
            flush()
        elif heading:
            flush()
            level, title = len(heading.group(1)), heading.group(2).strip()
            if level < 3 or not sections:
                body = []
                sections.append({"anchor": unique(title), "title": title, "body": body})
            else:
                body.append(f'<h3 id="{unique(title)}">{_inline(title)}</h3>')
        elif not sections:
            continue  # text before the first heading
        elif line.startswith("|"):
            if not table:
                flush()
            table.append(line)
        elif item:
            tag = "ul" if item.group(1) == "-" else "ol"
            if kind != tag:
                flush()
            kind = tag
            items.append(item.group(2))
        elif items:
            items[-1] += " " + line  # continued list item
        else:
            if table:
                flush()
            para.append(line)
    flush()
    return [{"anchor": s["anchor"], "title": s["title"], "html": "".join(s["body"])} for s in sections]


def load() -> list[dict[str, Any]]:
    try:
        return render(path().read_text(encoding="utf-8"))
    except OSError:
        return []


def anchors(sections: list[dict[str, Any]]) -> set[str]:
    found = {s["anchor"] for s in sections}
    for s in sections:
        found.update(re.findall(r'<h3 id="([^"]+)">', s["html"]))
    return found
