"""The app's documentation (DOCS.md) as a page: a small Markdown subset, every text escaped.

Known: headings, paragraphs, lists, tables, bold, code, links to http(s) and to an anchor of the page.
For the handbook frame of Habitron UI (body.hb-doc) also:

- ``<!-- bild: name | Beschriftung -->`` on a line of its own: the picture web/static/doc-name.png,
  loaded from ./static/doc-name.png (``bild-telefon`` for a phone picture; phone pictures in a row
  stand side by side). Home Assistant shows DOCS.md too and hides the comment.
- ``In der App: …`` as a paragraph: where the place is in the app.
- ``1. Schritt → Ergebnis``: a numbered list with such items is a list of steps, the result in a line
  of its own.
- ``<kbd>F1</kbd>``: a key.
- in the section ``Glossar``: ``- **Begriff** (Plural, …): Erklärung`` as a glossary entry.

Anything else stays text.
"""

from __future__ import annotations

import re
from html import escape
from importlib import resources
from pathlib import Path
from typing import Any

_UMLAUTS = str.maketrans({"ä": "ae", "ö": "oe", "ü": "ue", "ß": "ss"})
_INLINE = re.compile(r"\*\*(.+?)\*\*|`([^`]+)`|\[([^\]]+)\]\((https?://[^\s()]+|#[a-z0-9-]+)\)|<kbd>([^<>]{1,20})</kbd>")
_HEADING = re.compile(r"(#{1,3}) +(.+)")
_ITEM = re.compile(r"(-|\d+\.) +(.+)")
_RULE = re.compile(r"\|(\s*:?-+:?\s*\|)+")
_PICTURE = re.compile(r"<!-- *bild(-telefon)?: *([a-z0-9-]+) *\| *(.+?) *-->")
_THEN = " → "
_WHERE = "In der App:"
_TERM = re.compile(r"\*\*([^*]+)\*\*(?: *\(([^)]+)\))?: *(.+)")
GLOSSARY = "Glossar"


def path() -> Path:
    package = Path(str(resources.files("security_check")))
    inside = package / "DOCS.md"  # the image build copies it into the package
    return inside if inside.is_file() else package.parent / "DOCS.md"


def picture_path(name: str) -> Path:
    return Path(str(resources.files("security_check"))) / "web" / "static" / f"doc-{name}.png"


def anchor(title: str) -> str:
    """Heading as anchor: lower case, umlauts spelled out, words joined by hyphens."""
    return re.sub(r"[^a-z0-9]+", "-", title.lower().translate(_UMLAUTS)).strip("-")


def _inline(text: str) -> str:
    out, pos = [], 0
    for match in _INLINE.finditer(text):
        out.append(escape(text[pos : match.start()]))
        bold, code, label, href, key = match.groups()
        if bold is not None:
            out.append(f"<b>{_inline(bold)}</b>")
        elif code is not None:
            out.append(f"<code>{escape(code)}</code>")
        elif key is not None:
            out.append(f"<kbd>{escape(key)}</kbd>")
        elif href.startswith("#"):
            out.append(f'<a href="{href}">{escape(label)}</a>')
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


def _picture(phone: bool, name: str, caption: str) -> str:
    """A screenshot as figure.hb-shot; the page loads the picture from the app."""
    data = picture_path(name).read_bytes()
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError(f"picture is no PNG: {name}")
    width, height = int.from_bytes(data[16:20], "big"), int.from_bytes(data[20:24], "big")
    src = f"./static/doc-{name}.png"
    cls = "hb-shot hb-phone" if phone else "hb-shot"
    cap = escape(caption)
    return f'<figure class="{cls}"><img src="{src}" width="{width}" height="{height}" alt="{cap}"><figcaption>{_inline(caption)}</figcaption></figure>'


def _items(kind: str, items: list[str]) -> str:
    if kind == "ol" and any(_THEN in item for item in items):
        out = []
        for item in items:
            step, _, then = item.partition(_THEN)
            out.append(f"<li>{_inline(step)}" + (f'<span class="hb-then">{_inline(then)}</span>' if then else "") + "</li>")
        return '<ol class="hb-howto">' + "".join(out) + "</ol>"
    return f"<{kind}>" + "".join(f"<li>{_inline(item)}</li>" for item in items) + f"</{kind}>"


def _glossary(items: list[str]) -> str:
    out = ['<dl class="hb-glossary">']
    for item in items:
        term = _TERM.fullmatch(item)
        if not term:
            raise ValueError(f"glossary entry without **term**: {item}")
        name, terms, text = term.groups()
        extra = f' data-terms="{escape(terms)}"' if terms else ""
        out.append(f'<dt id="g-{anchor(name)}"{extra}>{escape(name)}</dt><dd>{_inline(text)}</dd>')
    out.append("</dl>")
    return "".join(out)


def render(markdown: str) -> list[dict[str, Any]]:
    """Sections of the page: one per heading of level 1 or 2, each with anchor, title and body."""
    sections: list[dict[str, Any]] = []
    seen: set[str] = set()
    body: list[str] = []
    para: list[str] = []
    items: list[str] = []
    table: list[str] = []
    phones: list[str] = []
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
            text = " ".join(para)
            body.append(f'<p class="hb-where">{_inline(text)}</p>' if text.startswith(_WHERE) else f"<p>{_inline(text)}</p>")
        if items:
            glossary = kind == "ul" and sections and sections[-1]["title"] == GLOSSARY
            body.append(_glossary(items) if glossary else _items(kind, items))
        if table:
            body.append(_table(table) if len(table) > 1 and _RULE.fullmatch(table[1]) else "".join(f"<p>{_inline(row)}</p>" for row in table))
        if phones:
            body.append(phones[0] if len(phones) == 1 else '<div class="hb-shots">' + "".join(phones) + "</div>")
        para.clear(), items.clear(), table.clear(), phones.clear()
        kind = ""

    for raw in markdown.splitlines():
        line = raw.strip()
        heading, item, picture = _HEADING.fullmatch(line), _ITEM.fullmatch(line), _PICTURE.fullmatch(line)
        if not line:
            if not phones:
                flush()
        elif picture and sections:
            phone, name, caption = picture.groups()
            if not phone or not phones:
                flush()
            if phone:
                phones.append(_picture(True, name, caption))
            else:
                body.append(_picture(False, name, caption))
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
            if table or phones:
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
