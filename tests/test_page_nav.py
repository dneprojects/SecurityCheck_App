"""Paging through the side menu at the ends of a page comes from the shared script: what the pages give it."""

import asyncio
import re
from pathlib import Path

from aiohttp.test_utils import TestClient, TestServer

from security_check.web.app import create_app

TEMPLATES = Path(__file__).resolve().parent.parent / "security_check" / "security_check" / "web" / "templates"
SHARED = (TEMPLATES / "habitron-ui.js").read_text(encoding="utf-8")


def test_paging_is_the_shared_one():
    # no script of the app's own, no include of one
    assert not (TEMPLATES / "page-nav.js").exists()
    assert "page-nav" not in "".join(path.read_text(encoding="utf-8") for path in TEMPLATES.glob("*.j2"))
    # what the pages rely on
    for part in ("pageNavFrame", 'data-hb-pagenav="off"', "data-hb-nopagenav", "hb-nav-open", "aria-busy"):
        assert part in SHARED, part


def test_menu_gives_the_order_and_only_menu_pages_page(config, tmp_path):
    async def go():
        async with TestClient(TestServer(create_app(config, tmp_path / "data", dev=True))) as client:
            order = ["", "archive", "fixes", "watch", "settings", "rules", "help"]
            for path, own in zip(("/", "/archive", "/fixes", "/watch", "/settings", "/rules", "/help"), order):
                page = await (await client.get(path)).text()
                menu = page[page.index('<nav class="hb-nav">'):page.index("</nav>")]
                # every entry is a link with an address, in the order of the menu; this page is the marked one
                assert re.findall(r'<a href="\./([^"]*)"', menu) == order and menu.count("<a ") == len(order)
                assert re.findall(r'<a href="\./([^"]*)" class="active" aria-current="page">', menu) == [own]
                assert '<main class="hb-content">' in page  # nothing switches the paging off
            # the help inside the panel has no menu
            inner = await (await client.get("/help?embed=1")).text()
            assert "<nav" not in inner and '<body class="hb hb-embed"' in inner

    asyncio.run(go())


def test_pages_that_are_no_menu_entry_and_a_running_check_do_not_page():
    base = (TEMPLATES / "base.html.j2").read_text(encoding="utf-8")
    assert '<main class="hb-content"{% block state %}{% endblock %}>' in base
    # a finding: the menu marks the report it belongs to
    fix = (TEMPLATES / "fix.html.j2").read_text(encoding="utf-8")
    assert '{% block state %} data-hb-pagenav="off"{% endblock %}' in fix
    # an older report: the menu marks the archive
    view = (TEMPLATES / "view.html.j2").read_text(encoding="utf-8")
    assert '{% block state %}{% if nav != "report" %} data-hb-pagenav="off"{% endif %}{% endblock %}' in view
    # the report stands in a frame inside the content, the shared script watches it
    assert view.index("{% block content %}") < view.index('<iframe class="report"') < view.index("{% endblock %}", view.index('<iframe class="report"'))
    # a running check
    index = (TEMPLATES / "index.html.j2").read_text(encoding="utf-8")
    assert '{% block state %}{% if status.state == "running" %} aria-busy="true"{% endif %}{% endblock %}' in index
