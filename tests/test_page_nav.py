"""Paging through the side menu at the ends of a page: where the script stands, its order, limits and locks."""

import asyncio
import re
from pathlib import Path

from aiohttp.test_utils import TestClient, TestServer

from security_check.web.app import create_app

TEMPLATES = Path(__file__).resolve().parent.parent / "security_check" / "security_check" / "web" / "templates"
SCRIPT = (TEMPLATES / "page-nav.js").read_text(encoding="utf-8")


def test_script_is_part_of_every_page_with_a_menu(config, tmp_path):
    base = (TEMPLATES / "base.html.j2").read_text(encoding="utf-8")
    # written into the page as it is, in the branch with the menu, after the shared script
    assert base.count('<script>{% include "page-nav.js" %}</script>') == 1
    assert base.index("{% else %}") < base.index("<nav") < base.index("{{ hb_js|safe }}", base.index("<nav")) < base.index('{% include "page-nav.js" %}')
    assert "</script" not in SCRIPT.lower() and not re.search(r"\{[{%#]", SCRIPT)

    async def go():
        async with TestClient(TestServer(create_app(config, tmp_path / "data", dev=True))) as client:
            for path in ("/", "/archive", "/fixes", "/settings", "/rules", "/help"):
                page = await (await client.get(path)).text()
                assert page.count("scPageNavWheel") == 1, path
                # the order of the pages is the order of the menu
                menu = page[page.index('<nav class="hb-nav">'):page.index("</nav>")]
                assert re.findall(r'<a href="\./([^"]*)"', menu) == ["", "archive", "fixes", "settings", "rules", "help"]
                assert "aria-busy" not in page.replace("aria-busy='true'", "")
            # the help inside the panel has no menu and does not page
            inner = await (await client.get("/help?embed=1")).text()
            assert "scPageNavWheel" not in inner and "<nav" not in inner

    asyncio.run(go())


def test_order_comes_from_the_menu_and_ends_without_a_wrap():
    # the entries of the menu from top to bottom, this page by its own address
    assert 'document.querySelectorAll(".hb-nav a[href]")' in SCRIPT
    assert "new URL(list[i].href, window.location.href).pathname) === here" in SCRIPT
    # a page that is no entry, the first and the last entry: nothing happens
    assert "if (at < 0) return;" in SCRIPT and "var link = list[at + (next ? 1 : -1)];" in SCRIPT and "if (!link) return;" in SCRIPT
    # the change is a click on the menu link, so the question about unsaved changes comes up
    assert "link.click();" in SCRIPT and "location.href =" not in SCRIPT and "location.assign" not in SCRIPT and "location.replace" not in SCRIPT


def test_limits_of_wheel_swipe_and_keys():
    for name, value in (
        ("MIN_DIST", 70), ("MAX_OFF", 70), ("MAX_TIME", 1500), ("SCROLL_EPS", 8),
        ("WHEEL_GAP", 250), ("SCROLL_SETTLE", 150), ("NAV_COOLDOWN", 500), ("NAV_DELAY", 90),
    ):
        assert re.search(rf"var {name} = {value};", SCRIPT), name
    # only at the end or the top of the page, and only when it did not scroll
    assert "if (!atEdge(next)) return;" in SCRIPT and "if (navigated || lastScrollT >= t || locked()) return;" in SCRIPT
    assert '{ capture: true, passive: true }' in SCRIPT  # scrolling of a part of the page counts as well
    # the arrow keys keep scrolling: no key is taken from the page
    assert "preventDefault" not in SCRIPT and 'ev.key !== "ArrowDown" && ev.key !== "ArrowUp"' in SCRIPT
    assert "ev.ctrlKey || ev.altKey || ev.metaKey || ev.shiftKey" in SCRIPT and "ev.repeat" in SCRIPT
    assert 'tag === "INPUT" || tag === "SELECT" || tag === "TEXTAREA"' in SCRIPT
    # one finger, not zoomed
    assert "ev.touches.length !== 1" in SCRIPT and "vv.scale > 1.05" in SCRIPT


def test_locks(config, tmp_path):
    for selector in (
        '".hb-modal-back:not([hidden])"',
        '".hb-helppanel:not([hidden])"',
        "\".hb-content[aria-busy='true']\"",
        '"hb-nav-open"',
        '".hb-nav, textarea, input[type=range]"',
    ):
        assert selector in SCRIPT, selector
    index = (TEMPLATES / "index.html.j2").read_text(encoding="utf-8")
    assert '{% block busy %}{% if status.state == "running" %} aria-busy="true"{% endif %}{% endblock %}' in index
    base = (TEMPLATES / "base.html.j2").read_text(encoding="utf-8")
    assert '<main class="hb-content"{% block busy %}{% endblock %}>' in base
