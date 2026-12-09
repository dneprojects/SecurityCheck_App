/* page-nav.js -- pages through the side menu at the ends of a page.
 *
 * Wheel down at the end of the page, a swipe up or ArrowDown opens the next
 * entry of the side menu; wheel up at the top, a swipe down or ArrowUp the
 * previous one, each only where the page stands at that end and did not
 * scroll. The order is the menu's, there is no wrap at its ends. Only a
 * page that is a menu entry itself pages.
 *
 * Off while a dialog, the help or the menu drawer is open, while a run is
 * busy, while the page is zoomed, and for a gesture that begins in the menu,
 * a text area or a slider. The page change is a click on the menu link, so
 * unsaved changes are asked for as with any other click.
 */
(function () {
  "use strict";

  var MIN_DIST = 70;       // min swipe travel (px), up or down
  var MAX_OFF = 70;        // max swipe travel sideways
  var MAX_TIME = 1500;     // max swipe duration (ms)
  var SCROLL_EPS = 8;      // page movement (px) that still counts as "still"
  var WHEEL_GAP = 250;     // idle gap (ms) that starts a fresh wheel action
  var SCROLL_SETTLE = 150; // wait (ms) to see whether the page scrolled
  var NAV_COOLDOWN = 500;  // ignore the wheel (ms) after a wheel page change
  var NAV_DELAY = 90;      // defer the click (ms) out of the gesture event
  var MARK = "scPageNavWheel";

  var startX = 0, startY = 0, startT = 0, startPos = 0;
  var tracking = false;
  var lastWheelT = 0;
  var lastScrollT = 0;
  var navigated = false;   // a page change is under way
  var armed = true;        // false during the cooldown after a wheel page change

  /* One spin of the wheel must not run through several pages: the page that
     follows a wheel page change ignores the wheel briefly. */
  try {
    var mark = Number(sessionStorage.getItem(MARK));
    sessionStorage.removeItem(MARK);
    if (mark && Date.now() - mark < 3000) {
      armed = false;
      setTimeout(function () { armed = true; }, NAV_COOLDOWN);
    }
  } catch (e) { armed = true; }

  function trim(path) { return path.replace(/\/+$/, ""); }

  /* The menu entries from top to bottom. */
  function entries() {
    return Array.prototype.slice.call(document.querySelectorAll(".hb-nav a[href]"));
  }

  /* Place of this page in the menu, -1 for a page that is no entry itself
     (a finding, an older report). */
  function place(list) {
    var here = trim(window.location.pathname);
    for (var i = 0; i < list.length; i++) {
      try {
        if (trim(new URL(list[i].href, window.location.href).pathname) === here) return i;
      } catch (e) {}
    }
    return -1;
  }

  function locked() {
    return document.querySelector(".hb-modal-back:not([hidden])") !== null ||
           document.querySelector(".hb-helppanel:not([hidden])") !== null ||
           document.querySelector(".hb-content[aria-busy='true']") !== null ||
           document.body.classList.contains("hb-nav-open");
  }

  /* A pinch-zoomed page pans under a gesture. */
  function zoomed() {
    var vv = window.visualViewport;
    return !!(vv && vv.scale > 1.05);
  }

  /* Gestures in the menu, a text area or a slider belong to those. */
  function ignored(node) {
    return !!(node && node.nodeType === 1 && node.closest &&
              node.closest(".hb-nav, textarea, input[type=range]"));
  }

  /* True when the page stands at its end (next) or at its top. */
  function atEdge(next) {
    var root = document.scrollingElement || document.documentElement;
    var top = window.pageYOffset;
    return next ? Math.ceil(top + window.innerHeight) >= root.scrollHeight - 1 : top < 1;
  }

  function go(next, viaWheel) {
    if (!atEdge(next)) return;
    var list = entries();
    var at = place(list);
    if (at < 0) return;
    var link = list[at + (next ? 1 : -1)];
    if (!link) return;                       // first or last entry: no wrap
    navigated = true;
    if (viaWheel) {
      try { sessionStorage.setItem(MARK, String(Date.now())); } catch (e) {}
    }
    setTimeout(function () { link.click(); }, NAV_DELAY);
    /* the page stays when the question about unsaved changes is declined */
    setTimeout(function () { navigated = false; }, 1500);
  }

  /* Page position seen from a document: the window's, plus the frame's own. */
  function position(doc) {
    var own = doc.defaultView;
    return window.pageYOffset + (own && own !== window ? own.pageYOffset : 0);
  }

  /* Pages only when the page did not scroll after the event at time t. */
  function settle(t, next, viaWheel) {
    setTimeout(function () {
      if (navigated || lastScrollT >= t || locked()) return;
      go(next, viaWheel);
    }, SCROLL_SETTLE);
  }

  function watch(doc) {
    /* any scroll, of the page or of a part of it */
    doc.addEventListener("scroll", function () { lastScrollT = Date.now(); }, { capture: true, passive: true });

    doc.addEventListener("touchstart", function (ev) {
      if (navigated) return;
      if (ev.touches.length !== 1) { tracking = false; return; }   // pinch
      var t = ev.touches[0];
      startX = t.clientX;
      startY = t.clientY;
      startT = Date.now();
      startPos = position(doc);
      tracking = !ignored(ev.target) && !locked();
    }, { passive: true });

    doc.addEventListener("touchmove", function (ev) {
      if (ev.touches.length > 1) tracking = false;
    }, { passive: true });

    doc.addEventListener("touchend", function (ev) {
      if (navigated || !tracking) return;
      tracking = false;
      if (ev.changedTouches.length !== 1) return;
      if (Date.now() - startT > MAX_TIME) return;
      if (locked() || zoomed()) return;
      var t = ev.changedTouches[0];
      var dx = Math.abs(t.clientX - startX);
      var dy = t.clientY - startY;
      if (Math.abs(dy) < MIN_DIST || dx > MAX_OFF || Math.abs(dy) < dx * 2) return;
      if (Math.abs(position(doc) - startPos) > SCROLL_EPS) return;   // the page scrolled
      go(dy < 0, false);                     // swipe up: next, down: previous
    }, { passive: true });

    doc.addEventListener("wheel", function (ev) {
      if (navigated || !armed || ev.ctrlKey) return;
      if (locked() || zoomed()) return;
      var dy = ev.deltaY;
      if (Math.abs(dy) < 1 || Math.abs(ev.deltaX) > Math.abs(dy)) return;
      if (ignored(ev.target)) return;
      var now = Date.now();
      var fresh = now - lastWheelT > WHEEL_GAP;
      lastWheelT = now;
      if (fresh) settle(now, dy > 0, true);  // down: next, up: previous
    }, { passive: true });

    /* The arrow keys keep scrolling the page; at its end they page. */
    doc.addEventListener("keydown", function (ev) {
      if (navigated || ev.repeat || ev.defaultPrevented) return;
      if (ev.ctrlKey || ev.altKey || ev.metaKey || ev.shiftKey) return;
      if (ev.key !== "ArrowDown" && ev.key !== "ArrowUp") return;
      var el = ev.target;
      var tag = el && el.tagName ? el.tagName : "";
      if (tag === "INPUT" || tag === "SELECT" || tag === "TEXTAREA" || (el && el.isContentEditable)) return;
      if (ignored(el) || locked()) return;
      settle(Date.now(), ev.key === "ArrowDown", false);
    });
  }

  watch(document);
  /* the report stands in a frame of its own: gestures there count as well */
  Array.prototype.forEach.call(document.querySelectorAll("iframe"), function (frame) {
    function hook() {
      try {
        var doc = frame.contentDocument;
        if (doc && !doc.scPageNav) { doc.scPageNav = true; watch(doc); }
      } catch (e) {}
    }
    frame.addEventListener("load", hook);
    hook();
  });
})();
