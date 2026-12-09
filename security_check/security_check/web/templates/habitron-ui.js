/*!
 * Habitron UI 0.29.0 - shared behaviour of Smart Configurator, SEA and Security Check.
 * Single source: repo Habitron_UI. Apps hold a copy; never edit the copy.
 *
 * - Context help: F1 and the "?" in the header (.hb-helpbtn) open the help for
 *   what the user is working on. Most specific first:
 *     1. the open dialog            .hb-modal[data-help]
 *     2. the part last clicked or focused (closest [data-help] in the content)
 *     3. the current step           .hb-steps li.active[data-help]
 *     4. the app's own rule         HabitronUI.help.fallback() -> topic or ""
 *     5. the page                   body[data-help]
 *   The app says where help goes:
 *     HabitronUI.help = { url: topic => "doc#" + topic }       // help panel
 *     HabitronUI.help = { open: topic => showDocs(topic) }     // in-app view
 *   The help panel shows the url beside the page, inside the window. A popup
 *   is no option: in the companion app it lands in the system browser
 *   without the session. The page stays as it is, so nothing typed is lost;
 *   an in-app view needs a way back to the same place.
 *   The page shown in the panel uses <body class="hb hb-embed"> and loads this
 *   script too: there Escape closes the panel and F1 does nothing.
 *   The "?" toggles: pressed again while the panel is open, it closes it.
 *   A click beside the panel (into the page) closes it too, already on
 *   pointerdown; the click still does what it does there. That holds for a click into an iframe of the
 *   page as well (embedded report): the window loses focus to that iframe.
 *   F1 always opens, so it shows the topic of the part now in use.
 *   An embedded page of the same origin (report in an iframe): F1 and clicks
 *   there count as in this page; its own [data-help] parts give the topic,
 *   else the [data-help] around the iframe.
 *   Labels: HabitronUI.text = { help: "Hilfe", close: "Schließen" }.
 *   On phones the panel covers the page, so the action bar is locked (inert)
 *   while it is open: nothing is saved by mistake while reading. The bar is
 *   .hb-actionbar; an app with its own bar names it: HabitronUI.bar = "#footer".
 * - Tables of fields turn into a list on phones; each cell gets its column
 *   name (data-label) from the table head: HabitronUI.labelTables(root).
 * - Nav drawer on phones: .hb-menubtn toggles, .hb-backdrop, a nav link or
 *   Escape closes it; the button carries aria-expanded.
 * - Dialog (question before an action): a button with data-hb-ask="<id>"
 *   opens the .hb-modal-back with that id (or the one around the .hb-modal
 *   with that id) instead of doing its own action. Without the script the
 *   button simply acts, so make it the plain action (e.g. a submit).
 *   Closed by a [data-hb-close] button, Escape or a click beside the dialog;
 *   the focus goes back to the button. Escape and a click beside also close a
 *   .hb-modal-back the app showed itself: it gets the event "hb-close" and is
 *   then hidden (hidden attribute), unless the app cancels the event to close
 *   it its own way. Better: open it with HabitronUI.openDialog. While open, the page behind is inert
 *   (the dialog may stand anywhere in the page).
 *   A waiting dialog (data-hb-wait on .hb-modal-back) ignores Escape and a
 *   click beside; only the app closes it (closeDialog). Open it with
 *   openDialog too, so the keyboard cannot reach the page behind.
 *   First focus: [autofocus], else the first field, else the first button in
 *   .hb-modal-foot that is neither .hb-danger nor .hb-primary.
 *   From code: HabitronUI.openDialog(idOrElement, opener), closeDialog().
 * - Unsaved changes: a form (or any part) with data-hb-guard counts as
 *   changed after the first input in it, or from the start when the server
 *   still holds changes (data-hb-dirty, e.g. an earlier step). Then a link in
 *   the nav or header, or one marked data-hb-leave, asks first
 *   ("Änderungen verwerfen?"); "Verwerfen" follows the link. Submitting the
 *   form itself (Speichern, Abbruch) or any form from the action bar never
 *   asks; submitting another form of the page while this one has changes
 *   asks the same, "Verwerfen" then sends that form. Before following, the guarded part
 *   gets the event "hb-discard" (an app may drop held changes there).
 *   Only the user's own input counts, not events fired by a script, and
 *   not a field marked data-hb-noguard (it only selects, e.g. a row tick).
 *   From code: HabitronUI.setDirty(part, on), HabitronUI.isDirty().
 *   Texts: HabitronUI.text.discard = { title, body, go, stay }.
 * - Save only after a change: a button with data-hb-save is disabled until
 *   its guarded part (the data-hb-guard around its form, form= included)
 *   has changes; without such a part, until any part has. The button shows
 *   it: in the action bar a disabled .hb-primary looks like a plain button.
 *   Without the script it always works.
 */
(function () {
  "use strict";
  const ui = (window.HabitronUI = window.HabitronUI || {});
  let lastUsed = null;
  let panel = null;
  let panelOut = 0;   // timer that hides the panel once it slid out
  // open = on screen and not sliding out
  const helpShown = () => !!panel && !panel.hidden && !panel.classList.contains("hb-out");

  // the part in use: last clicked or focused element in the content
  ["pointerdown", "focusin"].forEach((ev) =>
    document.addEventListener(ev, (e) => {
      const t = e.target;
      if (t instanceof Element && !t.closest(".hb-header, .hb-nav, .hb-actionbar, .hb-helppanel")) lastUsed = t;
    }, true));

  const visible = (el) => el && el.isConnected && !el.closest("[hidden]");
  // dialogs on screen, also those an app shows with a class instead of hidden
  const shownDialogs = () => [...document.querySelectorAll(".hb-modal-back")]
    .filter((b) => !b.hidden && getComputedStyle(b).display !== "none");

  ui.helpTopic = function () {
    const dialogs = shownDialogs().map((b) => b.querySelector(".hb-modal[data-help]")).filter(Boolean);
    if (dialogs.length) return dialogs[dialogs.length - 1].dataset.help;
    if (visible(lastUsed)) {
      const part = lastUsed.closest("[data-help]");
      if (part && part !== document.body) return part.dataset.help;
      // a click inside an embedded page (report in an iframe) without a topic
      // there: the part of this page around the iframe counts
      const fe = lastUsed.ownerDocument !== document && lastUsed.ownerDocument.defaultView.frameElement;
      const outer = fe && fe.closest("[data-help]");
      if (outer && outer !== document.body) return outer.dataset.help;
    }
    const step = document.querySelector('.hb-steps li.active[data-help], .hb-steps li[aria-current="step"][data-help]');
    if (step) return step.dataset.help;
    // app rule before the page topic, e.g. "the card that is open"
    const cfg = ui.help || {};
    const extra = typeof cfg.fallback === "function" ? cfg.fallback() : "";
    if (extra) return extra;
    return document.body.dataset.help || "";
  };

  function buildPanel() {
    const aside = document.createElement("aside");
    aside.className = "hb-helppanel";
    aside.hidden = true;
    const head = document.createElement("div");
    head.className = "hb-helppanel-head";
    const text = Object.assign({ help: "Hilfe", close: "Schließen" }, ui.text);
    aside.setAttribute("aria-label", text.help);
    const title = document.createElement("span");
    title.textContent = text.help;
    const close = document.createElement("button");
    close.type = "button";
    close.className = "hb-btn hb-sm hb-helpclose";
    close.textContent = text.close;
    head.append(title, close);
    const frame = document.createElement("iframe");
    frame.title = text.help;
    aside.append(head, frame);
    document.body.append(aside);
    return aside;
  }

  // phone: the panel covers the page, its action bar must not act meanwhile
  const phone = window.matchMedia("(max-width: 760px)");
  function lockBar() {
    const on = helpShown() && phone.matches;
    document.querySelectorAll(ui.bar || ".hb-actionbar").forEach((bar) => {
      bar.inert = on;
      bar.classList.toggle("hb-bar-locked", on);
    });
  }
  phone.addEventListener("change", lockBar);

  function panelChanged() {
    lockBar();
    const open = helpShown();
    document.querySelectorAll(".hb-helpbtn").forEach((b) => b.setAttribute("aria-expanded", String(open)));
  }

  ui.showHelpUrl = function (url) {
    panel = panel || buildPanel();
    // same document with another anchor only scrolls, it does not reload
    panel.querySelector("iframe").src = new URL(url, document.baseURI).href;
    clearTimeout(panelOut);
    if (panel.hidden) {
      // start outside the window, then slide in
      panel.classList.add("hb-out");
      panel.hidden = false;
      void panel.offsetWidth;
    }
    panel.classList.remove("hb-out");
    panel.inert = false;
    panelChanged();
    document.querySelectorAll("iframe").forEach(hookFrame);
    panel.querySelector(".hb-helpclose").focus();
  };

  ui.closeHelp = function (keepFocus) {
    if (!helpShown()) return false;
    // slide out, then hide; closed for everything else already now
    panel.classList.add("hb-out");
    panel.inert = true;
    const slides = parseFloat(getComputedStyle(panel).transitionDuration) > 0;
    const done = () => { clearTimeout(panelOut); if (panel.classList.contains("hb-out")) panel.hidden = true; };
    if (slides) {
      panel.addEventListener("transitionend", function end(e) {
        if (e.target !== panel || e.propertyName !== "transform") return;
        panel.removeEventListener("transitionend", end);
        done();
      });
      panelOut = setTimeout(done, 400);   // no transitionend (tab hidden)
    } else done();
    panelChanged();
    if (!keepFocus && visible(lastUsed) && typeof lastUsed.focus === "function") lastUsed.focus();
    return true;
  };

  ui.openHelp = function () {
    const topic = ui.helpTopic();
    const cfg = ui.help || {};
    if (typeof cfg.open === "function") return cfg.open(topic);
    if (typeof cfg.url === "function") return ui.showHelpUrl(cfg.url(topic));
    console.warn("HabitronUI.help is not configured; topic:", topic);
  };

  // ---- dialogs ----
  const openDialogs = [];   // { back, opener, inerted }

  function dialogBack(x) {
    const el = typeof x === "string" ? document.getElementById(x) : x;
    if (!el) return null;
    return el.classList.contains("hb-modal-back") ? el : el.closest(".hb-modal-back");
  }

  ui.openDialog = function (x, opener) {
    const back = dialogBack(x);
    if (!back || !back.hidden) return false;
    // everything else on the page is out of reach while the dialog is open:
    // the siblings of the dialog and of each of its ancestors up to the body
    const inerted = [];
    for (let node = back; node !== document.body && node.parentElement; node = node.parentElement) {
      for (const el of node.parentElement.children) {
        if (el === node || el.inert || el.classList.contains("hb-helppanel")
            || el.tagName === "SCRIPT" || el.tagName === "STYLE") continue;
        el.inert = true;
        inerted.push(el);
      }
    }
    back.hidden = false;
    openDialogs.push({ back, opener: opener || document.activeElement, inerted });
    const first = back.querySelector("[autofocus]")
      || back.querySelector(".hb-modal-body :is(input:not([type=hidden]), select, textarea)")
      || back.querySelector(".hb-modal-foot button:not(.hb-danger):not(.hb-primary)")
      || back.querySelector(".hb-modal");
    if (first) {
      if (first.classList.contains("hb-modal") && !first.hasAttribute("tabindex")) first.tabIndex = -1;
      first.focus();
    }
    return true;
  };

  // the dialog on top: the last one opened here, else the last one the app showed
  const topDialog = () => (openDialogs.length ? openDialogs[openDialogs.length - 1].back : shownDialogs().pop());
  // a dialog marked data-hb-wait (busy, nothing to decide) stays until the app
  // closes it: Escape and a click beside do nothing
  const mayDismiss = (back) => back && !back.hasAttribute("data-hb-wait");

  ui.closeDialog = function () {
    const d = openDialogs.pop();
    if (!d) {
      // a dialog the app opened itself (hidden = false): close the top one and
      // tell the app ("hb-close"), which may also clean up there
      const back = shownDialogs().pop();
      if (!back) return false;
      // an app that shows the dialog with a class cancels the event and
      // closes it its own way
      if (back.dispatchEvent(new CustomEvent("hb-close", { bubbles: true, cancelable: true }))) back.hidden = true;
      return true;
    }
    d.back.hidden = true;
    d.inerted.forEach((el) => { el.inert = false; });
    if (d.opener && visible(d.opener) && typeof d.opener.focus === "function") d.opener.focus();
    return true;
  };

  // ---- unsaved changes ----
  const guards = () => [...document.querySelectorAll("[data-hb-guard]")].filter(visible);
  ui.isDirty = () => guards().some((g) => g.hasAttribute("data-hb-dirty"));
  ui.setDirty = function (part, on) {
    const g = part ? part.closest("[data-hb-guard]") : guards()[0];
    if (g) g.toggleAttribute("data-hb-dirty", on !== false);
  };
  ["input", "change"].forEach((ev) =>
    document.addEventListener(ev, (e) => {
      // only the user changes something: events a page script fires (e.g. while
      // it fills the form on load) do not count
      const t = e.target;
      // a field marked data-hb-noguard (or inside such a part) only selects,
      // e.g. the tick that marks a row: no change of its own
      if (e.isTrusted && t instanceof Element && t.closest("[data-hb-guard]") && !t.closest("[data-hb-noguard]")) ui.setDirty(t, true);
    }, true));
  // a save button works only once something changed
  let submitting = false;
  function partOf(btn) {
    const f = btn.form;
    if (f) return f.closest("[data-hb-guard]") || guards().find((g) => f.contains(g)) || null;
    return btn.closest("[data-hb-guard]");
  }
  function syncSave() {
    // while a form is being sent its submitter must stay enabled, or its
    // name and value would be left out of the request
    if (submitting) return;
    document.querySelectorAll("[data-hb-save]").forEach((b) => {
      const g = partOf(b);
      const off = !(g ? g.hasAttribute("data-hb-dirty") : ui.isDirty());
      if (b.disabled !== off) b.disabled = off;
    });
  }
  ui.syncSave = syncSave;
  // a hidden action bar (phone, nothing in it) keeps no room below the page
  function syncBar() {
    const bar = document.querySelector(ui.bar || ".hb-actionbar");
    const off = !bar || getComputedStyle(bar).display === "none";
    if (document.body && document.body.classList.contains("hb-nobar") !== off) document.body.classList.toggle("hb-nobar", off);
  }
  ui.syncBar = syncBar;
  window.addEventListener("resize", syncBar);
  // also for parts a page script adds later (pages built in the browser)
  new MutationObserver(() => { syncSave(); syncBar(); }).observe(document.documentElement,
    { subtree: true, childList: true, attributes: true, attributeFilter: ["data-hb-dirty", "hidden", "class", "style"] });
  // Sending a form saves (or cancels) its own changes. With a second form on
  // the page that has changes, those would be lost: ask first. A button of
  // the action bar never asks (Speichern, Abbruch, weiter, zurück).
  let discardBack = null;
  let leaveTo = null;
  let sendLater = null;   // { form, submitter } waiting for "Verwerfen"
  document.addEventListener("submit", (e) => {
    const form = e.target;
    const own = (g) => g.contains(form) || form.contains(g);
    const fromBar = e.submitter && e.submitter.closest(ui.bar || ".hb-actionbar");
    const others = guards().filter((g) => g.hasAttribute("data-hb-dirty") && !own(g));
    if (others.length && !fromBar) {
      e.preventDefault();
      e.stopImmediatePropagation();
      leaveTo = null;
      sendLater = { form, submitter: e.submitter || null, others };
      discardBack = discardBack || buildDiscard();
      ui.openDialog(discardBack, e.submitter || document.activeElement);
      return;
    }
    submitting = true;
    setTimeout(() => { submitting = false; syncSave(); }, 0);
    guards().filter(own).forEach((g) => g.removeAttribute("data-hb-dirty"));
  }, true);
  function buildDiscard() {
    const text = Object.assign({
      title: "Änderungen verwerfen?",
      body: "Die Änderungen sind noch nicht gespeichert.",
      go: "Verwerfen", stay: "Zurück",
    }, (ui.text || {}).discard);
    const back = document.createElement("div");
    back.className = "hb-modal-back";
    back.hidden = true;
    back.innerHTML = '<div class="hb-modal" role="dialog" aria-modal="true"><h2></h2>'
      + '<div class="hb-modal-body"></div><div class="hb-modal-foot">'
      + '<button type="button" class="hb-btn" data-hb-close></button>'
      + '<button type="button" class="hb-btn hb-danger hb-discard-go"></button></div></div>';
    const dlg = back.firstElementChild;
    const h = dlg.querySelector("h2");
    h.id = "hb-discard-title";
    dlg.setAttribute("aria-labelledby", h.id);
    h.textContent = text.title;
    dlg.querySelector(".hb-modal-body").textContent = text.body;
    dlg.querySelector("[data-hb-close]").textContent = text.stay;
    dlg.querySelector(".hb-discard-go").textContent = text.go;
    document.body.append(back);
    return back;
  }
  function leave() {
    const a = leaveTo;
    const send = sendLater;
    leaveTo = null;
    sendLater = null;
    ui.closeDialog();
    (send ? send.others : guards()).forEach((g) => {
      g.dispatchEvent(new CustomEvent("hb-discard", { bubbles: true }));
      g.removeAttribute("data-hb-dirty");
    });
    // nothing else is changed now: the link or the form does what it always does
    if (send) {
      if (send.submitter && send.submitter.form === send.form) send.form.requestSubmit(send.submitter);
      else send.form.requestSubmit();
    } else if (a) a.click();
  }

  function setNav(open) {
    document.body.classList.toggle("hb-nav-open", open);
    document.querySelectorAll(".hb-menubtn").forEach((b) => b.setAttribute("aria-expanded", String(open)));
  }

  // this page is the documentation inside a help panel of the parent page
  // this page is embedded in a page that has this script (same origin)
  function parentUI() {
    try {
      if (window.frameElement && window.parent.HabitronUI) return window.parent.HabitronUI;
    } catch (_) { /* other origin */ }
    return null;
  }
  function helpHost() {
    try {
      const fe = window.frameElement;
      if (fe && fe.closest(".hb-helppanel") && window.parent.HabitronUI) return window.parent.HabitronUI;
    } catch (_) { /* other origin: not ours */ }
    return null;
  }

  document.addEventListener("keydown", (e) => {
    if (e.key === "F1") {
      e.preventDefault();
      // in the help: nothing to open; embedded elsewhere: the page around opens it
      if (!parentUI()) ui.openHelp();
      return;
    }
    if (e.key === "Escape") {
      if (ui.closeHelp()) { e.preventDefault(); return; }
      const top = topDialog();
      if (top) { e.preventDefault(); if (mayDismiss(top)) ui.closeDialog(); return; }
      if (document.body.classList.contains("hb-nav-open")) { e.preventDefault(); setNav(false); return; }
      const host = helpHost();
      if (host) { e.preventDefault(); host.closeHelp(); }
    }
  });

  // was the panel already open when this click began? A click that opens
  // help through the app's own button must not close it again right away
  let downWithPanel = false;
  let downOn = null;   // a drag from inside the dialog onto its backdrop is no click beside
  document.addEventListener("pointerdown", (e) => {
    downWithPanel = helpShown();
    downOn = e.target;
    // beside the open panel: close it now, before any handler of the page can
    // stop the click; focus stays where the user clicked. The "?" toggles itself.
    const t = e.target;
    if (downWithPanel && t instanceof Element && !t.closest(".hb-helppanel, .hb-helpbtn")) ui.closeHelp(true);
  }, true);

  // A click into an iframe of the page never reaches this document.
  // Same origin: listen in the iframe's document (again after each load).
  // Other origin: the window loses focus to the iframe (only seen when the
  // focus was in this document before).
  const hooked = new WeakSet();
  function hookFrame(f) {
    if (!(f instanceof HTMLIFrameElement) || f.closest(".hb-helppanel")) return;
    let doc = null;
    try { doc = f.contentDocument; } catch (_) { /* other origin */ }
    if (!doc || hooked.has(doc)) return;
    hooked.add(doc);
    doc.addEventListener("pointerdown", (e) => {
      ui.closeHelp(true);
      if (e.target && e.target.nodeType === 1) lastUsed = e.target;   // its parts have help topics too
    }, true);
    // F1 inside the embedded page opens the help of this page
    doc.addEventListener("keydown", (e) => {
      if (e.key === "F1") { e.preventDefault(); ui.openHelp(); }
    });
  }
  document.addEventListener("load", (e) => hookFrame(e.target), true);
  window.addEventListener("blur", () => {
    setTimeout(() => {
      const a = document.activeElement;
      if (a && a.tagName === "IFRAME" && !a.closest(".hb-helppanel")) ui.closeHelp(true);
    }, 0);
  });

  document.addEventListener("click", (e) => {
    const t = e.target;
    const beside = downWithPanel;
    downWithPanel = false;
    if (!(t instanceof Element)) return;
    // a step chip: the whole chip leads to its page, not only its text
    const chip = t.closest(".hb-steps li");
    if (chip && !t.closest("a, button")) {
      const go = chip.querySelector(":scope > a, :scope > button");
      if (go) { go.click(); return; }
    }
    if (t.closest(".hb-helpbtn")) { e.preventDefault(); if (!ui.closeHelp()) ui.openHelp(); return; }
    if (t.closest(".hb-helpclose")) { ui.closeHelp(); return; }
    if (t.closest(".hb-discard-go")) { e.preventDefault(); leave(); return; }
    const away = t.closest(".hb-nav a[href], .hb-header a[href], .hb-steps li > a[href], a[data-hb-leave]");
    if (away && ui.isDirty()) {
      e.preventDefault();
      leaveTo = away;
      sendLater = null;
      discardBack = discardBack || buildDiscard();
      ui.openDialog(discardBack, away);
      return;
    }
    const ask = t.closest("[data-hb-ask]");
    if (ask) { e.preventDefault(); ui.openDialog(ask.dataset.hbAsk, ask); return; }
    if (t.closest(".hb-modal [data-hb-close]")) { e.preventDefault(); ui.closeDialog(); return; }
    // beside the dialog; a click that only closed the help leaves it open
    if (t.classList.contains("hb-modal-back") && !beside && downOn === t) {
      const top = topDialog();
      if (top === t) { if (mayDismiss(top)) ui.closeDialog(); return; }
    }
    if (t.closest(".hb-menubtn")) { setNav(!document.body.classList.contains("hb-nav-open")); return; }
    if (t.classList.contains("hb-backdrop") || t.closest(".hb-nav a")) setNav(false);
  });

  function init() {
    syncSave();
    syncBar();
    document.querySelectorAll(".hb-menubtn").forEach((b) => {
      b.setAttribute("aria-expanded", String(document.body.classList.contains("hb-nav-open")));
      if (!b.hasAttribute("aria-label")) b.setAttribute("aria-label", "Menü");
    });
    document.querySelectorAll(".hb-helpbtn").forEach((b) => b.setAttribute("aria-expanded", "false"));
    document.querySelectorAll("iframe").forEach(hookFrame);   // loaded before this script
    ui.labelTables();
  }

  // Phone list of a table of fields: each cell names its column. Taken from
  // the table head; a cell that has data-label keeps it. Call again after
  // the app rebuilt a table.
  ui.labelTables = function (root) {
    (root || document).querySelectorAll(".hb-table").forEach((table) => {
      const heads = table.tHead && table.tHead.rows[0];
      if (!heads) return;
      // a head spanning columns names only its first column: the cells
      // under the rest of the span stay unnamed and sit beside it
      const names = [];
      for (const th of heads.cells) {
        names.push(th.textContent.trim());
        for (let i = 1; i < th.colSpan; i++) names.push(null);
      }
      for (const body of table.tBodies) for (const row of body.rows) {
        let col = 0;
        for (const cell of row.cells) {
          if (!cell.hasAttribute("data-label") && names[col]) cell.setAttribute("data-label", names[col]);
          col += cell.colSpan;
        }
      }
    });
  };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
