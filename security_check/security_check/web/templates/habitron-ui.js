/*!
 * Habitron UI 0.32.0 - shared behaviour of Smart Configurator, SEA and Security Check.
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
 * - Page paging: scroll past the end of a page -> next page of the menu,
 *   past the start -> the previous one (wheel, finger, arrow keys at the
 *   edge). The page gives a little at the edge and turns after a longer
 *   pull. Order = .hb-nav a[href] top to bottom; a link with its own
 *   display:none or data-hb-nopagenav is left out. Only a page whose link is
 *   .active / aria-current pages; no wrap at the ends. Going back lands at
 *   the bottom of the previous page. The turn is a click on the menu link,
 *   so the app's handler and the unsaved-changes question apply.
 *   Off: a dialog or the help is open, the drawer is open, .hb-content has
 *   aria-busy="true", the page is zoomed, the gesture starts in the nav, a
 *   text area, select or slider, or [data-hb-nopagenav]; the whole page:
 *   any element with data-hb-pagenav="off" (e.g. step pages). The app may
 *   add its own rule: HabitronUI.pageNavBlocked = () => true|false.
 *   An iframe in .hb-content (same origin) pages too; one added later:
 *   HabitronUI.pageNavFrame(iframe).
 * - Show / hide a password: <button type="button" class="hb-btn hb-reveal">
 *   right after the field (or aria-controls="<id>"). The script toggles the
 *   field between password and text and sets aria-pressed and the label;
 *   the lib draws the eye. Texts: HabitronUI.text.reveal = { show, hide }.
 * - Choice with own file: <div class="hb-fieldrow hb-filepick"> holding a
 *   select (placeholder option value="", the bundled files, last an option
 *   data-hb-own "Eigene Datei …"), a hidden input[type=file] and the action
 *   button. Choosing the own option opens the file dialog; the picked file
 *   becomes a selected option data-hb-file (value = file name); a cancel keeps
 *   the previous choice. The button is enabled only while a real entry is
 *   chosen. The app reads select.selectedOptions[0].hasAttribute("data-hb-file")
 *   to send the file instead of a bundled entry.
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
    const rv = t.closest(".hb-reveal");
    if (rv) { e.preventDefault(); reveal(rv, rv.getAttribute("aria-pressed") !== "true"); return; }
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

  // ---- page paging: scroll past the end of a page -> next page of the menu ----
  // Order = the menu (.hb-nav a[href], top to bottom, links hidden by their
  // own display:none or marked data-hb-nopagenav left out). Only a page that
  // is itself a menu entry pages (its link is .active or aria-current). The
  // page gives a little at the edge (rubber band) and turns only after a
  // longer pull, so a normal scroll never turns it by mistake.
  const PN = { wheel: 450, touch: 200, peek: 96, snap: 170, rest: 620, flag: "hb-pagenav" };
  let pnBusy = false, pnOver = 0, pnPeek = 0, pnSnap = 0;
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)");

  function pnLinks() {
    return [...document.querySelectorAll(".hb-nav a[href]")].filter((a) =>
      !a.closest("[hidden], [data-hb-nopagenav]") && getComputedStyle(a).display !== "none");
  }
  // the link of this page: the deepest active one (module below "Module")
  function pnHere(links) {
    const act = links.filter((a) => a.classList.contains("active") || a.getAttribute("aria-current") === "page");
    if (act.length) return links.indexOf(act[act.length - 1]);
    // the active entry may be marked data-hb-nopagenav: this page does not page
    return -1;
  }
  function pnOff() {
    return document.body.classList.contains("hb-embed") || !!document.querySelector('[data-hb-pagenav="off"]');
  }
  function pnBlocked(t) {
    if (pnOff() || pnBusy) return true;
    if (shownDialogs().length || helpShown() || document.body.classList.contains("hb-nav-open")) return true;
    if (document.querySelector(".hb-content[aria-busy='true']")) return true;
    const vv = window.visualViewport;
    if (vv && vv.scale > 1.05) return true;
    if (typeof ui.pageNavBlocked === "function" && ui.pageNavBlocked()) return true;
    return !!(t instanceof Element && t.closest("textarea, select, input[type=range], .hb-nav, [data-hb-nopagenav]"));
  }
  function pnTarget(dir) {
    const links = pnLinks();
    const i = pnHere(links);
    if (i < 0) return null;
    return links[i + dir] || null;
  }
  function pnContent() { return document.querySelector(".hb-content"); }
  function pnSetPeek(px, animate) {
    pnPeek = px;
    const c = pnContent();
    if (!c || reduced.matches) return;
    c.style.transition = animate ? "transform .28s cubic-bezier(.2,.8,.2,1)" : "none";
    c.style.transform = px ? "translateY(" + px + "px)" : "";
  }
  function pnReset(animate) { pnOver = 0; clearTimeout(pnSnap); if (pnPeek) pnSetPeek(0, animate); }
  // the new page slides in from the side it came from
  function pnArrive(dir) {
    const c = pnContent();
    if (!c || reduced.matches) return;
    c.classList.remove("hb-page-in", "hb-page-in-back");
    void c.offsetWidth;
    c.classList.add(dir < 0 ? "hb-page-in-back" : "hb-page-in");
    setTimeout(() => c.classList.remove("hb-page-in", "hb-page-in-back"), 400);
  }
  function pnToBottom() {
    const go = () => window.scrollTo(0, document.documentElement.scrollHeight);
    go(); setTimeout(go, 60); setTimeout(go, 260);   // content that loads late
  }
  function pnGo(dir) {
    const a = pnTarget(dir);
    pnReset(false);
    if (!a) return;
    pnBusy = true;
    // for the next page if this one reloads: where it came from, and when
    try { sessionStorage.setItem(PN.flag, JSON.stringify({ dir: dir, t: Date.now() })); } catch (_) { /* private mode */ }
    // the link itself: the app's own handler and the unsaved-changes question apply
    a.click();
    setTimeout(() => {
      // a page built in the browser (no reload) has changed by now
      if (a.classList.contains("active") || a.getAttribute("aria-current") === "page") {
        try { sessionStorage.removeItem(PN.flag); } catch (_) { /* */ }
        if (dir < 0) pnToBottom(); else window.scrollTo(0, 0);
        pnArrive(dir);
      }
    }, 0);
    setTimeout(() => { pnBusy = false; }, PN.rest);
  }
  // a reloaded page after paging: where it came from
  function pnLanded() {
    let f = null;
    try { f = JSON.parse(sessionStorage.getItem(PN.flag) || "null"); sessionStorage.removeItem(PN.flag); } catch (_) { /* */ }
    // only right after the turn (not a later visit after a stopped one)
    if (!f || !f.dir || Date.now() - f.t > 4000) return;
    const dir = f.dir;
    pnBusy = true;                                   // the rest of the same spin
    setTimeout(() => { pnBusy = false; }, PN.rest);
    if (dir < 0) pnToBottom();
    pnArrive(dir);
  }
  // the scrolling of one document (the page, or a page embedded in it)
  function pnEdges(win) {
    const own = (w) => {
      const d = w.document.documentElement;
      // 2 px leeway at both ends: a page 1 px taller than the window (rounding
      // at a device pixel ratio of 1.5) counts as standing at both edges
      return { top: w.scrollY <= 2, bottom: w.innerHeight + w.scrollY >= d.scrollHeight - 2 };
    };
    const e = own(win);
    // an embedded page (report in an iframe, often as tall as its content and
    // never scrolling itself) is at an edge only when this page is there too
    if (win !== window) {
      const p = own(window);
      e.top = e.top && p.top;
      e.bottom = e.bottom && p.bottom;
    }
    return e;
  }
  function pnWheel(win, e) {
    if (pnBlocked(e.target) || Math.abs(e.deltaX) > Math.abs(e.deltaY)) return;
    const dy = e.deltaY * (e.deltaMode === 1 ? 40 : e.deltaMode === 2 ? win.innerHeight : 1);
    const edge = pnEdges(win);
    if (dy > 0 && edge.bottom && pnTarget(1)) pnOver = Math.max(0, pnOver) + dy;
    else if (dy < 0 && edge.top && pnTarget(-1)) pnOver = Math.min(0, pnOver) + dy;
    else { pnReset(true); return; }
    if (Math.abs(pnOver) > PN.wheel) { pnGo(pnOver > 0 ? 1 : -1); return; }
    pnSetPeek(-Math.sign(pnOver) * Math.min(Math.abs(pnOver) / PN.wheel, 1) * PN.peek, false);
    clearTimeout(pnSnap);
    pnSnap = setTimeout(() => pnReset(true), PN.snap);
  }
  function pnWire(win) {
    let lastY = null;
    win.addEventListener("wheel", (e) => pnWheel(win, e), { passive: true });
    win.addEventListener("touchstart", (e) => {
      lastY = e.touches.length === 1 ? e.touches[0].clientY : null;
      pnOver = 0;
    }, { passive: true });
    win.addEventListener("touchmove", (e) => {
      if (lastY === null || e.touches.length !== 1 || pnBlocked(e.target)) { lastY = null; return; }
      const y = e.touches[0].clientY, dy = lastY - y;   // finger up = forward
      lastY = y;
      const edge = pnEdges(win);
      if (dy > 0 && edge.bottom && pnTarget(1)) pnOver = Math.max(0, pnOver) + dy;
      else if (dy < 0 && edge.top && pnTarget(-1)) pnOver = Math.min(0, pnOver) + dy;
      else { pnReset(true); return; }
      if (Math.abs(pnOver) > PN.touch) { lastY = null; pnGo(pnOver > 0 ? 1 : -1); return; }
      pnSetPeek(-Math.sign(pnOver) * Math.min(Math.abs(pnOver) / PN.touch, 1) * PN.peek, false);
    }, { passive: true });
    const end = () => { lastY = null; pnReset(true); };
    win.addEventListener("touchend", end, { passive: true });
    win.addEventListener("touchcancel", end, { passive: true });
    // arrow keys at the edge (reading with the arrows keeps working)
    win.addEventListener("keydown", (e) => {
      if (e.repeat || e.defaultPrevented || e.ctrlKey || e.altKey || e.metaKey || e.shiftKey) return;
      if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
      const t = e.target;
      if (t instanceof Element && t.closest("input, select, textarea, [contenteditable]")) return;
      if (pnBlocked(t)) return;
      const edge = pnEdges(win);
      if (e.key === "ArrowDown" && edge.bottom && pnTarget(1)) pnGo(1);
      else if (e.key === "ArrowUp" && edge.top && pnTarget(-1)) pnGo(-1);
    });
  }
  // a page embedded in the content (report in an iframe) takes the gestures
  // over it: watch its scrolling too
  function pnFrame(f) {
    if (f.closest(".hb-helppanel") || !f.closest(".hb-content")) return;
    const attach = () => {
      let win;
      try { win = f.contentWindow; if (!win || !win.document || win.__hbPageNav) return; } catch (_) { return; }
      win.__hbPageNav = true;
      pnWire(win);
    };
    f.addEventListener("load", attach);
    try { if (f.contentDocument && f.contentDocument.readyState === "complete") attach(); } catch (_) { /* other origin */ }
  }
  ui.pageNavFrame = pnFrame;
  function pageNavInit() {
    if (document.body.classList.contains("hb-embed") || !document.querySelector(".hb-nav")) return;
    pnWire(window);
    document.querySelectorAll(".hb-content iframe").forEach(pnFrame);
    pnLanded();
  }

  // ---- choice with own file ----
  function filePickSync(box) {
    const sel = box.querySelector("select"), btn = box.querySelector(".hb-btn");
    const o = sel && sel.selectedOptions[0];
    if (btn) btn.disabled = !o || o.value === "" || o.hasAttribute("data-hb-own");
  }
  function filePickInit(box) {
    if (box.__hbFilePick) return;
    box.__hbFilePick = true;
    const sel = box.querySelector("select"), file = box.querySelector("input[type=file]");
    if (!sel || !file) return;
    let prev = sel.value;
    sel.addEventListener("change", () => {
      const o = sel.selectedOptions[0];
      if (o && o.hasAttribute("data-hb-own")) {
        sel.value = prev;            // stays on the old choice until a file is picked
        filePickSync(box);
        file.click();
        return;
      }
      prev = sel.value;
      filePickSync(box);
    });
    file.addEventListener("change", () => {
      const f = file.files && file.files[0];
      if (!f) return;
      let o = sel.querySelector("option[data-hb-file]");
      if (!o) {
        o = document.createElement("option");
        o.setAttribute("data-hb-file", "");
        sel.insertBefore(o, sel.querySelector("option[data-hb-own]"));
      }
      o.value = f.name;
      o.textContent = f.name;
      sel.value = f.name;
      prev = sel.value;
      filePickSync(box);
      sel.dispatchEvent(new Event("change", { bubbles: true }));
    });
    filePickSync(box);
  }
  ui.filePick = filePickInit;

  // ---- show / hide a password ----
  // the field: aria-controls / data-hb-reveal names its id, else the field just before the button
  function revealField(b) {
    const id = b.getAttribute("aria-controls") || b.dataset.hbReveal;
    if (id) return document.getElementById(id);
    let el = b.previousElementSibling;
    while (el && !el.matches("input")) el = el.previousElementSibling;
    return el;
  }
  function reveal(b, show) {
    const f = revealField(b);
    const text = Object.assign({ show: "Passwort anzeigen", hide: "Passwort verbergen" }, (ui.text || {}).reveal);
    if (f) f.type = show ? "text" : "password";
    b.setAttribute("aria-pressed", String(show));
    b.setAttribute("aria-label", show ? text.hide : text.show);
    b.title = b.getAttribute("aria-label");
  }
  ui.reveal = reveal;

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
    document.querySelectorAll(".hb-filepick").forEach(filePickInit);
    document.querySelectorAll(".hb-reveal").forEach((b) => { if (!b.type) b.type = "button"; reveal(b, b.getAttribute("aria-pressed") === "true"); });
    pageNavInit();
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
