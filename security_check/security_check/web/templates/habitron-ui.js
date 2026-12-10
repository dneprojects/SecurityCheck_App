/*!
 * Habitron UI 0.53.0 - shared behaviour of Smart Configurator, SEA and Security Check.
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
 * - Documentation page: <body class="hb hb-doc">, chapters as
 *   section.hb-card.hb-prose[id] > h2 inside .hb-content, parts as direct
 *   h3[id], glossary dl.hb-glossary > dt[id](data-terms="Plural, …") + dd.
 *   The script adds a head (path of the reading place, search, contents,
 *   back after a link, print, open in a tab of its own), the contents as a
 *   column on wide pages, links from the first mention of a glossary term in
 *   each part, the name of an empty a.hb-ref and a mark on links to missing
 *   places. The place the help or a link led to lights up. ?embed=1 or the
 *   help panel make it hb-embed. Screenshots figure.hb-shot open large.
 *   Also inside an app frame (.hb-header, .hb-nav): the head sticks below the
 *   header (body.hb-docframed).
 *   Texts: HabitronUI.text.doc = { search, toc, back, none, path, print, tab }.
 *   For tests: HabitronUI.docMissing(topics) -> topics without an anchor.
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
 *   A cancel button marked data-hb-cancel (e.g. Abbruch in the action bar)
 *   asks the same while anything is changed: "Verwerfen" sends it, "Zurück"
 *   keeps the changes. Without changes it sends at once. No message after.
 *   Only its own part counts: the guard around the button (or its form),
 *   else the guards in its dialog, else the whole page. Closing a dialog with
 *   changes in it (Escape, a close button, a click beside) asks the same.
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
 * - Double click opens a row: <table data-hb-open="#edit-button"> with
 *   clickable rows (tr.hb-clickable, a click selects the row). A double click
 *   on a row presses that button (PC; e.g. "Ändern"). A button in every row
 *   instead: <table data-hb-open=".hb-open"> and in each row a button or link
 *   with that class; the row's own one is pressed. With the focus in the
 *   list (a row or its radio): arrow up / down, Home / End pick a row, Enter
 *   presses the button. Rows without a control get one tab stop; a table
 *   built later: HabitronUI.listKeys(table).
 * - Sortable table: <table class="hb-table" data-hb-sort="name">. A click
 *   (Enter, Space) on a head cell sorts, again the other way round; th.no-sort
 *   stays put. Key: td[data-sort] (plain number or text), else the value of a
 *   field in the cell (input, select), else the text (German
 *   numbers with unit count as numbers). tfoot, tr[data-hb-fixed] and rows
 *   without td keep their place; each tbody sorts on its own. Start order:
 *   th[aria-sort="descending"]. The name keeps the choice in the browser
 *   (leave it empty to keep nothing). Rebuilt rows sort again by themselves;
 *   from code: HabitronUI.sortTable(table).
 * - Link into a folded card: <a href="#id"> to a place inside a closed
 *   details (card, subcard) or to the details itself opens the cards on the
 *   way and lights the place up; so does the page address with #id.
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
 *   Without a list: <input type="text"> instead of the select. The field
 *   cannot be typed in, shows "Datei wählen" or the chosen file name, and
 *   opens the file dialog on click; the button is enabled once a file is
 *   chosen (input[type=file].files holds it, as for any upload form).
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
    // a dialog on top of another one: the first one made this one inert too
    const freed = [];
    for (let n = back; n && n !== document.body; n = n.parentElement) if (n.inert) { n.inert = false; freed.push(n); }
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
    openDialogs.push({ back, opener: opener || document.activeElement, inerted, freed });
    const first = back.querySelector("[autofocus]")
      || back.querySelector(".hb-modal-body :is(input:not([type=hidden]), select, textarea)")
      || back.querySelector(".hb-modal-foot button:not(.hb-danger):not(.hb-primary)")
      || back.querySelector(".hb-modal");
    if (first) {
      if (first.classList.contains("hb-modal") && !first.hasAttribute("tabindex")) first.tabIndex = -1;
      first.focus();
      // the button Enter would press is marked even when a mouse click opened the dialog
      if (first.classList.contains("hb-btn")) {
        first.classList.add("hb-focus");
        first.addEventListener("blur", () => first.classList.remove("hb-focus"), { once: true });
      }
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
    (d.freed || []).forEach((el) => { el.inert = true; });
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
    if (!off) fitBar(bar);
  }
  // Phones: a long label (Konfigurationsdatei) in a third of the bar gets a
  // smaller font instead of being cut. Text width scales with the font size,
  // so the size that fits follows from one measurement (no loop with the
  // observer: the same layout always gives the same value).
  function fitBar(bar) {
    const small = phone.matches;   // wider screens size each button to its label
    bar.querySelectorAll(".hb-btn").forEach((b) => {
      if (!small || !b.offsetWidth) { if (b.style.fontSize) b.style.fontSize = ""; return; }
      const cs = getComputedStyle(b);
      const fs = parseFloat(cs.fontSize);
      if (!b.style.fontSize) b.dataset.hbFs = String(fs);
      const full = parseFloat(b.dataset.hbFs) || fs;
      const r = document.createRange();
      r.selectNodeContents(b);
      const text = r.getBoundingClientRect().width * full / fs;   // label width at full size
      const room = b.clientWidth - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight);
      const want = text > room + 0.5 ? Math.max(10, Math.floor(full * room / text * 2) / 2) + "px" : "";
      if (b.style.fontSize !== want) b.style.fontSize = want;
    });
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
    // Abbruch (data-hb-cancel) with changes: ask first, "Zurück" keeps them.
    // Only its own part counts (and is dropped): the guard around the button
    // or its form, else the guards in its dialog, else the whole page.
    const part = e.submitter && e.submitter.hasAttribute("data-hb-cancel") ? partGuards(e.submitter) : null;
    if (part && part.some((g) => g.hasAttribute("data-hb-dirty"))) {
      e.preventDefault();
      e.stopImmediatePropagation();
      leaveTo = null;
      dismissLater = null;
      sendLater = { form, submitter: e.submitter, others: part };
      discardBack = discardBack || buildDiscard();
      ui.openDialog(discardBack, e.submitter);
      return;
    }
    const others = guards().filter((g) => g.hasAttribute("data-hb-dirty") && !own(g));
    // a cancel touches only its own part: the rest of the page keeps its changes
    if (others.length && !fromBar && !part) {
      e.preventDefault();
      e.stopImmediatePropagation();
      leaveTo = null;
      dismissLater = null;
      sendLater = { form, submitter: e.submitter || null, others };
      discardBack = discardBack || buildDiscard();
      ui.openDialog(discardBack, e.submitter || document.activeElement);
      return;
    }
    submitting = true;
    setTimeout(() => { submitting = false; syncSave(); }, 0);
    guards().filter(own).forEach((g) => g.removeAttribute("data-hb-dirty"));
  }, true);
  function partGuards(el) {
    const G = "[data-hb-guard]";
    const own = el.closest(G) || (el.form && el.form.closest(G));
    if (own) return [own];
    const box = el.closest(".hb-modal-back");
    return box ? guards().filter((g) => box.contains(g)) : guards();
  }
  // closing a dialog (Escape, a close button, a click beside) with changes
  // in it asks the same; "Verwerfen" drops them and closes the dialog
  let dismissLater = null;
  function dismiss(top) {
    if (!top) return;
    const dirty = top !== discardBack && guards().some((g) => top.contains(g) && g.hasAttribute("data-hb-dirty"));
    if (dirty) {
      leaveTo = null;
      sendLater = null;
      dismissLater = top;
      discardBack = discardBack || buildDiscard();
      ui.openDialog(discardBack, document.activeElement);
      return;
    }
    ui.closeDialog();
  }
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
    const box = dismissLater;
    leaveTo = null;
    sendLater = null;
    dismissLater = null;
    ui.closeDialog();
    if (box) {
      guards().filter((g) => box.contains(g)).forEach((g) => {
        g.dispatchEvent(new CustomEvent("hb-discard", { bubbles: true }));
        g.removeAttribute("data-hb-dirty");
      });
      ui.closeDialog();
      return;
    }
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
      if (top) { e.preventDefault(); if (mayDismiss(top)) dismiss(top); return; }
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
    if (downWithPanel && t instanceof Element && !t.closest(".hb-helppanel, .hb-helpbtn, .hb-lightbox")) ui.closeHelp(true);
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
      dismissLater = null;
      discardBack = discardBack || buildDiscard();
      ui.openDialog(discardBack, away);
      return;
    }
    const ask = t.closest("[data-hb-ask]");
    if (ask) { e.preventDefault(); ui.openDialog(ask.dataset.hbAsk, ask); return; }
    if (t.closest(".hb-modal [data-hb-close]")) { e.preventDefault(); dismiss(t.closest(".hb-modal-back") || topDialog()); return; }
    // beside the dialog; a click that only closed the help leaves it open
    if (t.classList.contains("hb-modal-back") && !beside && downOn === t) {
      const top = topDialog();
      if (top === t) { if (mayDismiss(top)) dismiss(top); return; }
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

  // ---- double click / keyboard: open a row ----
  // <table data-hb-open="SELECTOR">. Two kinds:
  // - one button for the list (e.g. "#edit-button"): rows are tr.hb-clickable,
  //   their own click selects them; open presses that button.
  // - a button in every row (e.g. ".hb-open"): the selector matches inside the
  //   row; open presses the row's own button, no selection.
  // Double click on a row (not on its controls) opens it. With the focus in
  // the list: arrow up / down, Home / End move to a row (one-button lists
  // also select it), Enter opens it. Focus elsewhere: no list action.
  function openSel(table) { return table.getAttribute("data-hb-open"); }
  function openPerRow(table) {
    const r = table.querySelector("tbody tr");
    try { return !!(r && r.querySelector(openSel(table))); } catch (_) { return false; }
  }
  function openTarget(table, row) {
    const sel = openSel(table);
    const btn = (row && row.querySelector(sel)) || (openPerRow(table) ? null : document.querySelector(sel));
    return btn && !btn.disabled && btn.getAttribute("aria-disabled") !== "true" ? btn : null;
  }
  function listRows(table) {
    const per = openPerRow(table), sel = openSel(table);
    const rows = per ? [...table.tBodies].flatMap((b) => [...b.rows]).filter((r) => r.querySelector(sel))
      : [...table.querySelectorAll("tbody tr.hb-clickable")];
    return rows.filter((r) => r.offsetParent !== null);
  }
  function listRowOf(table, el) {
    const tr = el && el.closest && el.closest("tr");
    return tr && listRows(table).includes(tr) ? tr : null;
  }
  function listCurrent(table, from) {
    const own = listRowOf(table, from);
    if (own || openPerRow(table)) return own;
    return listRows(table).find((r) => r.classList.contains("selected") || r.getAttribute("aria-selected") === "true"
      || (r.querySelector("input[type=radio]") || {}).checked) || null;
  }
  function listFocus(row) {
    const ctl = row.querySelector("input[type=radio], input[type=checkbox]");
    if (ctl && !openPerRow(row.closest("table"))) { ctl.focus({ preventScroll: true }); }
    else {
      row.closest("table").querySelectorAll("tbody tr[tabindex='0']").forEach((r) => r.setAttribute("tabindex", "-1"));
      row.setAttribute("tabindex", "0");
      row.focus({ preventScroll: true });
    }
    row.scrollIntoView({ block: "nearest" });
  }
  function listKeys(table) {
    // rows without their own radio become focusable (one tab stop)
    const rows = listRows(table);
    if (!rows.length) return;
    if (!openPerRow(table) && rows[0].querySelector("input[type=radio], input[type=checkbox]")) return;
    const cur = listCurrent(table) || rows[0];
    rows.forEach((r) => r.setAttribute("tabindex", r === cur ? "0" : "-1"));
  }
  ui.listKeys = listKeys;
  const CONTROLS = "a, button, input, select, textarea, label, [contenteditable]";
  document.addEventListener("mousedown", (e) => {
    // no word selection from the double click
    if (e.detail < 2 || !e.target.closest) return;
    const table = e.target.closest("table[data-hb-open]");
    if (table && !e.target.closest(CONTROLS) && listRowOf(table, e.target)) e.preventDefault();
  });
  document.addEventListener("dblclick", (e) => {
    const table = e.target.closest && e.target.closest("table[data-hb-open]");
    if (!table || e.target.closest(CONTROLS)) return;
    const row = listRowOf(table, e.target);
    const btn = row && openTarget(table, row);
    if (btn) { e.preventDefault(); btn.click(); }
  });
  /* Enter in a field sends its form with the form's first submit button.
     On step pages that is a step chip (form=), so Enter would jump to another
     step. A step chip never answers Enter: a field in a button row (Nr +
     anlegen) presses that row's first button, any other field does nothing. */
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Enter" || e.isComposing || e.altKey || e.ctrlKey || e.metaKey) return;
    const t = e.target;
    if (!(t instanceof HTMLInputElement) || !t.form) return;
    if (["button", "submit", "reset", "checkbox", "radio", "file", "image"].includes(t.type)) return;
    const first = Array.from(t.form.elements).find((el) => el.type === "submit");
    if (!first || !first.closest(".hb-steps")) return;
    e.preventDefault();
    const row = t.closest(".hb-buttons, .hb-fieldrow");
    const btn = row && row.querySelector(".hb-btn:not(.hb-danger):not(:disabled)");
    if (btn) btn.click();
  }, true);
  document.addEventListener("keydown", (e) => {
    if (e.defaultPrevented || e.altKey || e.ctrlKey || e.metaKey) return;
    const t = e.target;
    const table = t && t.closest && t.closest("table[data-hb-open]");
    if (!table) return;
    if (t.matches("input:not([type=radio], [type=checkbox]), select, textarea, button, a, [contenteditable]")) return;
    const rows = listRows(table);
    if (!rows.length) return;
    const cur = listCurrent(table, t);
    let next = null;
    if (e.key === "ArrowDown") next = cur ? rows[Math.min(rows.indexOf(cur) + 1, rows.length - 1)] : rows[0];
    else if (e.key === "ArrowUp") next = cur ? rows[Math.max(rows.indexOf(cur) - 1, 0)] : rows[0];
    else if (e.key === "Home") next = rows[0];
    else if (e.key === "End") next = rows[rows.length - 1];
    else if (e.key === "Enter") {
      const btn = cur && openTarget(table, cur);
      if (btn) { e.preventDefault(); btn.click(); }
      return;
    } else return;
    e.preventDefault();
    if (next && next !== cur && !openPerRow(table)) next.click();
    if (next) listFocus(next);
  });

  // ---- sortable tables ----
  // <table data-hb-sort[="name"]>: the cells of the last head row sort the
  // rows (click, Enter, Space); again: the other way round. th.no-sort stays
  // put. Key: the cell's data-sort (a plain number or text), else the value
  // of a field in it (input, select; read at the click, typing never moves a
  // row), else its text:
  // a German number with unit ("1.234,5 kWh", "18,83 €") counts as a number
  // when every filled cell of the column is one, other text goes in German
  // order. Empty cells always last. Each tbody sorts on its own; tfoot,
  // rows without td (group heads) and tr[data-hb-fixed] keep their place:
  // before the first moving row they stay on top, after it at the bottom.
  // Start: aria-sort="ascending|descending" on a head cell. With a name, the
  // browser keeps the choice. Rebuilt rows are sorted again by themselves.
  const SORT_TABLE = "table[data-hb-sort]";
  let sortObs = null;
  const sortCollator = new Intl.Collator("de", { numeric: true, sensitivity: "base" });
  function sortHeads(table) {
    const head = table.tHead && table.tHead.rows[table.tHead.rows.length - 1];
    if (!head) return [];
    const out = [];
    let col = 0;
    for (const th of head.cells) {
      if (!th.classList.contains("no-sort") && th.getAttribute("data-sort-method") !== "none") out.push({ th, col });
      col += th.colSpan;
    }
    return out;
  }
  function sortCellAt(row, col) {
    let c = 0;
    for (const cell of row.cells) { if (c === col) return cell; c += cell.colSpan; if (c > col) return null; }
    return null;
  }
  function sortGerman(text) {
    const m = text.replace(/[\s  ]+/g, " ").trim().match(/^([-−+]?)(\d{1,3}(?:\.\d{3})+|\d+)(?:,(\d+))?(?:\s?[^\d\s][^\d]*)?$/);
    if (!m) return null;
    const n = Number(m[2].replace(/\./g, "") + (m[3] ? "." + m[3] : ""));
    return m[1] === "-" || m[1] === "−" ? -n : n;
  }
  function sortFixed(row) { return row.hasAttribute("data-hb-fixed") || !row.querySelector(":scope > td"); }
  function sortName(table) { const n = table.getAttribute("data-hb-sort"); return n ? "hb-sort:" + n : ""; }
  function sortState(table) {
    const heads = sortHeads(table);
    const on = heads.find((h) => /^(ascending|descending)$/.test(h.th.getAttribute("aria-sort") || ""));
    return on ? { col: on.col, dir: on.th.getAttribute("aria-sort") } : null;
  }
  function sortMark(table, state) {
    for (const { th, col } of sortHeads(table)) {
      th.setAttribute("aria-sort", state && state.col === col ? state.dir : "none");
      if (!th.hasAttribute("tabindex")) th.tabIndex = 0;
    }
  }
  function sortRows(table, state) {
    if (!state) return;
    for (const body of table.tBodies) {
      const rows = [...body.rows];
      const moving = rows.filter((r) => !sortFixed(r));
      if (moving.length < 2) continue;
      const first = rows.indexOf(moving[0]);
      const top = rows.slice(0, first).filter(sortFixed);
      const bottom = rows.slice(first).filter(sortFixed);
      const keys = moving.map((r, i) => {
        const cell = sortCellAt(r, state.col);
        const field = cell && !cell.hasAttribute("data-sort")
          ? cell.querySelector(":scope > :is(input:not([type=checkbox], [type=radio], [type=hidden], [type=button], [type=submit]), select)") : null;
        const raw = !cell ? "" : cell.hasAttribute("data-sort") ? cell.getAttribute("data-sort") : field ? field.value : cell.textContent;
        return { r, i, raw: raw.trim(), own: !!(cell && (cell.hasAttribute("data-sort") || field)) };
      });
      const filled = keys.filter((k) => k.raw !== "");
      const asNum = (k) => (k.own ? (k.raw !== "" && isFinite(Number(k.raw)) ? Number(k.raw) : null) : sortGerman(k.raw));
      const numeric = filled.length > 0 && filled.every((k) => asNum(k) !== null);
      const sign = state.dir === "descending" ? -1 : 1;
      keys.sort((a, b) => {
        if ((a.raw === "") !== (b.raw === "")) return a.raw === "" ? 1 : -1;
        const d = a.raw === "" ? 0 : numeric ? asNum(a) - asNum(b) : sortCollator.compare(a.raw, b.raw);
        return d ? sign * d : a.i - b.i;
      });
      const order = [...top, ...keys.map((k) => k.r), ...bottom];
      if (order.every((r, i) => r === rows[i])) continue;   // no change, no mutation
      order.forEach((r) => body.appendChild(r));
      // the moves just made are no news for the observer; keep the rest
      const moved = new Set(order);
      const rest = sortObs ? sortObs.takeRecords().filter((m) => !(m.target === body
        && [...m.addedNodes, ...m.removedNodes].every((n) => moved.has(n)))) : [];
      if (rest.length) queueMicrotask(() => sortSeen(rest));
    }
  }
  function sortTable(table) {
    if (!table || !table.matches(SORT_TABLE)) return;
    let state = sortState(table);
    const name = sortName(table);
    if (name && !table.hbSortRead) {
      table.hbSortRead = true;
      try {
        const kept = JSON.parse(localStorage.getItem(name) || "null");
        if (kept && sortHeads(table).some((h) => h.col === kept.col)) state = kept;
      } catch (_) { /* no storage */ }
    }
    sortMark(table, state);
    sortRows(table, state);
  }
  ui.sortTable = sortTable;
  function sortBy(th) {
    const table = th.closest(SORT_TABLE);
    const h = sortHeads(table).find((x) => x.th === th);
    if (!h) return;
    const state = { col: h.col, dir: th.getAttribute("aria-sort") === "ascending" ? "descending" : "ascending" };
    const name = sortName(table);
    if (name) try { localStorage.setItem(name, JSON.stringify(state)); } catch (_) { /* no storage */ }
    sortMark(table, state);
    sortRows(table, state);
  }
  document.addEventListener("click", (e) => {
    const th = e.target.closest && e.target.closest(SORT_TABLE + " > thead th");
    if (th && !e.target.closest(CONTROLS)) sortBy(th);
  });
  document.addEventListener("keydown", (e) => {
    if ((e.key !== "Enter" && e.key !== " ") || e.altKey || e.ctrlKey || e.metaKey) return;
    const th = e.target.matches && e.target.matches(SORT_TABLE + " > thead th") ? e.target : null;
    if (th) { e.preventDefault(); sortBy(th); }
  });
  // rows or tables the app builds later: sorted as the table is set. Only
  // new or removed rows count: a value changing in a cell never moves a row.
  const sortDue = new Set();
  const sortRowish = (n) => n.nodeType === 1 && (/^(TR|TBODY|THEAD|TFOOT)$/.test(n.tagName) || !!n.querySelector("tr"));
  function sortSeen(list) {
    for (const m of list) {
      const t = m.target.closest ? m.target.closest(SORT_TABLE) : null;
      if (t && ([...m.addedNodes].some(sortRowish) || [...m.removedNodes].some(sortRowish))) sortDue.add(t);
      for (const n of m.addedNodes) {
        if (n.nodeType !== 1) continue;
        if (n.matches(SORT_TABLE)) sortDue.add(n);
        n.querySelectorAll(SORT_TABLE).forEach((x) => sortDue.add(x));
      }
    }
    if (!sortDue.size) return;
    const due = [...sortDue];
    sortDue.clear();
    due.forEach((t) => { if (t.isConnected) sortTable(t); });
  }
  sortObs = new MutationObserver(sortSeen);
  sortObs.observe(document.documentElement, { childList: true, subtree: true });

  // ---- link to a place in a folded card ----
  // An in-page link (or the address) pointing into a card that folds
  // (details) opens the cards on the way and lights the place up.
  function unfold(el) {
    for (let d = el.closest("details"); d; d = d.parentElement && d.parentElement.closest("details")) d.open = true;
  }
  function lightUp(el) {
    const spot = el.matches("details") ? el.querySelector(":scope > summary") || el : el;
    spot.classList.remove("hb-flash");
    void spot.offsetWidth;
    spot.classList.add("hb-flash");
    setTimeout(() => spot.classList.remove("hb-flash"), 2600);
  }
  function foldedTarget(hash) {
    let id = (hash || "").slice(1);
    try { id = decodeURIComponent(id); } catch (_) { /* keep raw */ }
    const el = id && document.getElementById(id);
    return el && el.closest("details") ? el : null;
  }
  document.addEventListener("click", (e) => {
    if (e.defaultPrevented || e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
    const a = e.target.closest && e.target.closest('a[href^="#"]');
    const el = a && foldedTarget(a.getAttribute("href"));
    if (!el) return;
    unfold(el);   // before the browser scrolls to it
    lightUp(el);
  });
  function unfoldHash() {
    const el = foldedTarget(location.hash);
    if (!el) return;
    unfold(el);
    el.scrollIntoView();
    lightUp(el);
  }
  window.addEventListener("hashchange", unfoldHash);

  // ---- choice with own file ----
  function filePickSync(box) {
    const sel = box.querySelector("select"), btn = box.querySelector(".hb-btn");
    const file = box.querySelector("input[type=file]");
    if (!btn) return;
    if (!sel) { btn.disabled = !(file && file.files && file.files.length); return; }
    const o = sel.selectedOptions[0];
    btn.disabled = !o || o.value === "" || o.hasAttribute("data-hb-own");
  }
  // Without a list: a field that cannot be typed in shows the chosen file
  // name (or "Datei wählen"); a click, Enter or Space opens the file dialog.
  function filePickField(box, field, file) {
    field.readOnly = true;
    if (!field.placeholder) field.placeholder = ((ui.text || {}).filePick) || "Datei wählen";
    const open = () => file.click();
    field.addEventListener("click", open);
    field.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); }
    });
    file.addEventListener("change", () => {
      const f = file.files && file.files[0];
      if (!f) return;               // cancelled: the old choice stays
      field.value = f.name;
      field.title = f.name;
      filePickSync(box);
      field.dispatchEvent(new Event("change", { bubbles: true }));
    });
    filePickSync(box);
  }
  function filePickInit(box) {
    if (box.__hbFilePick) return;
    box.__hbFilePick = true;
    const sel = box.querySelector("select"), file = box.querySelector("input[type=file]");
    const field = !sel && box.querySelector("input:not([type=file])");
    if (field && file) { filePickField(box, field, file); return; }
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


  // ---- documentation page (body.hb-doc) ----
  // Head with path, search and contents; term links to the glossary; links
  // to missing anchors marked; the place a link led to lights up.
  const fold = (s) => s.toLowerCase()   // one char stays one char: positions keep
    .replace(/[äàáâ]/g, "a").replace(/[öòóô]/g, "o").replace(/[üùúû]/g, "u")
    .replace(/[éèê]/g, "e").replace(/ß/g, "s");
  const esc = (s) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const tidy = (s) => (s || "").replace(/\s+/g, " ").trim();
  function make(tag, cls) { const n = document.createElement(tag); if (cls) n.className = cls; return n; }

  // text with every hit of the words marked
  function marked(raw, words) {
    const low = fold(raw);
    const on = new Array(raw.length).fill(false);
    for (const w of words) {
      for (let i = low.indexOf(w); i >= 0 && w; i = low.indexOf(w, i + w.length)) on.fill(true, i, i + w.length);
    }
    let out = "", open = false;
    for (let i = 0; i < raw.length; i++) {
      if (on[i] !== open) { out += on[i] ? "<mark>" : "</mark>"; open = on[i]; }
      out += esc(raw[i]);
    }
    return out + (open ? "</mark>" : "");
  }

  ui.showImage = function (src, alt) {
    const box = make("div", "hb-lightbox");
    box.setAttribute("role", "dialog");
    box.setAttribute("aria-label", alt || "");
    box.tabIndex = -1;
    const img = make("img");
    img.src = src;
    img.alt = alt || "";
    box.append(img);
    const before = document.activeElement;
    const close = () => {
      box.remove();
      document.removeEventListener("keydown", key, true);
      if (before && before.focus) before.focus();
    };
    const key = (e) => { if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); close(); } };
    box.addEventListener("click", close);
    document.addEventListener("keydown", key, true);
    document.body.append(box);
    box.focus();
  };

  // which topics of a list have no anchor in this document (for the app's tests)
  ui.docMissing = (topics) => (topics || []).filter((t) => !document.getElementById(t));

  function docInit() {
    const body = document.body;
    const main = body.classList.contains("hb-doc") && document.querySelector(".hb-content");
    if (!main) return;
    if (/[?&]embed=1(&|$)/.test(location.search) || helpHost()) body.classList.add("hb-embed");
    const t = Object.assign({ search: "Suchen", toc: "Inhalt", back: "Zurück", none: "Nichts gefunden.", path: "Pfad", print: "Drucken", tab: "In eigenem Tab öffnen" }, (ui.text || {}).doc);
    const h1 = main.querySelector("h1");
    const book = tidy(h1 ? h1.textContent : document.title);

    // chapters and their parts, in order
    const sections = [...main.querySelectorAll("section[id]")].filter((s) => s.querySelector(":scope > h2"));
    const marks = [];   // { el, sec, sub, title }
    for (const sec of sections) {
      const title = tidy(sec.querySelector(":scope > h2").textContent);
      marks.push({ el: sec, sec: { id: sec.id, title }, sub: null });
      sec.querySelectorAll(":scope > h3[id]").forEach((h) => marks.push({ el: h, sec: { id: sec.id, title }, sub: { id: h.id, title: tidy(h.textContent) } }));
    }
    const markOf = (node) => {
      let found = null;
      for (const m of marks) {
        if (m.el === node || m.el.contains(node) || (m.el.compareDocumentPosition(node) & Node.DOCUMENT_POSITION_FOLLOWING)) found = m;
        else break;
      }
      return found;
    };

    // head
    const head = make("div", "hb-dochead");
    const crumbs = make("nav", "hb-crumbs");
    crumbs.setAttribute("aria-label", t.path);
    const row = make("div", "hb-dochead-row");
    const back = make("button", "hb-btn hb-icon hb-docback");
    back.type = "button";
    back.title = t.back;
    back.setAttribute("aria-label", t.back);
    back.hidden = true;
    back.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M15 5l-7 7 7 7"/></svg>';
    const find = make("div", "hb-docsearch");
    find.setAttribute("role", "search");
    const input = make("input");
    input.type = "search";
    input.placeholder = t.search;
    input.setAttribute("aria-label", t.search);
    input.autocomplete = "off";
    input.spellcheck = false;
    find.append(input);
    const tocBtn = make("button", "hb-btn hb-doctocbtn");
    tocBtn.type = "button";
    tocBtn.title = t.toc;
    tocBtn.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 6h16M4 12h16M4 18h10"/></svg><span></span>';
    tocBtn.lastChild.textContent = t.toc;
    tocBtn.setAttribute("aria-expanded", "false");
    // print the whole document; open it as a page of its own (from the help panel)
    const printBtn = make("button", "hb-btn hb-icon hb-docprint");
    printBtn.type = "button";
    printBtn.title = t.print;
    printBtn.setAttribute("aria-label", t.print);
    printBtn.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M7 9V3h10v6M7 18H4v-7a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v7h-3"/><path d="M7 14h10v7H7z"/></svg>';
    printBtn.addEventListener("click", () => window.print());
    const tabLink = make("a", "hb-btn hb-icon hb-doctab");
    tabLink.target = "_blank";
    tabLink.rel = "noopener";
    tabLink.title = t.tab;
    tabLink.setAttribute("aria-label", t.tab);
    tabLink.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M14 4h6v6M20 4l-9 9"/><path d="M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/></svg>';
    const pageUrl = (id) => {
      const u = new URL(location.href);
      u.searchParams.delete("embed");
      u.hash = id ? "#" + id : "";
      return u.href;
    };
    tabLink.href = pageUrl("");
    tabLink.hidden = !body.classList.contains("hb-embed");
    row.append(back, find, tocBtn, printBtn, tabLink);
    const results = make("div", "hb-docresults");
    results.hidden = true;
    head.append(crumbs, row, results);

    // contents
    const toc = make("nav", "hb-toc");
    toc.setAttribute("aria-label", t.toc);
    const list = make("ul");
    const tocLinks = new Map();   // id -> a
    for (const sec of sections) {
      const li = make("li");
      const a = make("a", "hb-toc-1");
      a.href = "#" + sec.id;
      a.textContent = tidy(sec.querySelector(":scope > h2").textContent);
      li.append(a);
      tocLinks.set(sec.id, a);
      const subs = sec.querySelectorAll(":scope > h3[id]");
      if (subs.length) {
        const ul = make("ul");
        subs.forEach((h) => {
          const sl = make("li");
          const sa = make("a", "hb-toc-2");
          sa.href = "#" + h.id;
          sa.textContent = tidy(h.textContent);
          tocLinks.set(h.id, sa);
          sl.append(sa);
          ul.append(sl);
        });
        li.append(ul);
      }
      list.append(li);
    }
    toc.append(list);
    // head and contents column take the place of the main area: on a page of
    // its own and inside the frame of an app (header, menu, action bar)
    const page = make("div", "hb-docpage");
    const wrap = make("div", "hb-docbody");
    main.before(page);
    wrap.append(toc, main);
    page.append(head, wrap);
    if (!body.classList.contains("hb-embed") && document.querySelector(".hb-header")) body.classList.add("hb-docframed");

    const setHeadH = () => document.documentElement.style.setProperty("--hb-dochead-h", head.offsetHeight + "px");
    setHeadH();
    if (window.ResizeObserver) new ResizeObserver(setHeadH).observe(head);

    // path and the marked entry of the contents follow the reading position
    let shown = undefined;
    let pinned = null;   // the place a link led to, while the page cannot scroll it to the top
    function current() {
      const line = head.getBoundingClientRect().bottom + 24;
      let cur = null;
      for (const m of marks) { if (m.el.getBoundingClientRect().top <= line) cur = m; else break; }
      const end = window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 4;
      if (pinned && (end || cur === null || marks.indexOf(pinned) > marks.indexOf(cur))) cur = pinned;
      return cur;
    }
    function crumb(href, text) {
      const a = make("a");
      a.href = href;
      a.textContent = text;
      a.title = text;
      return a;
    }
    function update() {
      const cur = current();
      if (cur === shown) return;
      shown = cur;
      const parts = [crumb("#", book)];
      if (cur) parts.push(crumb("#" + cur.sec.id, cur.sec.title));
      if (cur && cur.sub) parts.push(crumb("#" + cur.sub.id, cur.sub.title));
      crumbs.replaceChildren();
      parts.forEach((p, i) => {
        if (i) { const s = make("span", "hb-sep"); s.textContent = "›"; s.setAttribute("aria-hidden", "true"); crumbs.append(s); }
        crumbs.append(p);
      });
      crumbs.lastChild.setAttribute("aria-current", "location");
      tabLink.href = pageUrl(cur ? (cur.sub || cur.sec).id : "");
      toc.querySelectorAll("a.active").forEach((a) => a.classList.remove("active"));
      toc.querySelectorAll("li.hb-open").forEach((li) => li.classList.remove("hb-open"));
      if (!cur) return;
      const a = tocLinks.get(cur.sub ? cur.sub.id : cur.sec.id);
      const chap = tocLinks.get(cur.sec.id);
      if (chap) chap.parentElement.classList.add("hb-open");
      if (a) {
        a.classList.add("active");
        // keep it in sight in the contents column, without moving the page
        if (toc.scrollHeight > toc.clientHeight) {
          const top = a.offsetTop - toc.offsetTop;
          if (top < toc.scrollTop || top > toc.scrollTop + toc.clientHeight - 40) toc.scrollTop = top - toc.clientHeight / 3;
        }
      }
    }
    let frame = 0;
    window.addEventListener("scroll", () => { if (!frame) frame = requestAnimationFrame(() => { frame = 0; update(); }); }, { passive: true });
    window.addEventListener("resize", update);
    const unpin = () => { if (pinned) { pinned = null; update(); } };
    ["wheel", "touchmove"].forEach((ev) => window.addEventListener(ev, unpin, { passive: true }));
    window.addEventListener("keydown", (e) => { if (/^(Arrow|Page|Home|End| )/.test(e.key) && e.target === body) unpin(); });

    // arriving at a place: path, contents, short light
    function flash(el) {
      const spot = el.matches("section") ? el.querySelector(":scope > h2") || el : el;
      spot.classList.remove("hb-flash");
      void spot.offsetWidth;
      spot.classList.add("hb-flash");
      setTimeout(() => spot.classList.remove("hb-flash"), 2600);
    }
    function arrive(id, light) {
      const el = id && document.getElementById(id);
      if (!el || !main.contains(el)) { pinned = null; shown = undefined; update(); return; }
      pinned = markOf(el);
      shown = undefined;
      update();
      if (light) flash(el);
    }
    const hashId = () => { try { return decodeURIComponent(location.hash.slice(1)); } catch (_) { return location.hash.slice(1); } };
    window.addEventListener("hashchange", () => arrive(hashId(), true));

    // back to where the reader was before a link
    const stack = [];
    back.addEventListener("click", () => {
      if (!stack.length) return;
      pinned = null;
      window.scrollTo(0, stack.pop());
      back.hidden = !stack.length;
      update();
    });
    function closeToc() {
      body.classList.remove("hb-toc-open");
      tocBtn.setAttribute("aria-expanded", "false");
    }
    tocBtn.addEventListener("click", () => {
      const open = !body.classList.contains("hb-toc-open");
      body.classList.toggle("hb-toc-open", open);
      tocBtn.setAttribute("aria-expanded", String(open));
      if (open) { const a = toc.querySelector("a.active") || toc.querySelector("a"); if (a) a.focus({ preventScroll: true }); if (a) a.scrollIntoView({ block: "center" }); }
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && body.classList.contains("hb-toc-open")) { e.preventDefault(); e.stopPropagation(); closeToc(); tocBtn.focus(); }
    }, true);

    // every link to a place in this page
    document.addEventListener("click", (e) => {
      const a = e.target instanceof Element && e.target.closest('a[href^="#"]');
      if (!a || a.target || e.defaultPrevented || e.ctrlKey || e.metaKey || e.shiftKey) return;
      const id = (() => { try { return decodeURIComponent(a.hash.slice(1)); } catch (_) { return a.hash.slice(1); } })();
      const el = id ? document.getElementById(id) : null;
      if (id && !el) return;
      e.preventDefault();
      closeToc();
      hideResults();
      if (!a.closest(".hb-crumbs, .hb-toc")) { stack.push(window.scrollY); back.hidden = false; }
      if (!el) { pinned = null; window.scrollTo(0, 0); history.replaceState(null, "", location.pathname + location.search); update(); return; }
      if ("#" + id !== location.hash) history.replaceState(null, "", "#" + encodeURIComponent(id));
      el.scrollIntoView();
      arrive(id, true);
    });
    window.addEventListener("popstate", () => { const id = hashId(); const el = id && document.getElementById(id); if (el) { el.scrollIntoView(); arrive(id, false); } });

    // screenshots open large; inside the help panel over the whole window
    main.addEventListener("click", (e) => {
      const img = e.target instanceof Element && e.target.closest("figure.hb-shot img");
      if (!img) return;
      const host = helpHost();
      (host && host.showImage ? host.showImage : ui.showImage)(img.currentSrc || img.src, img.alt);
    });

    // ---- search ----
    let index = null;
    function buildIndex() {
      index = [];
      for (const sec of sections) {
        const h2 = sec.querySelector(":scope > h2");
        const chap = tidy(h2.textContent);
        let cur = { id: sec.id, title: chap, path: book, parts: [] };
        index.push(cur);
        for (const ch of sec.children) {
          if (ch === h2) continue;
          if (ch.matches("h3[id]")) { cur = { id: ch.id, title: tidy(ch.textContent), path: chap, parts: [] }; index.push(cur); continue; }
          if (ch.matches("dl.hb-glossary")) {
            ch.querySelectorAll(":scope > dt[id]").forEach((dt) => {
              const dd = dt.nextElementSibling;
              index.push({ id: dt.id, title: tidy(dt.textContent), path: chap, parts: [(dt.dataset.terms || "") + " " + (dd ? dd.innerText || dd.textContent : "")] });
            });
            continue;
          }
          cur.parts.push(ch.innerText || ch.textContent);   // innerText: blocks stay apart
        }
      }
      for (const b of index) {
        b.text = tidy(b.parts.join(" "));
        b.low = fold(b.text);
        b.lowTitle = fold(b.title);
      }
    }
    let words = [];
    let active = -1;
    function hideResults() { results.hidden = true; active = -1; }
    function search() {
      const q = tidy(input.value);
      clearHits();
      if (q.length < 2) { hideResults(); return; }
      if (!index) buildIndex();
      words = fold(q).split(" ").filter(Boolean);
      const whole = fold(q);
      const hits = [];
      for (const b of index) {
        if (!words.every((w) => b.lowTitle.includes(w) || b.low.includes(w))) continue;
        let score = b.lowTitle.includes(whole) ? 20 : 0;
        if (b.lowTitle.startsWith(whole)) score += 5;
        for (const w of words) {
          if (b.lowTitle.includes(w)) score += 6;
          score += Math.min(5, b.low.split(w).length - 1);
        }
        hits.push({ b, score });
      }
      hits.sort((x, y) => y.score - x.score);
      results.replaceChildren();
      if (!hits.length) {
        const p = make("p");
        p.textContent = t.none;
        results.append(p);
      }
      for (const { b } of hits.slice(0, 40)) {
        const a = make("a");
        a.href = "#" + b.id;
        a.dataset.hbHit = "";
        let at = -1;
        for (const w of words) { at = b.low.indexOf(w); if (at >= 0) break; }
        let snip = "";
        if (at >= 0) {
          const from = Math.max(0, b.text.lastIndexOf(" ", Math.max(0, at - 40)) + 1);
          const to = Math.min(b.text.length, at + 110);
          snip = (from > 0 ? "… " : "") + b.text.slice(from, to) + (to < b.text.length ? " …" : "");
        }
        a.innerHTML = "<small>" + esc(b.path) + "</small><b>" + marked(b.title, words) + "</b>" + (snip ? "<span>" + marked(snip, words) + "</span>" : "");
        results.append(a);
      }
      results.hidden = false;
      results.scrollTop = 0;
      active = -1;
    }
    let typing = 0;
    input.addEventListener("input", () => { clearTimeout(typing); typing = setTimeout(search, 120); });
    input.addEventListener("focus", () => { if (tidy(input.value).length >= 2 && results.hidden) search(); });
    function move(step) {
      const items = [...results.querySelectorAll("a")];
      if (!items.length) return;
      active = Math.max(-1, Math.min(items.length - 1, active + step));
      if (active < 0) input.focus(); else items[active].focus();
    }
    head.addEventListener("keydown", (e) => {
      if (!e.target.closest(".hb-docsearch, .hb-docresults")) return;
      if (e.key === "ArrowDown") { e.preventDefault(); move(1); }
      else if (e.key === "ArrowUp") { e.preventDefault(); move(-1); }
      else if (e.key === "Enter" && e.target === input) {
        e.preventDefault();
        clearTimeout(typing);
        search();
        const first = results.querySelector("a");
        if (first) first.click();
      } else if (e.key === "Escape" && (!results.hidden || input.value)) {
        // first Escape empties the search; the next one closes the help
        e.preventDefault();
        e.stopPropagation();
        if (!results.hidden) hideResults(); else { input.value = ""; clearHits(); }
        input.focus();
      }
    });
    results.addEventListener("click", (e) => {
      const a = e.target instanceof Element && e.target.closest("a[data-hb-hit]");
      if (!a) return;
      const id = a.hash.slice(1);
      setTimeout(() => showHits(id), 0);
    });
    document.addEventListener("pointerdown", (e) => {
      if (!results.hidden && e.target instanceof Element && !e.target.closest(".hb-docsearch, .hb-docresults")) hideResults();
    });

    // the words searched for, marked in the part the reader went to
    function clearHits() {
      main.querySelectorAll("mark.hb-hit").forEach((m) => m.replaceWith(...m.childNodes));
      main.normalize();
    }
    function showHits(id) {
      clearHits();
      const start = document.getElementById(id);
      if (!start || !words.length) return;
      const nodes = [];
      if (start.matches("section")) nodes.push(...[...start.children].slice(0, [...start.children].findIndex((c) => c.matches("h3[id]")) >>> 0));
      else if (start.matches("dt")) nodes.push(start, start.nextElementSibling);
      else {
        nodes.push(start);
        for (let n = start.nextElementSibling; n && !n.matches("h2, h3"); n = n.nextElementSibling) nodes.push(n);
      }
      for (const root of nodes.filter(Boolean)) {
        const texts = [];
        const walk = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
        while (walk.nextNode()) texts.push(walk.currentNode);
        for (const node of texts) {
          const html = marked(node.nodeValue, words);
          if (!html.includes("<mark>")) continue;
          const tmp = make("span");
          tmp.innerHTML = html.replace(/<mark>/g, '<mark class="hb-hit">');
          node.replaceWith(...tmp.childNodes);
        }
      }
    }

    // ---- glossary: the first mention of a term in each part links to it ----
    const entries = main.querySelectorAll("dl.hb-glossary > dt[id]");
    const byName = new Map();
    entries.forEach((dt) => {
      const dd = dt.nextElementSibling;
      let def = dd ? tidy(dd.textContent) : "";
      if (def.length > 180) def = def.slice(0, 177).replace(/\s\S*$/, "") + " …";
      const names = [tidy(dt.textContent), ...(dt.dataset.terms || "").split(",").map(tidy)].filter(Boolean);
      names.forEach((n) => { if (!byName.has(n)) byName.set(n, { id: dt.id, def }); });
    });
    let termRe = null;
    if (byName.size) {
      const alts = [...byName.keys()].sort((a, b) => b.length - a.length).map((n) => n.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|");
      try { termRe = new RegExp("(?<![\\p{L}\\p{N}_-])(" + alts + ")(?![\\p{L}\\p{N}_])", "gu"); } catch (_) { termRe = null; }
    }
    if (termRe) {
      const skip = "a, h1, h2, code, kbd, pre, button, input, select, textarea, svg, mark, .hb-ui, .hb-where, .hb-noterm";
      const found = [];   // [text node, seen set]
      for (const sec of sections) {
        let seen = new Set();
        const walk = document.createTreeWalker(sec, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT, {
          acceptNode(n) {
            if (n.nodeType === 1) {
              if (n.matches("h3, h4, dt")) { seen = new Set(); return NodeFilter.FILTER_REJECT; }   // a new part
              return n.matches(skip) ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_SKIP;
            }
            termRe.lastIndex = 0;
            return termRe.test(n.nodeValue) ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_REJECT;
          },
        });
        while (walk.nextNode()) found.push([walk.currentNode, seen]);
      }
      for (const [node, seen] of found) {
        const dd = node.parentElement.closest("dl.hb-glossary > dd");
        const self = dd && dd.previousElementSibling ? dd.previousElementSibling.id : "";
        const s = node.nodeValue;
        const frag = document.createDocumentFragment();
        let last = 0;
        let m;
        termRe.lastIndex = 0;
        while ((m = termRe.exec(s))) {
          const info = byName.get(m[1]);
          if (!info || seen.has(info.id) || info.id === self) continue;
          seen.add(info.id);
          frag.append(s.slice(last, m.index));
          const a = make("a", "hb-term");
          a.href = "#" + info.id;
          a.title = info.def;
          a.textContent = m[1];
          frag.append(a);
          last = m.index + m[1].length;
        }
        if (last) { frag.append(s.slice(last)); node.replaceWith(frag); }
      }
    }

    // ---- links: empty a.hb-ref gets the name of its target; missing targets show ----
    main.querySelectorAll('a[href^="#"]').forEach((a) => {
      const id = a.getAttribute("href").slice(1);
      if (!id) return;
      const el = document.getElementById(id);
      if (!el) {
        a.classList.add("hb-broken");
        console.warn("Habitron UI doc: link to a missing place #" + id);
        return;
      }
      if (a.classList.contains("hb-ref") && !tidy(a.textContent)) {
        let name = "";
        if (el.matches("section")) name = tidy((el.querySelector(":scope > h2") || el).textContent);
        else if (el.matches("h2, h3, h4, dt")) name = tidy(el.textContent);
        else { const m = markOf(el); name = m ? (m.sub || m.sec).title : tidy(el.textContent).slice(0, 60); }
        a.textContent = name;
      }
    });

    // start: at the topic the app asked for
    const go = () => {
      const id = hashId();
      const el = id && document.getElementById(id);
      if (el) el.scrollIntoView();
      arrive(id, !!el);
    };
    go();
    // pictures above the topic change the layout while they load
    if (document.readyState !== "complete") {
      let moved = false;
      const mark = () => { moved = true; };
      ["wheel", "touchmove", "keydown"].forEach((ev) => window.addEventListener(ev, mark, { once: true, passive: true }));
      window.addEventListener("load", () => {
        if (moved) return;
        const el = hashId() && document.getElementById(hashId());
        if (el) el.scrollIntoView();
        shown = undefined;
        update();
      });
    }
  }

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
    document.querySelectorAll("table[data-hb-open]").forEach(listKeys);
    document.querySelectorAll(SORT_TABLE).forEach(sortTable);
    document.querySelectorAll(".hb-reveal").forEach((b) => { if (!b.type) b.type = "button"; reveal(b, b.getAttribute("aria-pressed") === "true"); });
    pageNavInit();
    docInit();
    if (location.hash) unfoldHash();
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
