// The window frame on Windows: the app has no OS title bar there, so the top
// bar is the drag area and these caption buttons (46 x 32, Windows' own size)
// sit at the physical top right in every language. Built once, outside the
// redrawn page, so hover and focus survive snapshots. Linux keeps its native
// frame and gets none of this.
//
// The maximise button also opens Windows 11 Snap Layouts: Rust answers the
// OS hit test there (src/winshell.rs) and sends hover/press back as
// `kq:caption` events, because the page then gets no mouse events on it.
import { h } from "./dom.js";
import { productName, t } from "./i18n.js";

const SVG_NS = "http://www.w3.org/2000/svg";

// Segoe Fluent-style 10 px caption glyphs.
const GLYPHS = {
  min: "M0 5h10",
  max: "M.5.5h9v9h-9z",
  restore: "M2.5 2.5h7v7h-7zM.5 7.5v-7h7",
  close: "M0 0l10 10M10 0 0 10",
};

function glyph(d) {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 10 10");
  svg.setAttribute("aria-hidden", "true");
  const path = document.createElementNS(SVG_NS, "path");
  path.setAttribute("d", d);
  svg.append(path);
  return svg;
}

let buttons = null;

/** Whether this window draws its own frame. */
export function frameless(info) {
  return !!window.__TAURI__ && info?.os === "windows";
}

/** Adds the caption buttons; call once at boot. Relabels on language change via relabel(). */
export async function mountFrame(info) {
  if (!frameless(info)) return;
  document.documentElement.classList.add("frameless");
  const win = window.__TAURI__.window.getCurrentWindow();
  const min = h("button", { type: "button", class: "cap", tabindex: "-1", onclick: () => win.minimize() }, glyph(GLYPHS.min));
  const max = h("button", { type: "button", class: "cap", tabindex: "-1", onclick: () => win.toggleMaximize() }, glyph(GLYPHS.max));
  const close = h("button", { type: "button", class: "cap cap-close", tabindex: "-1", onclick: () => win.close() }, glyph(GLYPHS.close));
  // Caption buttons stay out of the tab order, as in Windows; Alt+Space and
  // the keyboard shortcuts for the window still work.
  const bar = h("div", { class: "captions", dir: "ltr", role: "group" }, min, max, close);
  document.body.append(bar);
  buttons = { bar, min, max, close, maximized: false };

  const sync = async () => {
    buttons.maximized = await win.isMaximized();
    max.replaceChildren(glyph(buttons.maximized ? GLYPHS.restore : GLYPHS.max));
    relabel();
  };
  win.onResized(sync);
  await sync();
  window.__TAURI__.event.listen("kq:caption", (e) => {
    max.classList.toggle("hover", e.payload === "hover" || e.payload === "press");
    max.classList.toggle("press", e.payload === "press");
  });
}

/** Sets the buttons' labels in the current language. */
export function relabel() {
  if (!buttons) return;
  buttons.bar.setAttribute("aria-label", productName());
  buttons.min.setAttribute("aria-label", t("frame.minimize"));
  buttons.max.setAttribute("aria-label", t(buttons.maximized ? "frame.restore" : "frame.maximize"));
  buttons.close.setAttribute("aria-label", t("frame.close"));
  for (const b of [buttons.min, buttons.max, buttons.close]) b.title = b.getAttribute("aria-label");
}

/** Marks the top bar and its non-interactive parts as the window's drag area. */
export function dragRegion(...els) {
  for (const el of els) el?.setAttribute("data-tauri-drag-region", "");
}

/** Asks the taskbar to flash the app's button while the window is not in front. */
export function attention(critical) {
  if (!window.__TAURI__ || document.hasFocus()) return;
  // 1: critical (flashes until focused), 2: informational (flashes once).
  window.__TAURI__.window.getCurrentWindow().requestUserAttention(critical ? 1 : 2).catch(() => {});
}
