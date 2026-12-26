// The Taut parts that need more than a class name (css/parts.css has the rest).
import { drawing, h, rovingRadio } from "./dom.js";
import { t } from "./i18n.js";

/** A row of radio buttons (one choice of a few), labelled by element `id`. */
export function choice(id, options, value, onPick) {
  const group = h("div", { class: "rs-seg", role: "radiogroup", "aria-labelledby": id },
    options.map(([v, text, attrs]) => h("button", {
      type: "button", role: "radio", "aria-checked": String(v === value), tabindex: v === value ? "0" : "-1",
      dataset: { key: `seg:${id}:${v}` }, onclick: () => onPick(v), ...(attrs || {}),
    }, text)));
  rovingRadio(group);
  return group;
}

/** An on/off switch, labelled by element `id`: a taut line is on, a dip is off, and the word says it too. */
export function toggle(id, on, onChange, disabled = false) {
  return h("button", {
    type: "button", class: "switch", role: "switch", "aria-checked": String(on), "aria-labelledby": id,
    disabled, title: disabled ? t("managed.locked") : null, dataset: { key: `sw:${id}` }, onclick: () => onChange(!on),
  }, h("span", { "aria-hidden": "true" }, t(on ? "settings.quiet_on" : "settings.quiet_off")),
  drawing("0 0 52 24", "", '<path class="taut" d="M1 8H51"/><path class="dip" d="M1 8H10C16 8 15 18 21 18H31C37 18 36 8 42 8H51"/><circle r="4.5"/>'));
}

const LINES = { ok: "M1 7H31", gap: "M1 4H8C11 4 11 12 14 12H18C21 12 21 4 24 4H31", unk: "M2 7H31" };

/** The state of a level as a small line: straight (fine), a trench (a problem), dots (not checked). Beside its word. */
export function line(level) {
  const kind = level === "unknown" || level === "na" ? "unk" : level === "ok" || level === "info" ? "ok" : "gap";
  return drawing("0 0 32 15", `ln ${kind}`, `<path d="${LINES[kind]}"/>`);
}
