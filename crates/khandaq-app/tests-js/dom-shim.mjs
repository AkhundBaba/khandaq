// A minimal DOM for the UI tests: just enough of elements, text, attributes,
// events (capture and bubble), focus, form-control values and a small CSS
// selector engine for ui/js/dom.js, notices.js and the screens' segmented
// controls to run under `node --test`, with no packages. Not a browser:
// no layout, no styles, no parser beyond what the app's own code uses.
//
// Import it before any app module: it installs `window`, `document` and the
// other globals those modules read when they load.

class Event {
  constructor(type, init = {}) {
    this.type = type;
    this.bubbles = !!init.bubbles;
    this.cancelable = init.cancelable !== false;
    this.defaultPrevented = false;
    this.target = null;
    this.currentTarget = null;
    this.relatedTarget = init.relatedTarget ?? null;
    this.key = init.key;
    this.stopped = false;
  }
  preventDefault() { if (this.cancelable) this.defaultPrevented = true; }
  stopPropagation() { this.stopped = true; }
}
class KeyboardEvent extends Event {}
class FocusEvent extends Event {}
class PointerEvent extends Event {}

class EventTarget {
  constructor() { this._listeners = []; }
  addEventListener(type, fn, opts) {
    const capture = opts === true || !!opts?.capture;
    if (!this._listeners.some((l) => l.type === type && l.fn === fn && l.capture === capture)) this._listeners.push({ type, fn, capture });
  }
  removeEventListener(type, fn, opts) {
    const capture = opts === true || !!opts?.capture;
    this._listeners = this._listeners.filter((l) => !(l.type === type && l.fn === fn && l.capture === capture));
  }
  _fire(ev, phase) {
    ev.currentTarget = this;
    for (const l of [...this._listeners]) {
      if (l.type !== ev.type) continue;
      if (phase === "capture" && !l.capture) continue;
      if (phase === "bubble" && l.capture) continue;
      l.fn.call(this, ev);
    }
  }
  dispatchEvent(ev) {
    ev.target = this;
    const path = [];
    for (let n = this.parentNode; n; n = n.parentNode) path.push(n);
    for (const n of [...path].reverse()) { if (ev.stopped) break; n._fire(ev, "capture"); }
    if (!ev.stopped) this._fire(ev, "target");
    if (ev.bubbles) for (const n of path) { if (ev.stopped) break; n._fire(ev, "bubble"); }
    return !ev.defaultPrevented;
  }
}

class Node extends EventTarget {
  constructor() {
    super();
    this.parentNode = null;
    this.childNodes = [];
  }
  get parentElement() { return this.parentNode instanceof Element ? this.parentNode : null; }
  get firstChild() { return this.childNodes[0] || null; }
  get isConnected() {
    let n = this;
    while (n.parentNode) n = n.parentNode;
    return n === document;
  }
  get nextSibling() {
    const p = this.parentNode;
    return p ? p.childNodes[p.childNodes.indexOf(this) + 1] || null : null;
  }
  contains(other) {
    for (let n = other; n; n = n.parentNode) if (n === this) return true;
    return false;
  }
  remove() {
    const p = this.parentNode;
    if (!p) return;
    // Removing the focused element (or its container) leaves focus on <body>.
    const a = document._active;
    p.childNodes.splice(p.childNodes.indexOf(this), 1);
    this.parentNode = null;
    if (a && this.contains(a)) document._active = null;
  }
  _adopt(child) {
    if (typeof child === "string") child = document.createTextNode(child);
    if (child.contains(this)) throw new Error("HierarchyRequestError");
    child.remove();
    child.parentNode = this;
    return child;
  }
  appendChild(child) { this.childNodes.push(this._adopt(child)); return child; }
  insertBefore(child, ref) {
    if (!ref) return this.appendChild(child);
    const c = this._adopt(child);
    this.childNodes.splice(this.childNodes.indexOf(ref), 0, c);
    return child;
  }
  append(...nodes) { for (const n of nodes) this.appendChild(n); }
  replaceWith(...nodes) {
    const p = this.parentNode;
    if (!p) return;
    const next = this.nextSibling;
    this.remove();
    for (const n of nodes) p.insertBefore(n, next);
  }
  after(...nodes) {
    const p = this.parentNode;
    const next = this.nextSibling;
    for (const n of nodes) p.insertBefore(n, next);
  }
  before(...nodes) {
    const p = this.parentNode;
    for (const n of nodes) p.insertBefore(n, this);
  }
  replaceChildren(...nodes) {
    for (const c of [...this.childNodes]) c.remove();
    this.append(...nodes.map((n) => (typeof n === "string" ? new Text(n) : n)));
  }
  get previousElementSibling() {
    const p = this.parentNode;
    if (!p) return null;
    const sibs = p.childNodes.filter((n) => n.nodeType === 1);
    return sibs[sibs.indexOf(this) - 1] || null;
  }
  get nextElementSibling() {
    const p = this.parentNode;
    if (!p) return null;
    const sibs = p.childNodes.filter((n) => n.nodeType === 1);
    return sibs[sibs.indexOf(this) + 1] || null;
  }
}
Node.ELEMENT_NODE = 1;
Node.TEXT_NODE = 3;

class Text extends Node {
  constructor(data) { super(); this.data = String(data); this.nodeType = 3; }
  get textContent() { return this.data; }
  set textContent(v) { this.data = String(v); }
  cloneNode() { return new Text(this.data); }
  isEqualNode(o) { return o instanceof Text && o.data === this.data; }
}

const FORM = new Set(["INPUT", "TEXTAREA", "SELECT", "BUTTON"]);
const TEXTY = new Set(["text", "password", "search", "url", "tel", ""]);

class Element extends Node {
  constructor(tag) {
    super();
    this.nodeType = 1;
    this.tagName = tag.toUpperCase();
    this.attrs = new Map();
    // Inline styles: plain properties plus setProperty/getPropertyValue (custom properties).
    this.style = { setProperty(k, v) { this[k] = String(v); }, getPropertyValue(k) { return this[k] ?? ""; } };
    this.scrollTop = 0;
    this.scrollLeft = 0;
    const el = this;
    this.dataset = new Proxy({}, {
      get: (_, k) => el.getAttribute(`data-${String(k).replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`) ?? undefined,
      set: (_, k, v) => { el.setAttribute(`data-${String(k).replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`, v); return true; },
    });
    this.classList = {
      contains: (c) => el.className.split(/\s+/).includes(c),
      add: (c) => { if (!el.classList.contains(c)) el.className = `${el.className} ${c}`.trim(); },
      remove: (c) => { el.className = el.className.split(/\s+/).filter((x) => x && x !== c).join(" "); },
      toggle: (c, on) => { const want = on ?? !el.classList.contains(c); if (want) el.classList.add(c); else el.classList.remove(c); return want; },
    };
  }
  get children() { return this.childNodes.filter((n) => n instanceof Element); }
  getAttribute(k) { return this.attrs.has(k) ? this.attrs.get(k) : null; }
  setAttribute(k, v) { this.attrs.set(k, String(v)); }
  hasAttribute(k) { return this.attrs.has(k); }
  removeAttribute(k) { this.attrs.delete(k); }
  toggleAttribute(k, on) { if (on ?? !this.hasAttribute(k)) this.setAttribute(k, ""); else this.removeAttribute(k); }
  get id() { return this.getAttribute("id") || ""; }
  set id(v) { this.setAttribute("id", v); }
  get className() { return this.getAttribute("class") || ""; }
  set className(v) { this.setAttribute("class", v); }
  get hidden() { return this.hasAttribute("hidden"); }
  set hidden(v) { this.toggleAttribute("hidden", !!v); }
  get disabled() { return this.hasAttribute("disabled"); }
  set disabled(v) { this.toggleAttribute("disabled", !!v); }
  get open() { return this.hasAttribute("open"); }
  set open(v) { this.toggleAttribute("open", !!v); }
  get type() { return this.getAttribute("type") || (this.tagName === "BUTTON" ? "submit" : this.tagName === "INPUT" ? "text" : ""); }
  get tabIndex() { return Number(this.getAttribute("tabindex") ?? (this._focusable() ? 0 : -1)); }

  get textContent() { return this.childNodes.map((n) => n.textContent).join(""); }
  set textContent(v) {
    for (const c of [...this.childNodes]) c.remove();
    if (v !== "" && v != null) this.appendChild(new Text(v));
  }

  // Form controls: value, default value, checkedness, selection.
  get defaultValue() { return this.tagName === "TEXTAREA" ? this.textContent : this.getAttribute("value") || ""; }
  set defaultValue(v) { if (this.tagName === "TEXTAREA") this.textContent = v; else this.setAttribute("value", v); }
  get value() {
    if (this.tagName === "SELECT") {
      const opts = this.querySelectorAll("option");
      const sel = opts.find((o) => o._selected ?? o.hasAttribute("selected")) || opts[0];
      return sel ? sel.value : "";
    }
    if (this.tagName === "OPTION") return this.getAttribute("value") ?? this.textContent;
    if (this._dirty) return this._value;
    return this.tagName === "INPUT" && this.type === "checkbox" ? this.getAttribute("value") ?? "on" : this.defaultValue;
  }
  set value(v) {
    if (this.tagName === "SELECT") {
      for (const o of this.querySelectorAll("option")) o._selected = o.value === String(v);
      return;
    }
    if (this.tagName === "OPTION") { this.setAttribute("value", v); return; }
    this._value = String(v);
    this._dirty = true;
    this._sel = [this._value.length, this._value.length, "none"];
  }
  get defaultChecked() { return this.hasAttribute("checked"); }
  set defaultChecked(v) { this.toggleAttribute("checked", !!v); }
  get checked() { return this._checked ?? this.defaultChecked; }
  set checked(v) { this._checked = !!v; }
  _texty() { return this.tagName === "TEXTAREA" || (this.tagName === "INPUT" && TEXTY.has(this.getAttribute("type") || "")); }
  get selectionStart() { return this._texty() ? (this._sel || [this.value.length])[0] : null; }
  get selectionEnd() { return this._texty() ? (this._sel || [0, this.value.length])[1] : null; }
  get selectionDirection() { return this._texty() ? (this._sel || [0, 0, "none"])[2] : null; }
  setSelectionRange(s, e, d = "none") {
    if (!this._texty()) throw new Error("InvalidStateError");
    this._sel = [s, e, d];
  }

  _focusable() {
    if (this.hasAttribute("tabindex")) return true;
    if (FORM.has(this.tagName)) return !this.disabled;
    if (this.tagName === "A") return this.hasAttribute("href");
    return this.tagName === "SUMMARY";
  }
  focus() {
    if (!this.isConnected || !this._focusable() || document.activeElement === this) return;
    const prev = document._active;
    document._active = this;
    if (prev) prev.dispatchEvent(new FocusEvent("focusout", { bubbles: true, relatedTarget: this }));
    this.dispatchEvent(new FocusEvent("focus"));
    this.dispatchEvent(new FocusEvent("focusin", { bubbles: true, relatedTarget: prev }));
  }
  blur() { if (document._active === this) document._active = null; }
  click() {
    if (this.disabled) return;
    this.dispatchEvent(new Event("click", { bubbles: true }));
  }

  cloneNode(deep = false) {
    const c = document.createElement(this.tagName.toLowerCase());
    for (const [k, v] of this.attrs) c.attrs.set(k, v);
    if (deep) for (const n of this.childNodes) c.appendChild(n.cloneNode(true));
    return c;
  }
  isEqualNode(o) {
    if (!(o instanceof Element) || o.tagName !== this.tagName || o.attrs.size !== this.attrs.size) return false;
    for (const [k, v] of this.attrs) if (o.attrs.get(k) !== v) return false;
    if (o.childNodes.length !== this.childNodes.length) return false;
    return this.childNodes.every((n, i) => n.isEqualNode(o.childNodes[i]));
  }

  matches(sel) { return parseList(sel).some((complex) => matchComplex(this, complex)); }
  closest(sel) {
    for (let n = this; n instanceof Element; n = n.parentNode) if (n.matches(sel)) return n;
    return null;
  }
  querySelectorAll(sel) {
    const list = parseList(sel);
    const out = [];
    const walk = (el) => {
      for (const c of el.children) {
        if (list.some((complex) => matchComplex(c, complex))) out.push(c);
        walk(c);
      }
    };
    walk(this);
    return out;
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
}

// ---- selectors: lists of compounds joined by descendant combinators.
// Supports tag, *, #id, .class, [attr], [attr=value] (quoted or not).
const cache = new Map();
function parseList(sel) {
  if (cache.has(sel)) return cache.get(sel);
  const list = splitTop(sel, ",").map((s) => splitTop(s.trim(), " ").filter(Boolean).map(parseCompound));
  cache.set(sel, list);
  return list;
}
function splitTop(s, ch) {
  const out = [];
  let depth = 0, quote = null, cur = "";
  for (const c of s) {
    if (quote) { if (c === quote) quote = null; cur += c; continue; }
    if (c === '"' || c === "'") { quote = c; cur += c; continue; }
    if (c === "[") depth++;
    if (c === "]") depth--;
    if (c === ch && depth === 0) { out.push(cur); cur = ""; continue; }
    cur += c;
  }
  out.push(cur);
  return out;
}
function parseCompound(s) {
  const c = { tag: null, id: null, classes: [], attrs: [] };
  const re = /^(\*|[a-zA-Z][\w-]*)|#([\w-]+)|\.([\w-]+)|\[\s*([\w-]+)\s*(?:=\s*(?:"([^"]*)"|'([^']*)'|([^\]\s]+)))?\s*\]/g;
  let m;
  while ((m = re.exec(s))) {
    if (m[1]) c.tag = m[1] === "*" ? null : m[1].toUpperCase();
    else if (m[2]) c.id = m[2];
    else if (m[3]) c.classes.push(m[3]);
    else c.attrs.push([m[4], m[5] ?? m[6] ?? m[7] ?? null]);
  }
  return c;
}
function matchCompound(el, c) {
  if (c.tag && el.tagName !== c.tag) return false;
  if (c.id && el.id !== c.id) return false;
  const cls = el.className.split(/\s+/);
  if (!c.classes.every((x) => cls.includes(x))) return false;
  return c.attrs.every(([k, v]) => el.hasAttribute(k) && (v === null || el.getAttribute(k) === v));
}
function matchComplex(el, parts) {
  if (!matchCompound(el, parts[parts.length - 1])) return false;
  let i = parts.length - 2;
  for (let n = el.parentNode; i >= 0 && n instanceof Element; n = n.parentNode) if (matchCompound(n, parts[i])) i--;
  return i < 0;
}

class Document extends Node {
  constructor() {
    super();
    this._active = null;
    this.title = "";
  }
  get activeElement() { return this._active || this.body; }
  createElement(tag) { return new Element(tag); }
  createElementNS(_, tag) { return new Element(tag); }
  createTextNode(t) { return new Text(t); }
  importNode(n, deep) { return n.cloneNode(deep); }
  getElementById(id) { return this.documentElement.querySelector(`#${id}`); }
  querySelector(s) { return this.documentElement.matches(s) ? this.documentElement : this.documentElement.querySelector(s); }
  querySelectorAll(s) { return this.documentElement.querySelectorAll(s); }
  getSelection() { return { isCollapsed: true, anchorNode: null }; }
}

/** Builds a fresh document and installs the globals the app's modules use. */
export function installDom() {
  const doc = new Document();
  globalThis.document = doc;
  const html = new Element("html");
  doc.appendChild(html);
  doc.documentElement = html;
  doc.body = new Element("body");
  html.appendChild(doc.body);

  const store = new Map();
  const g = globalThis;
  g.window = g;
  // window events (sound.js waits for a first gesture): a target of their own.
  const win = new EventTarget();
  g.addEventListener = win.addEventListener.bind(win);
  g.removeEventListener = win.removeEventListener.bind(win);
  Object.assign(g, {
    Node, Text, Element, HTMLElement: Element, Event, KeyboardEvent, FocusEvent, PointerEvent,
    CSS: { escape: (s) => String(s).replace(/["\\]/g, "\\$&") },
    matchMedia: () => ({ matches: false, addEventListener() {}, removeEventListener() {} }),
    requestAnimationFrame: (fn) => setTimeout(() => fn(Date.now()), 0),
    DOMParser: class {
      parseFromString(markup) {
        const tag = (/^<\s*([\w-]+)/.exec(markup) || [])[1] || "div";
        return { documentElement: new Element(tag) };
      }
    },
  });
  // Node's own localStorage needs a flag; this one keeps to memory.
  Object.defineProperty(g, "localStorage", {
    configurable: true,
    value: { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, String(v)), removeItem: (k) => store.delete(k) },
  });
  // No network in tests: string files and brand marks "fail" to load.
  g.fetch = async () => ({ ok: false, json: async () => ({}), text: async () => "" });
  return doc;
}

/** A keydown on the focused element (or `el`), bubbling like a real one. */
export function press(key, el = document.activeElement) {
  const ev = new KeyboardEvent("keydown", { key, bubbles: true });
  el.dispatchEvent(ev);
  return ev;
}

/** A pointer press on `el`; focus moves to it when it can take focus, else to <body>. */
export function pointerDown(el) {
  el.dispatchEvent(new PointerEvent("pointerdown", { bubbles: true }));
  if (el._focusable()) el.focus();
  else document._active = null;
}

/** Typing into a text field: the value and the caret, as a person leaves them. */
export function type(el, text) {
  el.focus();
  el.value = text;
}
