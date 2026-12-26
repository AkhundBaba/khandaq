// The line engine: the computer's four layers as four taut lines on a canvas.
// A problem is a trench in its line, a check that could not run a dotted
// stretch, and a scan a front that travels along all four.
//
// Each line is a damped string (a pluck travels and dies out) plus its cuts,
// which open and close on a spring. The loop runs only while something moves:
// it stops when all has settled and while the window is hidden. With motion
// off, every change takes its end state in one frame.
//
// All x here runs from the reading start; the canvas is mirrored right to left.
// Words, buttons and the text equivalent are the screen's (screens/overview.js).
import { rtl } from "./i18n.js";
import { motionOn } from "./motion.js";

const NODES = 150;

const clamp = (v, lo, hi) => Math.min(hi, Math.max(lo, v));

/** How deep a trench is at `x`, 0 to 1: a floor between two smooth walls. */
export function dip(cut, x) {
  const a = clamp((cut.w - Math.abs(x - cut.cx)) / cut.wall, 0, 1);
  return a * a * (3 - 2 * a);
}

/**
 * Half-width and depth of a trench that costs `cost` points. `slot` is the
 * width it may take, `gap` the distance to the next line; its label (one
 * 26 px line) has to fit under it.
 */
export function trenchSize(cost, { W, gap, slot }) {
  return {
    w: Math.min(slot * 0.46, W * (0.021 + cost * 0.0042)),
    D: Math.max(6, Math.min(gap * 0.66, gap - 38, 9 + (Math.sqrt(cost) * 17 * gap) / 105)),
  };
}

/** Moves sorted centres apart to at least `step`, inside lo..hi, as little as it takes. */
export function spread(xs, step, lo, hi) {
  const out = [];
  xs.forEach((x, i) => { out[i] = Math.max(x, i ? out[i - 1] + step : lo); });
  for (let i = out.length - 1; i >= 0; i--) out[i] = Math.min(out[i], i === out.length - 1 ? hi : out[i + 1] - step);
  return out;
}

const rgb = (c) => (c.startsWith("#") ? [1, 3, 5].map((i) => parseInt(c.slice(i, i + 2), 16)) : c.match(/[\d.]+/g).slice(0, 3).map(Number));
const mix = (a, b, t) => a.map((v, i) => Math.round(v + (b[i] - v) * t)).join();

export class Lines {
  /** `place(engine)` runs after each paint, to put the words where the lines are. */
  constructor(place) {
    this.place = place;
    this.canvas = document.createElement("canvas");
    this.g = this.canvas.getContext("2d");
    this.lines = [0, 1, 2, 3].map(() => ({ y: 0, u: new Float32Array(NODES), v: new Float32Array(NODES), cuts: [] }));
    this.beads = [];
    this.zoom = null; // { id, i, x, s, y, D, n }: the trench that is opened
    this.zoomed = false;
    this.z = 0; // how far the zoom is, 0..1
    this.front = null; // the scan front, 0..1; null: nothing is being scanned
    this.goal = null;
    this.draw = 0;
    this.raf = 0;
    this.on = false;
    this.wake = this.wake.bind(this);
    this.tick = this.tick.bind(this);
    this.recolour = this.recolour.bind(this);
  }

  /** Puts the canvas into `host`. After a redraw it only moves: size, motion and picture stay. */
  attach(host) {
    host.append(this.canvas);
    if (this.on) return;
    this.on = true;
    this.draw = motionOn() ? 0 : 1;
    this.resize = new ResizeObserver(() => { if (this.size()) this.onresize?.(); });
    this.resize.observe(this.canvas);
    // Theme and verdict (class, data-tone) change the colours, and the language the direction.
    this.look = new MutationObserver(this.recolour);
    this.look.observe(document.documentElement, { attributes: true, attributeFilter: ["class", "data-tone", "dir"] });
    document.addEventListener("visibilitychange", this.wake);
    this.recolour();
  }

  /** Leaves the page: nothing of it runs or listens any more. */
  detach() {
    if (!this.on) return;
    this.on = false;
    cancelAnimationFrame(this.raf);
    this.raf = 0;
    this.resize.disconnect();
    this.look.disconnect();
    document.removeEventListener("visibilitychange", this.wake);
    this.canvas.remove();
    this.zoom = null;
    this.zoomed = false;
    this.z = 0;
    this.beads = [];
  }

  recolour() {
    const css = getComputedStyle(document.documentElement);
    const forced = window.matchMedia("(forced-colors: active)").matches ? getComputedStyle(this.canvas).color : null;
    this.colours = ["--ink", "--hot", "--soft"].map((v) => rgb(forced || css.getPropertyValue(v).trim()));
    this.wake();
  }

  /** Follows the element's size and the screen's pixel ratio. True when either changed. */
  size() {
    const { width, height } = this.canvas.getBoundingClientRect();
    const k = Math.min(2, window.devicePixelRatio || 1);
    if (!width || (width === this.W && height === this.H && k === this.k)) return false;
    Object.assign(this, { W: width, H: height, k });
    this.canvas.width = Math.round(width * k);
    this.canvas.height = Math.round(height * k);
    return true;
  }

  /**
   * Sets one line: its height and its cuts `{ id, x, w, D, unknown }`. A cut
   * that was there keeps its state; one that is gone pulls tight, then leaves.
   */
  set(i, y, cuts) {
    const line = this.lines[i];
    line.y = y;
    const gone = line.cuts.filter((c) => c.to && !cuts.some((n) => n.id === c.id));
    for (const c of gone) {
      c.to = 0;
      if (!c.unknown && this.goal === null) this.pluck(i, c.x, -(2.2 + Math.min(3, c.D / 26)));
    }
    line.cuts = [
      ...cuts.map((c) => { const was = line.cuts.find((o) => o.id === c.id); return { h: 0, vh: 0, ...was, ...c, to: 1 }; }),
      ...line.cuts.filter((c) => !c.to && c.h > 0.01 && !cuts.some((n) => n.id === c.id)),
    ];
    this.wake();
  }

  /** The scan front's real place (0..1); null when the scan is over: it runs to the end, then the cuts open. */
  scan(goal) {
    if (goal === null && this.goal === null) return;
    if (this.goal === null) this.front = goal;
    this.goal = goal;
    this.wake();
  }

  cut(id) {
    return this.lines.flatMap((l) => l.cuts).find((c) => c.id === id);
  }

  /** A push of `f` at `x` on line `i`. */
  pluck(i, x, f) {
    if (!motionOn()) return;
    const { v } = this.lines[i];
    const c = Math.round((x / this.W) * (NODES - 1));
    for (let j = -5; j <= 5; j++) if (c + j > 0 && c + j < NODES - 1) v[c + j] += f * Math.exp((-j * j) / 7);
    this.wake();
  }

  wake() {
    if (this.raf || !this.on || !this.W || document.hidden) return;
    this.last = 0;
    this.raf = requestAnimationFrame(this.tick);
  }

  tick(now) {
    this.raf = 0;
    if (document.hidden) return;
    const dt = Math.min(0.034, this.last ? (now - this.last) / 1000 : 0.016);
    this.last = now;
    const busy = this.step(dt, motionOn());
    this.paint();
    if (busy) this.raf = requestAnimationFrame(this.tick);
  }

  /** Draws at once, inside the current frame: after a redraw, so no empty frame shows. */
  now() {
    if (!this.on) return;
    this.size();
    if (!this.W) return;
    if (!motionOn()) this.step(0, false);
    this.paint();
    this.wake();
  }

  /** Moves everything on by `dt` seconds. Returns whether anything still moves. */
  step(dt, moving) {
    let busy = false;
    const ease = (v, to, speed, near) => {
      const next = moving ? v + (to - v) * (1 - Math.exp(-dt * speed)) : to;
      if (Math.abs(to - next) < near) return to;
      busy = true;
      return next;
    };
    this.z = ease(this.z, this.zoomed ? 1 : 0, 6.5, 0.0015);
    if (!this.zoomed && !this.z) this.zoom = null;
    if (this.draw < 1) {
      this.draw = moving ? Math.min(1, this.draw + dt / 1.1) : 1;
      busy ||= this.draw < 1;
    }
    if (this.front !== null) {
      this.front = ease(this.front, this.goal ?? 1, this.goal === null ? 6 : 2.5, 0.002);
      if (this.goal === null && this.front === 1) this.front = null;
    }
    // Cuts wait until their line is drawn and the scan's front has reached the end.
    const shut = this.draw < 0.75 || this.front !== null;
    const rounds = clamp(Math.round(dt * 180), 1, 6);
    for (const line of this.lines) {
      busy = this.wave(line, rounds, moving) || busy;
      for (const c of line.cuts) {
        const to = shut ? 0 : c.to;
        if (moving) {
          c.vh += ((to - c.h) * 130 - c.vh * 15) * dt;
          c.h += c.vh * dt;
        }
        if (!moving || Math.abs(to - c.h) + Math.abs(c.vh) * 0.05 < 0.003) {
          c.h = to;
          c.vh = 0;
        } else {
          busy = true;
        }
      }
      line.cuts = line.cuts.filter((c) => c.to || c.h);
    }
    return busy;
  }

  wave({ u, v }, rounds, moving) {
    let most = 0;
    if (moving) {
      for (let r = 0; r < rounds; r++) {
        for (let j = 1; j < NODES - 1; j++) v[j] = (v[j] + 0.46 * (u[j - 1] + u[j + 1] - 2 * u[j])) * 0.9915;
        most = 0;
        for (let j = 1; j < NODES - 1; j++) {
          u[j] += v[j];
          most = Math.max(most, Math.abs(u[j]), Math.abs(v[j]));
        }
      }
    }
    if (most >= 0.04) return true;
    u.fill(0);
    v.fill(0);
    return false;
  }

  // Where things are on screen now, with the zoom. x still runs from the reading start.
  scale() { return this.zoom ? 1 + (this.zoom.s - 1) * this.z : 1; }
  sx(x) { const { zoom, z } = this; return zoom ? (x - zoom.x) * this.scale() + zoom.x + (this.W / 2 - zoom.x) * z : x; }
  sy(i) { const { zoom, z } = this, { y } = this.lines[i]; return zoom ? y + (zoom.y + (i - zoom.i) * this.H * 0.95 - y) * z : y; }
  /** The string's height at screen place `px`. */
  sway(i, px) {
    const { zoom, z, W } = this, { u } = this.lines[i];
    const x = zoom ? zoom.x + (px - zoom.x - (W / 2 - zoom.x) * z) / this.scale() : px;
    const a = clamp((x / W) * (NODES - 1), 0, NODES - 1.001);
    return u[a | 0] + (u[(a | 0) + 1] - u[a | 0]) * (a % 1);
  }
  /** A cut as drawn now: centre, half-width, depth, wall. */
  shape(c) {
    const open = this.zoom?.id === c.id;
    const D = (open ? c.D + (this.zoom.D - c.D) * this.z : c.unknown ? 0 : c.D) * Math.max(0, c.h);
    const w = c.w * this.scale();
    return { c, open, D, w, cx: this.sx(c.x), wall: Math.min(w * 0.5, 9 + D * 0.3) };
  }

  paint() {
    const { g, W, H, k, z, beads, front } = this;
    const [ink, hot, soft] = this.colours;
    g.setTransform(rtl() ? -k : k, 0, 0, k, rtl() ? W * k : 0, 0);
    g.clearRect(0, 0, W, H);
    g.lineJoin = "round";
    const end = W * (1 - (1 - this.draw) ** 3);
    this.lines.forEach((line, i) => {
      const fade = this.zoom && i !== this.zoom.i ? Math.max(0, 1 - z * 1.6) : 1;
      const base = this.sy(i);
      if (!fade || base < -400 || base > H + 200) return;
      const cuts = line.cuts.filter((c) => c.h > 0.004).map((c) => this.shape(c));
      const dug = cuts.filter((q) => !q.c.unknown);
      const dots = cuts.filter((q) => q.c.unknown);
      const height = (x) => base + this.sway(i, x) + dug.reduce((y, q) => y + q.D * dip(q, x), 0);
      const scanned = front === null ? W : front * W;
      // A dotted stretch opens over the line from its start.
      const dotted = (x) => x > scanned || dots.some((q) => Math.abs(x - q.cx) < q.w && x < q.cx - q.w + 2 * q.w * q.c.h);

      for (const q of dug) if (q.D > 2) this.floor(q, base + this.sway(i, q.cx), hot, fade);

      // The line itself, warmer the deeper it goes.
      const heat = (x) => Math.round(10 * dug.reduce((t, q) => Math.max(t, dip(q, x) * Math.min(1, 0.45 + q.c.D / 90) * Math.min(1, q.c.h * 2)), 0)) / 10;
      g.lineWidth = 1.35;
      let tint = -1;
      let pen = false;
      const lift = () => { if (pen) g.stroke(); pen = false; };
      for (let x = 0; x <= end + 2; x += 2.5) {
        if (dotted(x)) { lift(); continue; }
        const y = height(x);
        const now = heat(x);
        if (pen && now === tint) { g.lineTo(x, y); continue; }
        if (pen) { g.lineTo(x, y); lift(); }
        g.beginPath();
        g.moveTo(x, y);
        g.strokeStyle = `rgba(${mix(ink, hot, now)},${fade})`;
        tint = now;
        pen = true;
      }
      lift();
      g.fillStyle = `rgba(${soft.join()},${fade})`;
      if (front !== null || dots.length) for (let x = 4; x < end; x += 7) if (dotted(x)) g.fillRect(x, base + this.sway(i, x) - 0.8, 1.6, 1.6);
      const bead = (x, r, colour) => { g.beginPath(); g.arc(x, height(x), r, 0, 7); g.fillStyle = `rgb(${colour.join()})`; g.fill(); };
      if (front > 0 && front < 1) bead(scanned, 4.5, ink);
      for (const q of cuts) this.strands(q, base + this.sway(i, q.cx), fade);
      for (const b of beads) if (b.i === i) bead(this.sx(b.x), 3.6, b.hot ? hot : ink);
    });
    this.place(this);
  }

  /** The faint fill of a trench, strongest at its floor. */
  floor(q, y, hot, fade) {
    const { g } = this;
    const fill = g.createLinearGradient(0, y, 0, y + q.D);
    fill.addColorStop(0, `rgba(${hot.join()},0)`);
    fill.addColorStop(1, `rgba(${hot.join()},${0.15 * fade})`);
    g.fillStyle = fill;
    g.beginPath();
    g.moveTo(q.cx - q.w, y);
    for (let x = q.cx - q.w; x <= q.cx + q.w; x += 3) g.lineTo(x, y + q.D * dip(q, x));
    g.lineTo(q.cx + q.w, y);
    g.fill();
  }

  /** Inside a trench: fine strands by weight; opened, one per thing behind the problem. */
  strands(q, y, fade) {
    const { g, z } = this;
    const [ink, hot, soft] = this.colours;
    const open = q.open ? z : 0;
    const set = (n, alpha, last, wall, colour) => {
      if (alpha < 0.01) return;
      for (let j = 1; j <= n; j++) {
        const f = j / (n + last);
        g.beginPath();
        for (let x = q.cx - q.w; x <= q.cx + q.w; x += 3) g.lineTo(x, y + q.D * f * dip({ ...q, wall }, x));
        g.strokeStyle = `rgba(${colour(f)},${alpha * fade * (0.25 + 0.45 * f)})`;
        g.stroke();
      }
    };
    g.lineWidth = 0.9;
    if (!q.c.unknown) set(Math.max(2, Math.round(q.c.D / 7)), 1 - open, 1, q.wall, (f) => mix(ink, hot, f));
    if (q.open) set(this.zoom.n, open, STRAND_FOOT, q.w * 0.3, () => (q.c.unknown ? soft : mix(ink, hot, 0.25).split(",")).join());
  }
}

// Room under the last strand of an opened trench, in strand steps.
const STRAND_FOOT = 0.55;

/** How far down an opened trench of depth `D` its strand `j` of `n` (from 0) hangs. */
export const strandAt = (j, n, D) => (D * (j + 1)) / (n + STRAND_FOOT);
