// Before the first paint (a classic script in <head>, ahead of the
// stylesheets): the saved theme goes on <html> at once, so a light-theme
// person never sees a dark frame first. The theme in use is reported to the
// app (src/theme.rs), which opens the window in that colour next time, and
// again whenever it changes (Settings, or the system theme under "system").
(function () {
  const root = document.documentElement;
  let theme = "system";
  let motion = "system";
  try {
    const prefs = JSON.parse(localStorage.getItem("kq.prefs") || "{}");
    theme = prefs.theme || "system";
    motion = prefs.motion || "system";
  } catch { /* private mode */ }
  // Reduced motion from Settings holds from the first frame (the boot skeleton
  // does not shimmer); motion.js keeps the class in step afterwards.
  root.classList.toggle("no-motion", motion === "reduce");
  const light = theme === "light" || (theme === "system" && window.matchMedia("(prefers-color-scheme: light)").matches);
  root.classList.toggle("pearl", light);
  // Not color-scheme yet: before the stylesheets load it would paint the
  // browser's own dark grey instead of the window colour (app.js sets it).

  const tauri = window.__TAURI__;
  // The flyout is transparent; only the main window (data-window) has a background to keep.
  if (!tauri || !document.currentScript?.hasAttribute("data-window")) return;
  let told = null;
  const tell = () => {
    const now = root.classList.contains("pearl");
    if (now === told) return;
    told = now;
    tauri.core.invoke("set_window_theme", { light: now }).catch(() => {});
  };
  tell();
  new MutationObserver(tell).observe(root, { attributes: true, attributeFilter: ["class"] });
})();
