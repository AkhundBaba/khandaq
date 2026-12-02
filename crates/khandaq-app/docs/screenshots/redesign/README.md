# Launch UI polish: before and after

`before/` is the UI at commit 5f72b40; `after/` is the same screens after the launch polish
round. Both sets were taken with `node tools/screenshots.mjs --out <dir>` with the built-in demo
data ("free for personal use"): English dark and light (`--langs en --themes dark,light`) and
Pashto dark (`--langs ps --themes dark`), one file per screen as described in
`../README.md`.

What changed:

- **Notices are overlays.** The "Al-Khandaq 1.1.0 is available" line on Home took a row and
  pushed the page down; it is now a toast in the window's end corner with an Update button.
  Toasts and banners float, stack, can be dismissed, hold while hovered, mirror in Pashto and
  Dari, and fit narrow windows.
- **Rail.** Sections at the top; Settings and About at the foot, apart from them.
- **Overview.** Verdict and score on one row; the next best step is a callout under them; the
  four layers are one card of rows with a chevron, and each opens Findings filtered to that
  layer. Side columns start at the top.
- **Quieter structure.** Cards, rows and dividers use new `--edge` tokens instead of the 3:1
  control line; one type scale (`--fs-1` … `--fs-6`); calmer badges, segmented controls and
  empty states; the selected finding has an accent bar.
