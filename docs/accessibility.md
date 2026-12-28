# Accessibility statement

Last reviewed: 2026-11-13, for Al-Khandaq 1.0.0.

We want Al-Khandaq to be usable by everyone who needs to keep a computer safe, including people
who use a keyboard only, a screen reader, magnification, high contrast, or who are sensitive to
motion or sound. We aim for [WCAG 2.2](https://www.w3.org/TR/WCAG22/) level AA in the desktop
app. We have **not** yet had an independent audit, and parts of this are not yet tested with
assistive technology; the known gaps are listed below.

This statement covers the desktop app on Windows, macOS and Linux (the app, its first-run screens and the
approval dialog). The tray menu and notifications use the operating system's own controls. The
fleet console is a preview and is covered only where noted.

## What is supported

**Keyboard**

- Every screen can be reached and used with the keyboard. **Alt+1** to **Alt+9** jump to the
  main sections in the order the side rail shows them: five in Simple mode (Home, Problems,
  Protection, Updates, Settings), nine in Expert mode.
- A "skip to content" link is the first thing on every page, in the app and the fleet console.
- Dialogs close with **Esc**, and the notification panel keeps focus inside it while open.
- The screen redraws in place without losing your focus or what you were typing.

**Screen structure**

- Each page has one main landmark and headings in order, so screen readers can jump through it.
- The moment a computer becomes safe is announced to screen readers, not only shown as
  animation.
- Status is never shown by colour alone: every verdict has a word and a symbol. The four lines on
  Home are also a list of layers and problems, read out and reached with the keyboard.

**Seeing the screen**

- Light and dark themes, or follow the system (**Settings → Theme**).
- Text and controls meet contrast targets in both themes: body and secondary text at least 4.5:1,
  borders, progress tracks and input outlines at least 3:1. A test checks every colour pair
  (`crates/khandaq-app/tools/contrast-check.mjs`).
- No text is smaller than 12 px, and click targets are at least 24 × 24 px.
- Long values (paths, hashes) wrap instead of overflowing; the layout works without sideways
  scrolling at the app's minimum window size.

**Motion and sound**

- **Settings → Motion → Reduce**, or the system's reduce-motion setting, turns off page
  transitions, counting animations and moving progress bars. It applies before the app first
  draws, so nothing moves even at start-up.
- Sound is off, important-only or all (**Settings → Sound**), with a volume control and a
  sample button. Cues play only while the app is in front; every cue has a visible equivalent.

**Language and reading**

- English, Pashto and Dari, with full right-to-left layout for Pashto and Dari, including icons,
  progress and panels that open from the correct side.
- Mixed-direction text (for example an English file path in a Dari sentence) is isolated so it
  reads in the right order.
- **Simple mode** uses fewer, plainer words and a glossary that explains security terms in place.

## Known gaps

| Gap | Status |
|---|---|
| **No screen-reader test yet.** The landmark, skip link and live announcements were checked in code and in a browser, not with NVDA, Narrator, JAWS or Orca. | Planned for a 1.x update. |
| Not tested in Windows high-contrast (contrast themes) mode or with forced colours. | To test. |
| Not tested with Windows Magnifier, Linux screen magnifiers or speech recognition. | To test. |
| Focus is not always returned to the button that opened the fix panel after the panel closes, when that button was redrawn meanwhile. | Known bug. |
| Charts on the History screen (score trend) have not been checked for a text alternative. | To check. |
| The tray icon on Linux depends on the desktop's StatusNotifierItem support; without it, only notifications are shown. | Platform limit. |
| macOS VoiceOver has not been tested yet, and the fleet console (preview) has not been reviewed for accessibility. | Planned for a 1.x update. |
| Exported PDF reports have not been checked for accessibility tags. | To check; HTML and CSV exports are available. |
| Zoom and system text scaling have not been tested at 200 %. | To test. |

## Feedback

If something in Al-Khandaq is hard or impossible for you to use, please tell us: info@akhundbaba.af.
Say which screen, what you were trying to do, and which assistive technology you use, if any. We
aim to reply within 10 working days. Accessibility problems are treated as bugs, not feature
requests.
