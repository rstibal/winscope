# WinScope — working notes

A live monitor of what Windows is doing: Python, a browser dashboard served
from `127.0.0.1`, a pystray tray icon, packaged with PyInstaller. It is
NetScope's sibling (`D:\code\netscope`) and must look like it: same
colours, fonts, header, filter bar, side panel, footer and tray behaviour.
When NetScope's look changes, bring the change here.

## Layout

```
winscope.py            EventStore, App, HTTP server, wiring, CLI, demo source
winscope_ui.py         the whole dashboard as one PAGE_HTML string (+ FAVICON)
winscope_eventlog.py   live Event Log subscriptions via wevtapi.dll (ctypes)
winscope_classify.py   raw event -> kind, severity, title; drive-root folder hints
winscope_watchers.py   processes, installed programs, startup entries, drives, drive roots
winscope_tray.py       tray icon, Start with Windows, console hiding
make_appicon.py        winscope.ico from the tray glyph
tests/test_winscope.py
build.bat              WinScope.exe (console) + WinScopeTray.exe (no console)
```

## Conventions (shared with NetScope)

- Semver: patch for fixes, minor for features. Bump `VERSION` in
  `winscope.py` on every delivered build.
- The dashboard is one string. Syntax-check its script with
  `node --check` on the `<script>` body, as NetScope's notes describe.
- The tray icon is static: blue watching, grey paused. NetScope tried
  alert colouring and animation and rejected both.
- The server binds with `SO_EXCLUSIVEADDRUSE`, and refuses any Host header
  but 127.0.0.1/localhost.
- What is hidden is on screen: footer kind chips write `-kind:x` into the
  filter box rather than keeping a hidden list.
- Kind colours reuse NetScope's protocol inks (`--k-*` in the CSS).

## Decisions

**One subscription per channel.** A QueryList over several channels fails as
a whole when one is refused (Security without admin), and the Sources tab
needs a state per log.

**Backfill and live are one subscription.** `EvtSubscribeStartAtOldestRecord`
with a `timediff()` clause replays N hours and then keeps going, so there is
no gap or overlap to reconcile. The page orders rows by time; ids only grow,
so `after=` paging never skips a backfilled event.

**Event Log Level 2 (Error) is `warn`, not `high`.** The System log carries
routine errors (DCOM 10016 several times a day); red is kept for rules in
`RULES` that mean "look now".

**MSI 1033/1034/1040/1042 are suppressed in the query.** 11707/11724 say the
same thing once per product; the transaction begin/end lines doubled the
rows for every install.

**Processes, programs and startup entries are polled, not event-driven.**
ETW process tracing and Security 4688 need admin and an audit policy; WMI
creation events poll internally; registry notifications only say "something
changed". Drive roots use `ReadDirectoryChangesW` because a folder that
lives four seconds is what a poll misses.

**Apps & features entries with `SystemComponent=1` or a parent key are
skipped.** They are the MSI parts the Installer events already report.

**The side-panel callout is `.callout`, never `.note`.** `note` is a
severity class on table cells; sharing the name painted a blue bar down the
severity column.

## Environment

Windows only (wevtapi, winreg, ReadDirectoryChangesW). Not admin by default;
`Restart as administrator` in the tray relaunches elevated for the Security
log. On this machine `python` is the Python Install Manager launcher.
