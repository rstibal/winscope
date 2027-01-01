# WinScope — working notes

A live monitor of what Windows is doing: Python, a browser dashboard served
from `127.0.0.1`, a pystray tray icon, packaged with PyInstaller. It is
NetScope's sibling (`D:\code\netscope`) and must look like it: same
colours, fonts, header, filter bar, side panel, footer and tray behaviour.
When NetScope's look changes, bring the change here.

## Layout

```
winscope.py            EventStore, App, HTTP server, wiring, CLI, demo source
winscope_ui.py         the whole dashboard as one PAGE_HTML string (favicon inline)
winscope_eventlog.py   live Event Log subscriptions via wevtapi.dll (ctypes)
winscope_classify.py   raw event -> kind, severity, title; drive-root folder hints
winscope_watchers.py   processes, installed programs, startup entries, drives, drive roots,
                       camera/mic/location, hosts/proxy/DNS
winscope_files.py      filtered whole-drive watch: programs, downloads, drivers
winscope_tray.py       tray icon, the elevated logon task, console hiding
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

**Whole drives are watched, but only what means something is shown (0.5.0).**
A quiet minute measured 286 file changes, 80% of them one app's cache, so an
unfiltered view would fill the 20,000-event list in about an hour. What is
kept is `sort_path` in `winscope_files.py`; bursts are held 2 s and become
one row. The program that made a file isn't known without an ETW kernel
trace, and the row doesn't pretend to know.

**Two firewall events are dropped as housekeeping.** 2059 "All rules have been
deleted" with Store Type 12 is logged about 30 s after every boot, and 2083
with SettingType 2 is only the current profile flipping with each VPN or Wi-Fi
change. Checked against a week of real logs; without this every boot had a red
row. NetworkProfile's "Identifying..." is dropped too.

**Camera, microphone and location come from ConsentStore.** It is what Settings
> Privacy reads: a stop time of 0 means in use now. No admin needed.

**The side-panel callout is `.callout`, never `.note`.** `note` is a
severity class on table cells; sharing the name painted a blue bar down the
severity column.

**Start with Windows is an elevated logon task, as NetScope's is (0.2.0).**
0.1.0 used an HKCU Run entry, which starts WinScope without admin, so the
Security log was missing until a manual restart. Rob asked for it "like
NetScope": a task with `HighestAvailable`, written from XML (no 72-hour
limit, no battery rules) via a file in `%SystemRoot%\Temp`. Installing it
deletes the Run value so two copies never start.

**Start with Windows elevates only itself (0.6.0).** Clicked while WinScope
isn't elevated, `toggle_start_with_windows()` runs WinScope's own
`--install-task`/`--remove-task --quiet` through `run_elevated()` (one UAC
prompt, hidden, waited on) instead of telling Rob to Restart as administrator
first. `--quiet` keeps that run from showing its own message box. It is the
same code as NetScope's (1.55), so change both. The menus match item for
item; the manifests differ on purpose, by least privilege: NetScope can't
capture unelevated and asks at launch, WinScope mostly works unelevated and
doesn't. Don't make either match the other there. No Start with Windows in
demo mode.

**`C:\WinScope` and `C:\NetScope` are locked to administrators.** Both
inherited `Authenticated Users: Modify` from `C:\`, so anything running as
Rob could swap the tray .exe and be started elevated at the next sign-in.
At his choice both folders were locked (2026-12-14): inheritance removed,
Administrators and SYSTEM full control, Users read and execute, owner set
to Administrators (an owner can always rewrite the permissions). Copying a
new build in needs an elevated step; stop the running copy first. Don't
loosen this to make updates easier.

## Environment

Windows only (wevtapi, winreg, ReadDirectoryChangesW). Not admin by default;
`Restart as administrator` in the tray relaunches elevated for the Security
log. On this machine `python` is the Python Install Manager launcher.
