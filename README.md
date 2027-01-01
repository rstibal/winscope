# WinScope

A live view of what Windows is doing, with a tray icon. NetScope's sibling:
NetScope watches the network, WinScope watches the machine.

When something installs, updates, starts, crashes or changes how Windows
starts up, it shows up as a row within a second or two, with what it was,
who did it and the full event behind it.

## What it shows

| Kind | Where it comes from |
|---|---|
| **install** | Windows Installer (MSI) installs and removals, Store app deployments, new or removed entries in Apps & features |
| **update** | Windows Update, Defender definitions, programs whose version changed |
| **process** | Programs starting (with what started them) and exiting (with how long they ran) |
| **service** | Services starting, stopping, being installed or changing start type |
| **startup** | Run / RunOnce keys and Startup folders gaining, losing or changing an entry |
| **task** | Scheduled tasks created, changed, deleted, run (needs the Task Scheduler log on) |
| **device** | Plug and Play devices set up, started, removed; drives connected and disconnected |
| **power** | Boot, shutdown, sleep, wake, unexpected restarts |
| **security** | Defender detections and setting changes; sign-ins, failed sign-ins and account changes (admin); firewall rules added, changed or deleted, and the firewall being turned off |
| **privacy** | Apps using the camera or microphone (start, stop, how long) or looking up the location |
| **network** | Networks and Wi-Fi joined and left; the hosts file, proxy or an adapter's DNS servers changing |
| **crash** | Programs crashing or hanging, problem reports, services that died |
| **files** | Folders and files appearing in and vanishing from the root of each drive, such as an installer's `MSI6d7c6.tmp`, with a note on what it is and how long it existed; new programs and scripts anywhere on a fixed drive, anything new in Downloads or on the Desktop, new folders in Program Files and ProgramData, new drivers |
| **system** | Everything else the System and Application logs say |

At start it replays the last 3 hours of the logs (`--backfill N` to change).
Those rows have a dimmer time and are marked in the Event pane.

## Running

```
python winscope.py              dashboard in the browser
python winscope.py --tray       in the tray
python winscope.py --demo       made-up events, nothing read from Windows
```

Or build the two .exe files with `build.bat`: `WinScope.exe` (console) and
`WinScopeTray.exe` (no console; double-click for the tray). The dashboard is
on `http://127.0.0.1:8478` (NetScope is 8477) with a fresh access token each
run. The tray menu opens it.

Most of WinScope needs no administrator rights. The Security log does: use
**Restart as administrator** in the tray menu.

**Start with Windows** in the tray menu registers a scheduled task named
`WinScope` that starts `WinScopeTray.exe --tray --quiet` as administrator at
sign-in with no UAC prompt, the way NetScope's task does. If WinScope isn't
running as administrator, clicking it asks for administrator rights for that
one change (a UAC prompt) instead of restarting WinScope. Demo mode doesn't
show it. The tray menu is NetScope's, item for item. From a prompt:

```
WinScope.exe --install-task      (run as administrator)
WinScope.exe --remove-task
```

The dashboard's Sources tab ends with a **Start with Windows** section, as
NetScope's History tab does: whether the task is registered, what it runs and
as whom, and how to add or remove it.

The task runs whatever file is at that path with full rights, so keep it in
a folder only administrators can change. `C:\WinScope` is set up that way,
so copying in a new build needs an administrator prompt (quit WinScope
first).

## The dashboard

- **Table**: every event, newest at the bottom; click a row for its details,
  the full message and the raw event XML. Drag a column border to resize
  it, double-click to fit it to its content.
- **Timeline**: one lane per kind against the last 15 minutes to 6 hours,
  log-scaled like NetScope's; click a bar to jump to its events.
- **Installs** tab: installs, removals and updates only, newest first.
- **Sources** tab: each log and watcher, whether it's working, and why not.
- **Filter**: words match anywhere; `-word` leaves out; `kind:install`,
  `-kind:process`, `sev:warn`, `src:defender`. Click a kind in the footer to
  hide it; the filter box always shows what is hidden.

## Limits

- Programs are checked once a second, so one that runs for less than that
  can be missed. Programs already running when WinScope starts aren't
  reported when they exit.
- New files are filtered: outside a drive's top folder, Downloads and the
  Desktop, only programs, scripts, drivers and program folders are shown, and
  caches, `node_modules`, `.git`, WinSxS and the like are left out. More than
  three at once in one place become one row.
- File rows can't say which program made the file; Windows doesn't report it.
  They list the installers running at the time. A program overwritten in
  place, or a folder moved in whole, isn't seen as new programs.
- DNS servers a network hands out by itself aren't shown, only ones set on an
  adapter. An app asking for the location repeatedly is shown once every 10
  minutes.
- The Task Scheduler log is off by default in Windows. To get task events,
  turn it on: in Task Scheduler, select Task Scheduler Library and click
  Enable All Tasks History; or in Event Viewer run as administrator, open
  Applications and Services Logs → Microsoft → Windows → TaskScheduler and
  right-click **Operational** (not the folder) → Enable Log. WinScope picks
  it up within a few seconds, without a restart.
- Events are kept in memory (the last 20,000); nothing is written to disk.

## Tests

```
python tests\test_winscope.py
```

## Version history

**0.6.0**: **Start with Windows no longer needs Restart as administrator
first.** Clicked while WinScope isn't elevated, it asks for administrator
rights for that one change (a UAC prompt) and WinScope keeps running as it
was. NetScope 1.55.0 gets the same item, and the two tray menus now match.
Both follow one rule: ask for administrator rights only for what needs them,
which is why WinScope still starts without them (most of it works) while
NetScope asks at launch (capture can't). Demo mode has no Start with Windows.

**0.5.0**: **Five more things to watch.** Camera, microphone and location use
(the new **privacy** kind); networks and Wi-Fi joined and left, and changes to
the hosts file, proxy and DNS servers (the new **network** kind); firewall
rules added, changed or deleted, with red for the firewall being turned off
or its rules wiped; and a filtered watch of whole drives for new programs,
scripts, downloads, drivers and program folders, where a burst becomes one
row. None of it needs administrator rights.

**0.4.0**: **Start with Windows in the dashboard.** The Sources tab ends with
NetScope's Start with Windows section: whether the logon task is registered,
what it runs and as whom, and how to add or remove it, from the tray menu or
with `--install-task` / `--remove-task` at an elevated prompt. The task is
read from its XML, so it works on any Windows language.

**0.3.6**: When a log is turned off in Windows, the Sources tab says exactly
where to turn it on: the folder, the log to right-click (the log, not its
folder), that Event Viewer needs to run as administrator, and the `wevtutil`
command. For the Task Scheduler log it also gives the Enable All Tasks History
button. A log turned on while WinScope runs is picked up within a few
seconds, so no restart is needed.

**0.3.5**: The side panel's contents are spaced like NetScope's. Install
cards line their titles up with the card edge and use 6px gaps on the second
line, the Sources cards' last line is NetScope's faint 10px line, and the
blue callout is drawn as NetScope's info card.

**0.3.4**: **The Timeline is spaced like NetScope's.** A 22px axis row with
a rule and tick marks, 26px lanes with the names 14px in and faint totals,
and every second lane banded in NetScope's band colour. The bar above it is
4px shorter.

**0.3.3**: The kind chips in the footer are spaced like NetScope's protocol
chips, 11px apart.

**0.3.2**: The header and filter bar are as tall as NetScope's (49px and
43px), so everything in them sits at the same height.

**0.3.1**: The tab icon is built into the page, as NetScope's is, instead of
being served from `/favicon.svg`.

**0.3.0**: **Table columns are resizable, like NetScope's.** Drag a header
border to resize, double-click it to fit the column to its content, and
**Reset columns** puts them back. Widths are remembered. Details takes what
is left, so the table never scrolls sideways.

**0.2.0**: Start with Windows is an elevated logon task, like NetScope's,
so sign-ins are shown from the start. `--install-task`, `--remove-task`.
The 0.1.0 Run entry is removed when the task is installed.

**0.1.0**: first version.
