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
| **security** | Defender detections and setting changes; sign-ins, failed sign-ins and account changes (admin) |
| **crash** | Programs crashing or hanging, problem reports, services that died |
| **files** | Folders and files appearing in and vanishing from the root of each drive, such as an installer's `MSI6d7c6.tmp`, with a note on what it is and how long it existed |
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
sign-in with no UAC prompt, the way NetScope's task does. Changing it needs
WinScope to be running as administrator. From a prompt:

```
WinScope.exe --install-task      (run as administrator)
WinScope.exe --remove-task
```

The task runs whatever file is at that path with full rights, so keep it in
a folder only administrators can change. `C:\WinScope` is set up that way,
so copying in a new build needs an administrator prompt (quit WinScope
first).

## The dashboard

- **Table**: every event, newest at the bottom; click a row for its details,
  the full message and the raw event XML.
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
- Only the top folder of each drive is watched for new files and folders,
  not the whole drive.
- The Task Scheduler log is off by default in Windows. Turn it on in Event
  Viewer (Applications and Services Logs → Microsoft → Windows →
  TaskScheduler → Operational → Enable Log) to get task events.
- Events are kept in memory (the last 20,000); nothing is written to disk.

## Tests

```
python tests\test_winscope.py
```

## Version history

**0.2.0**: Start with Windows is an elevated logon task, like NetScope's,
so sign-ins are shown from the start. `--install-task`, `--remove-task`.
The 0.1.0 Run entry is removed when the task is installed.

**0.1.0**: first version.
