# -*- coding: utf-8 -*-
"""
Tray icon and start-with-Windows, after NetScope's.

The icon is drawn at runtime from the same glyph as the dashboard's wordmark
(a window with NetScope's pulse inside), so there is no asset to keep in
step. Like NetScope's it is static: blue while watching, grey while paused.

Start with Windows is an elevated logon task named WinScope, as NetScope's
is: no UAC prompt at sign-in, and the Security log is included.
"""

from __future__ import annotations

import ctypes
import os
import sys
import threading
import webbrowser

try:
    from PIL import Image, ImageDraw
    PIL_OK = True
except Exception as exc:  # pragma: no cover
    PIL_OK = False
    PIL_ERROR = str(exc)

try:
    import pystray
    if not PIL_OK:
        raise ImportError(PIL_ERROR)
    TRAY_OK = True
    TRAY_ERROR = None
except Exception as exc:  # pragma: no cover
    TRAY_OK = False
    TRAY_ERROR = str(exc)


# ---------------------------------------------------------------------------
# Console window (same rules as NetScope: only ever hide our own)
# ---------------------------------------------------------------------------

def owns_console():
    try:
        arr = (ctypes.c_uint * 4)()
        return ctypes.windll.kernel32.GetConsoleProcessList(arr, 4) == 1
    except Exception:
        return False


def hide_console():
    if not owns_console():
        return False
    hwnd = ctypes.windll.kernel32.GetConsoleWindow()
    if hwnd:
        ctypes.windll.user32.ShowWindow(hwnd, 0)
        return True
    return False


def show_console():
    hwnd = ctypes.windll.kernel32.GetConsoleWindow()
    if hwnd:
        ctypes.windll.user32.ShowWindow(hwnd, 5)
        ctypes.windll.user32.SetForegroundWindow(hwnd)
        return True
    return False


def message_box(title, text, error=True):
    try:
        ctypes.windll.user32.MessageBoxW(0, text, title, (0x10 if error else 0x40) | 0x40000)
        return True
    except Exception:
        return False


def fatal_message(title, text):
    return message_box(title, text, error=True)


# ---------------------------------------------------------------------------
# Start with Windows: an elevated logon task, as NetScope does it
#
# Windows won't elevate anything started from the Run key without a UAC
# prompt at every sign-in. A scheduled task registered with HighestAvailable
# starts with a full token and no prompt, and that is what NetScope uses.
# Written from XML so the 72-hour execution limit and the battery rules can
# be switched off. 0.1.0 used a Run entry; installing the task removes it so
# the two never both start a copy.
# ---------------------------------------------------------------------------

TASK_NAME = "WinScope"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_VALUE = "WinScope"
TASK_ARGS = ("--tray", "--quiet")

TASK_XML = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>{user}</Author>
    <Description>Starts WinScope in the notification area at logon.</Description>
    <URI>\\{task}</URI>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{command}</Command>
      <Arguments>{arguments}</Arguments>
      <WorkingDirectory>{workdir}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"""


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _current_user():
    domain = os.environ.get("USERDOMAIN", "")
    user = os.environ.get("USERNAME", "")
    return f"{domain}\\{user}" if domain and user else (user or "")


def _exe_and_args(extra_args=TASK_ARGS):
    """(command, arguments, workdir). Prefers WinScopeTray.exe beside us, so a
    sign-in never flashes a console; pythonw.exe when running from source."""
    if getattr(sys, "frozen", False):
        exe = sys.executable
        twin = os.path.join(os.path.dirname(exe), "WinScopeTray.exe")
        if os.path.basename(exe).lower() != "winscopetray.exe" and os.path.exists(twin):
            exe = twin
        args = list(extra_args)
        workdir = os.path.dirname(exe)
    else:
        w = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
        exe = w if os.path.exists(w) else sys.executable
        args = [os.path.abspath(sys.argv[0])] + list(extra_args)
        workdir = os.path.dirname(os.path.abspath(sys.argv[0]))
    return exe, " ".join(f'"{a}"' if " " in a else a for a in args), workdir


def _run(cmd):
    import subprocess
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=30,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        out = (p.stdout or b"").decode("utf-8", "replace") + (p.stderr or b"").decode("utf-8", "replace")
        return p.returncode, out.strip()
    except Exception as exc:
        return -1, str(exc)


_task_cache = {"at": 0.0, "value": None}


def task_exists(max_age=10.0):
    """Cached: the tray menu asks every time it opens, and this runs schtasks."""
    import time
    if _task_cache["value"] is not None and time.time() - _task_cache["at"] < max_age:
        return _task_cache["value"]
    code, _ = _run(["schtasks", "/Query", "/TN", TASK_NAME])
    _task_cache.update(at=time.time(), value=(code == 0))
    return code == 0


def _remove_run_entry():
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, RUN_VALUE)
    except OSError:
        pass


def install_task(extra_args=TASK_ARGS):
    """Register the elevated logon task. Needs an elevated process."""
    import tempfile
    from xml.sax.saxutils import escape
    if not is_admin():
        return False, "Creating a task that runs as administrator needs administrator rights."
    exe, args, workdir = _exe_and_args(extra_args)
    user = _current_user()
    if not user:
        return False, "Could not tell who the current user is."
    xml = TASK_XML.format(task=escape(TASK_NAME), user=escape(user), command=escape(exe),
                          arguments=escape(args), workdir=escape(workdir))
    # Written in the Windows temp folder, not the user's: a program running as
    # the user could otherwise swap the file before the elevated schtasks reads it.
    try:
        fd, path = tempfile.mkstemp(suffix=".xml", dir=os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Temp"))
    except OSError:
        fd, path = tempfile.mkstemp(suffix=".xml")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(xml.encode("utf-16"))
        code, out = _run(["schtasks", "/Create", "/TN", TASK_NAME, "/XML", path, "/F"])
        _task_cache["value"] = None
        _status_cache["value"] = None
        if code != 0:
            return False, out or f"schtasks exited {code}"
        _remove_run_entry()
        return True, f"{exe} {args}"
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


_status_cache = {"at": 0.0, "value": None}


def cli_command():
    """How to name WinScope at a command prompt, for the dashboard's
    instructions: the console build beside us, by full path."""
    if getattr(sys, "frozen", False):
        exe = os.path.join(os.path.dirname(sys.executable), "WinScope.exe")
        return f'"{exe}"' if " " in exe else exe
    script = os.path.abspath(sys.argv[0])
    return "python " + (f'"{script}"' if " " in script else script)


def task_status(max_age=10.0):
    """Is the logon task registered, what does it run, and as whom. Read from
    the task's XML: the /V listing's field names are translated on a
    non-English Windows, the XML's element names are not. Cached, as the
    Sources tab asks every second while it is open."""
    import html
    import re
    import time
    if os.name != "nt":
        return {"supported": False, "exists": False}
    if _status_cache["value"] is not None and time.time() - _status_cache["at"] < max_age:
        return _status_cache["value"]
    code, out = _run(["schtasks", "/Query", "/TN", TASK_NAME, "/XML"])
    if code != 0:
        value = {"supported": True, "exists": False}
    else:
        def tag(name):
            m = re.search(rf"<{name}>(.*?)</{name}>", out, re.S)
            return html.unescape(m.group(1).strip()) if m else ""
        user = tag("UserId")
        if user.startswith("S-1-"):          # schtasks stores the account as a SID
            try:
                from winscope_eventlog import sid_name
                user = sid_name(user)
            except Exception:
                pass
        value = {"supported": True, "exists": True,
                 "command": (tag("Command") + " " + tag("Arguments")).strip(),
                 "run_as": user,
                 "elevated": tag("RunLevel") == "HighestAvailable"}
    _status_cache.update(at=time.time(), value=value)
    return value


def remove_task():
    code, out = _run(["schtasks", "/Delete", "/TN", TASK_NAME, "/F"])
    _task_cache["value"] = None
    _status_cache["value"] = None
    _remove_run_entry()
    if code != 0 and "cannot find" not in out.lower():
        return False, ("Removing the task needs administrator rights." if not is_admin()
                       else out or f"schtasks exited {code}")
    return True, ""


def run_elevated(extra_args, timeout=120):
    """
    Run this program again as administrator with `extra_args`, hidden, and
    wait for it: (started, exit_code). started is False when the UAC prompt
    was declined. The tray switches Start with Windows this way, so only the
    one action that needs administrator rights gets them, not the whole app.
    Kept the same as NetScope's.
    """
    if os.name != "nt":
        return False, None
    from ctypes import wintypes

    class SEI(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.DWORD), ("fMask", ctypes.c_ulong),
                    ("hwnd", wintypes.HWND), ("lpVerb", wintypes.LPCWSTR),
                    ("lpFile", wintypes.LPCWSTR), ("lpParameters", wintypes.LPCWSTR),
                    ("lpDirectory", wintypes.LPCWSTR), ("nShow", ctypes.c_int),
                    ("hInstApp", wintypes.HINSTANCE), ("lpIDList", ctypes.c_void_p),
                    ("lpClass", wintypes.LPCWSTR), ("hkeyClass", wintypes.HKEY),
                    ("dwHotKey", wintypes.DWORD), ("hIcon", wintypes.HANDLE),
                    ("hProcess", wintypes.HANDLE)]

    if getattr(sys, "frozen", False):
        exe, args = sys.executable, list(extra_args)
    else:
        exe, args = sys.executable, [os.path.abspath(sys.argv[0])] + list(extra_args)
    SEE_MASK_NOCLOSEPROCESS, SEE_MASK_NOASYNC, SW_HIDE = 0x40, 0x100, 0
    sei = SEI(cbSize=ctypes.sizeof(SEI), fMask=SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
              lpVerb="runas", lpFile=exe,
              lpParameters=" ".join(f'"{a}"' for a in args), nShow=SW_HIDE)
    try:
        if not ctypes.windll.shell32.ShellExecuteExW(ctypes.byref(sei)) or not sei.hProcess:
            return False, None
        k32 = ctypes.windll.kernel32
        k32.WaitForSingleObject(sei.hProcess, int(timeout * 1000))
        code = wintypes.DWORD()
        k32.GetExitCodeProcess(sei.hProcess, ctypes.byref(code))
        k32.CloseHandle(sei.hProcess)
        return True, code.value
    except Exception:
        return False, None


def toggle_start_with_windows(elevated):
    """
    Switch the logon task, from the tray: in this process when it is
    elevated, otherwise through one elevated, quiet run of --install-task or
    --remove-task. (ok, message); a declined UAC prompt is (True, "") and
    changes nothing.
    """
    on = task_exists(0)
    if elevated:
        return remove_task() if on else install_task()
    started, code = run_elevated(["--remove-task" if on else "--install-task", "--quiet"])
    _task_cache["value"] = None
    _status_cache["value"] = None
    if not started:
        return True, ""
    if code != 0:
        return False, ("Windows would not " + ("remove" if on else "create") +
                       " the WinScope logon task. Run WinScope.exe --install-task "
                       "from an administrator prompt to see why.")
    return True, ""


# ---------------------------------------------------------------------------
# Icon
# ---------------------------------------------------------------------------

PALETTE = {
    "idle": ((22, 27, 34), (77, 163, 255)),     # NetScope's tile and accent
    "off": ((22, 27, 34), (110, 118, 129)),
}


def make_icon(state="idle", size=64):
    """The wordmark glyph on NetScope's rounded tile: a window outline with a
    title bar, and NetScope's pulse running through it."""
    if not PIL_OK:
        return None
    bg, fg = PALETTE.get(state, PALETTE["idle"])
    # Drawn at 4x and scaled down, so the small tray sizes are antialiased
    # instead of a blur of whole pixels.
    S = size * 4
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([2, 2, S - 3, S - 3], radius=S // 5, fill=bg + (255,))
    m = S / 24.0
    col = fg + (255,)
    small = size <= 20
    # Thicker strokes and a bigger window at tray sizes, where a 1px line vanishes.
    w = int(m * (2.2 if small else 1.6))
    x0, y0, x1, y1 = (3.5, 4.5, 20.5, 19.5) if small else (4, 5, 20, 19)
    d.rounded_rectangle([x0 * m, y0 * m, x1 * m, y1 * m], radius=int(1.6 * m), outline=col, width=w)
    bar = y0 + (4.2 if small else 3.6)
    d.line([(x0 * m, bar * m), (x1 * m, bar * m)], fill=col, width=w)
    if small:
        pts = [(6.5 * m, 15 * m), (10 * m, 15 * m), (12 * m, 11.5 * m), (14 * m, 17 * m), (17.5 * m, 15 * m)]
    else:
        pts = [(6 * m, 14 * m), (9 * m, 14 * m), (11 * m, 10.8 * m), (13 * m, 17 * m),
               (15 * m, 14 * m), (18 * m, 14 * m)]
    d.line(pts, fill=col, width=w, joint="curve")
    return img.resize((size, size), Image.LANCZOS)


# ---------------------------------------------------------------------------
# Tray
# ---------------------------------------------------------------------------

class Tray:
    def __init__(self, url, on_quit, on_toggle=None, status_fn=None, on_elevate=None,
                 autostart=True):
        self.url = url
        # False in demo mode, which registers nothing on this machine.
        self.autostart = autostart
        self.on_quit = on_quit
        self.on_toggle = on_toggle
        self.on_elevate = on_elevate
        self.status_fn = status_fn or (lambda: {})
        self.icon = None
        self.state = "idle"
        self._stop = threading.Event()

    def _open(self, *_):
        webbrowser.open(self.url)

    def _toggle(self, *_):
        if self.on_toggle:
            self.on_toggle()
        self._apply(self.status_fn() or {})

    def _autostart(self, *_):
        # Off the menu's thread: a UAC prompt can sit there for a while. Not
        # elevated, only this switch is elevated (one UAC prompt), rather than
        # asking for Restart as administrator first (0.6.0, as NetScope).
        def go():
            ok, msg = toggle_start_with_windows(is_admin())
            if not ok:
                fatal_message("WinScope", msg)
            if self.icon:
                self.icon.update_menu()
        threading.Thread(target=go, daemon=True, name="tray-autostart").start()

    def _elevate(self, *_):
        if self.on_elevate and self.on_elevate():
            self._quit()

    def _quit(self, *_):
        self._stop.set()
        if self.icon:
            self.icon.visible = False
            self.icon.stop()
        self.on_quit()

    def _title(self, s):
        bits = ["WinScope"]
        if s.get("rate") is not None:
            bits.append(f"{s['rate']} events/min")
        if s.get("high"):
            bits.append(f"{s['high']} to look at")
        if not s.get("running", True):
            bits.append("paused")
        return "  ·  ".join(bits)[:127]

    def _apply(self, s):
        state = "idle" if s.get("running", True) else "off"
        if self.icon:
            self.icon.title = self._title(s)
            if state != self.state:
                self.state = state
                self.icon.icon = make_icon(state)

    def run(self):
        if not TRAY_OK:
            return False
        items = [
            pystray.MenuItem("Open dashboard", self._open, default=True),
            pystray.MenuItem(lambda _: "Resume watching" if self.state == "off" else "Pause watching",
                             self._toggle),
        ]
        if self.autostart:
            items.append(pystray.MenuItem("Start with Windows", self._autostart,
                                          checked=lambda _: task_exists()))
        if self.on_elevate:
            items.append(pystray.MenuItem("Restart as administrator", self._elevate))
        items += [pystray.MenuItem("Show console", lambda *_: show_console()),
                  pystray.Menu.SEPARATOR,
                  pystray.MenuItem("Quit", self._quit)]
        self.icon = pystray.Icon("winscope", make_icon("idle"), "WinScope", pystray.Menu(*items))
        threading.Thread(target=self._refresh, daemon=True, name="tray-refresh").start()
        self.icon.run()
        return True

    def _refresh(self):
        while not self._stop.wait(4.0):
            try:
                self._apply(self.status_fn() or {})
            except Exception:
                pass
