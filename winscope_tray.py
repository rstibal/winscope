# -*- coding: utf-8 -*-
"""
Tray icon and start-with-Windows, after NetScope's.

The icon is drawn at runtime from the same glyph as the dashboard's wordmark
(a window with NetScope's pulse inside), so there is no asset to keep in
step. Like NetScope's it is static: blue while watching, grey while paused.

Start with Windows is one HKCU Run value: per-user, no elevation, removable
from the tray menu. WinScope doesn't need admin for most of what it shows,
so it doesn't need NetScope's elevated logon task.
"""

from __future__ import annotations

import ctypes
import os
import sys
import threading
import webbrowser

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_VALUE = "WinScope"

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


def fatal_message(title, text):
    try:
        ctypes.windll.user32.MessageBoxW(0, text, title, 0x10 | 0x40000)
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Start with Windows
# ---------------------------------------------------------------------------

def _launch_command(extra_args=("--tray", "--quiet")):
    if getattr(sys, "frozen", False):
        base = f'"{sys.executable}"'
    else:
        # pythonw, so a sign-in doesn't flash a console window up.
        exe = sys.executable
        w = os.path.join(os.path.dirname(exe), "pythonw.exe")
        base = f'"{w if os.path.exists(w) else exe}" "{os.path.abspath(sys.argv[0])}"'
    return base + "".join(" " + a for a in extra_args)


def autostart_enabled():
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
            winreg.QueryValueEx(k, RUN_VALUE)
            return True
    except OSError:
        return False


def set_autostart(on):
    import winreg
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
        if on:
            winreg.SetValueEx(k, RUN_VALUE, 0, winreg.REG_SZ, _launch_command())
        else:
            try:
                winreg.DeleteValue(k, RUN_VALUE)
            except FileNotFoundError:
                pass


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
    def __init__(self, url, on_quit, on_toggle=None, status_fn=None, on_elevate=None):
        self.url = url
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
        set_autostart(not autostart_enabled())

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
            pystray.MenuItem("Start with Windows", self._autostart,
                             checked=lambda _: autostart_enabled()),
        ]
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
