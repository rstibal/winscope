# -*- coding: utf-8 -*-
"""
The Files watcher: every change on each fixed drive, cut down to the few that
mean something.

A quiet minute on a PC is about 300 file changes, nearly all of them programs
talking to their own caches, so showing them all would fill the event list in
an hour and say nothing. What is kept (`sort_path`):

  driver    a .sys file arriving in System32\\drivers
  download  anything new in Downloads
  desktop   anything new on the Desktop (yours or the shared one)
  folder    a new folder directly in Program Files or ProgramData
  program   a new program, installer or script anywhere else, outside caches

Changes are held for a couple of seconds and a burst in one place becomes one
row ("214 program files created in C:\\Program Files\\Foo"), because an install
is one thing that happened, not 214.

ReadDirectoryChangesW names the file but never the program that wrote it; that
takes an ETW kernel trace. The row lists the installers running at the time.
"""

from __future__ import annotations

import ctypes
import os
import struct
import threading
import time
import uuid
from ctypes import wintypes as wt

from winscope_watchers import (ACTIONS, INVALID_HANDLE, Watcher, _drives, _installers_running, k32)

PROGRAM_EXT = {".exe", ".msi", ".msix", ".appx", ".dll", ".sys", ".scr",
               ".ps1", ".bat", ".cmd", ".vbs"}

# Half-finished downloads and Office lock files; the finished name follows.
PARTIAL_EXT = (".crdownload", ".part", ".partial", ".download", ".opdownload", ".tmp")

# Lower case, matched anywhere in the path.
SKIP = ("\\windows\\winsxs\\", "\\windows\\softwaredistribution\\", "\\windows\\servicing\\",
        "\\windows\\assembly\\", "\\windows\\installer\\", "\\windows\\systemtemp\\",
        "\\$recycle.bin\\", "\\system volume information\\",
        "\\node_modules\\", "\\.git\\", "\\__pycache__\\", "\\obj\\",
        "\\cache\\", "\\caches\\", "\\code cache\\", "\\cache_data\\", "\\inetcache\\",
        "\\git-shadow\\", "\\temp\\_mei", "\\__psscriptpolicytest_")

LABEL = {"driver": "Drivers", "download": "Downloads", "desktop": "Desktop",
         "folder": "Program folders", "program": "Program files"}


def _known_folder(guid):
    """A shell folder's real path: Downloads and Desktop are often moved."""
    fn = ctypes.windll.shell32.SHGetKnownFolderPath
    fn.argtypes = [ctypes.c_void_p, wt.DWORD, wt.HANDLE, ctypes.POINTER(ctypes.c_void_p)]
    buf = ctypes.create_string_buffer(uuid.UUID(guid).bytes_le, 16)
    p = ctypes.c_void_p()
    try:
        if fn(buf, 0, None, ctypes.byref(p)) != 0:
            return ""
        return ctypes.wstring_at(p.value)
    finally:
        ctypes.windll.ole32.CoTaskMemFree(p)


def places():
    """{lower-case prefix: category} for the folders with rules of their own."""
    out = {}
    for guid, cat in (("374DE290-123F-4565-9164-39C4925E467B", "download"),
                      ("B4BFCC3A-DB2C-424C-B029-7FE99A87C641", "desktop"),
                      ("C4AA340D-F20F-4863-AFEF-F87EF2E6BA25", "desktop")):
        path = _known_folder(guid)
        if path:
            out[path.lower().rstrip("\\") + "\\"] = cat
    for var in ("ProgramW6432", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"):
        path = os.environ.get(var)
        if path:
            out[path.lower().rstrip("\\") + "\\"] = "folder"
    out[os.environ.get("SystemRoot", r"C:\Windows").lower() + "\\system32\\drivers\\"] = "driver"
    return out


def sort_path(path, where, is_dir):
    """The category a newly created `path` belongs to, or None for the noise.
    `is_dir` is a function: asking the disk is the slow part, so it is only
    called where the answer matters."""
    low = path.lower()
    if low.count("\\") < 2 or any(s in low for s in SKIP):
        return None                 # a drive's top folder is DriveWatcher's
    name = low.rsplit("\\", 1)[1]
    ext = os.path.splitext(name)[1]
    for prefix, cat in where.items():
        if not low.startswith(prefix):
            continue
        rest = low[len(prefix):]
        if cat == "driver" and ext == ".sys":
            return "driver"
        if cat in ("download", "desktop"):
            if name == "desktop.ini" or name.startswith("~$") or name.endswith(PARTIAL_EXT):
                return None
            return cat
        if cat == "folder" and "\\" not in rest and ext not in PROGRAM_EXT and is_dir():
            return "folder"
    if ext not in PROGRAM_EXT:
        return None
    if ext == ".dll" and "\\temp\\" in low:
        return None                 # self-extracting programs unpack these each run
    return "program"


def bucket(path):
    """The folder a burst is counted under: the program's own folder where
    there is one, so two installs at once stay two rows."""
    parts = path.split("\\")[:-1]
    low = [p.lower() for p in parts]
    n = 3
    if low[1:2] == ["users"]:
        n = 4
        if low[3:4] == ["appdata"]:
            n = 7 if low[5:6] in (["programs"], ["temp"], ["packages"]) else 6
    elif low[1:2] == ["windows"] or low[2:3] == ["windowsapps"]:
        n = 4
    return "\\".join(parts[:n])


class TreeWatch(threading.Thread):
    """ReadDirectoryChangesW on a whole tree. Calls on_new(path, old name or
    "") for everything created or renamed into being."""

    def __init__(self, root, on_new, on_lost):
        super().__init__(daemon=True, name=f"tree-{root[:2]}")
        self.root = root.rstrip("\\") + "\\"
        self.on_new, self.on_lost = on_new, on_lost
        self.h = None
        self.alive = True
        self.ready = threading.Event()

    def run(self):
        h = k32.CreateFileW(self.root, 0x0001, 0x7, None, 3, 0x02000000, None)
        if not h or h == INVALID_HANDLE:
            self.alive = False
            self.ready.set()
            return
        self.h = h
        buf = ctypes.create_string_buffer(1 << 20)
        got = wt.DWORD(0)
        self.ready.set()
        while self.alive:
            # File and folder names only: writes are most of the traffic.
            if not k32.ReadDirectoryChangesW(h, buf, len(buf), True, 0x1 | 0x2,
                                             ctypes.byref(got), None, None) or not self.alive:
                break
            if got.value == 0:
                self.on_lost()      # more changed at once than the buffer holds
                continue
            raw, off, old = buf.raw[:got.value], 0, ""
            while True:
                nxt, action, nlen = struct.unpack_from("<III", raw, off)
                name = raw[off + 12:off + 12 + nlen].decode("utf-16-le", "replace")
                act = ACTIONS.get(action)
                if act == "renamed_from":
                    old = name
                elif act in ("added", "renamed_to"):
                    self.on_new(self.root + name, old if act == "renamed_to" else "")
                    old = ""
                if not nxt:
                    break
                off += nxt
        self.alive = False
        self.h = None
        k32.CloseHandle(h)

    def cancel(self):
        self.alive = False
        if self.h:
            k32.CancelIoEx(self.h, None)


class FilesWatcher(Watcher):
    key = "files"
    label = "New programs, downloads, drivers and program folders"
    QUIET = 2.0         # a burst is over after this long with nothing new
    LONGEST = 15.0      # ... or is reported so far after this long
    SINGLES = 3         # up to this many in one place keep a row each
    KEEP = 200          # names kept per burst; the count goes on

    def __init__(self, emit, roots=None):
        super().__init__(emit)
        self.fixed_roots = roots
        self.where = {}
        self.trees = {}
        self.lost = 0
        self.lock = threading.Lock()
        self.pending = {}

    def _roots(self):
        if self.fixed_roots is not None:
            return self.fixed_roots
        return [r for r, d in _drives().items() if d["kind"] == "fixed" and d["ready"]]

    def run(self):
        self.where = places()
        next_look = 0.0
        while True:
            if time.time() >= next_look:
                next_look = time.time() + 5
                self._follow_drives()
            if self._stop.wait(0.5):
                break
            self.flush()
        for t in self.trees.values():
            t.cancel()
        self.flush(everything=True)

    def _follow_drives(self):
        now = set(self._roots())
        for r in list(self.trees):
            if r not in now or not self.trees[r].alive:
                self.trees.pop(r).cancel()
        for r in now - self.trees.keys():
            t = self.trees[r] = TreeWatch(r, self.on_new, self._lost)
            t.start()
            t.ready.wait(2)
        on = ", ".join(sorted(r.rstrip("\\") for r, t in self.trees.items() if t.alive))
        self.detail = (f"Watching {on or 'no drives'}. Shows new programs and scripts, anything new in "
                       "Downloads or on the Desktop, new folders in Program Files and ProgramData, and new "
                       "drivers; caches are left out. Windows doesn't say which program made a file."
                       + (f" Too much changed at once {self.lost} time(s), so some were missed." if self.lost else ""))

    def _lost(self):
        self.lost += 1

    def on_new(self, path, old=""):
        cat = sort_path(path, self.where, lambda: os.path.isdir(path))
        if not cat:
            return
        now = time.time()
        with self.lock:
            b = self.pending.setdefault((cat, bucket(path).lower()),
                                        {"first": now, "last": now, "n": 0, "paths": {}})
            if path in b["paths"]:
                return
            b["last"] = now
            b["n"] += 1
            if len(b["paths"]) < self.KEEP:
                b["paths"][path] = (now, old)

    def flush(self, everything=False):
        now = time.time()
        with self.lock:
            done = [k for k, b in self.pending.items()
                    if everything or now - b["last"] >= self.QUIET or now - b["first"] >= self.LONGEST]
            done = [(k[0], self.pending.pop(k)) for k in done]
        for cat, b in done:
            if b["n"] <= self.SINGLES:
                for path, (t, old) in b["paths"].items():
                    self._one(cat, path, t, old)
            else:
                self._burst(cat, b)

    def _one(self, cat, path, t, old):
        folder, name = path.rsplit("\\", 1)
        size = None
        gone = not os.path.exists(path)
        is_dir = os.path.isdir(path)
        if not gone and not is_dir:
            try:
                size = os.path.getsize(path)
            except OSError:
                pass
        title = {"driver": f"New driver file {name}", "download": f"New in Downloads: {name}",
                 "desktop": f"New on the Desktop: {name}", "folder": f"New program folder {path}",
                 "program": f"New program file {name}"}[cat]
        self.out(kind="files", sev="warn" if cat == "driver" else "note", t=t,
                 title=title + ("  (already gone)" if gone else ""), src=LABEL[cat], detail=path,
                 fields={"Path": path, "Folder": folder, "Size": _size(size),
                         "Renamed from": old.rsplit("\\", 1)[-1],
                         "Installers running": _installers_running()})

    def _burst(self, cat, b):
        paths = list(b["paths"])
        try:
            folder = os.path.commonpath([p.rsplit("\\", 1)[0] for p in paths])
        except ValueError:
            folder = bucket(paths[0])
        what = {"driver": "driver files", "download": "new items", "desktop": "new items",
                "folder": "new program folders", "program": "program files"}[cat]
        gone = sum(not os.path.exists(p) for p in paths)
        names = [p[len(folder):].lstrip("\\") for p in paths]
        self.out(kind="files", sev="warn" if cat == "driver" else "note", t=b["first"],
                 title=f"{b['n']} {what} " + ("in " if what.startswith("new") else "created in ") + folder,
                 src=LABEL[cat], detail=" · ".join(names[:12]) + (" …" if b["n"] > 12 else ""),
                 fields={"Folder": folder, "Count": b["n"], "Already gone": gone or "",
                         "Files": " · ".join(names[:60]) + (" …" if b["n"] > 60 else ""),
                         "Installers running": _installers_running()})


def _size(n):
    if n is None:
        return ""
    for unit in ("bytes", "KB", "MB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "bytes" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"
