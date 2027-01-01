# -*- coding: utf-8 -*-
"""
The watchers that aren't the Event Log: processes, installed programs,
things set to start with Windows, drives, and what appears in drive roots.

Each one has the same small surface (`label`, `state`, `detail`, `count`,
`start()`, `stop()`) so the Sources tab can list them beside the event log
channels. Each emits plain dicts to `emit(...)`; the store gives them ids.

Polling is deliberate for processes, programs and startup entries: the
event-driven alternatives (ETW kernel process tracing, WMI
__InstanceCreationEvent, registry change notifications) either need admin,
poll internally anyway, or say only "something under this key changed" and
leave the diff to us. Directory roots are the exception: ReadDirectoryChangesW
is cheap, exact and needs no rights, and a folder that lives four seconds is
exactly the thing a poll would miss.
"""

from __future__ import annotations

import ctypes
import os
import re
import string
import threading
import time
import winreg
from ctypes import wintypes as wt

import psutil

from winscope_classify import folder_hint


class Watcher:
    label = ""
    key = ""

    def __init__(self, emit):
        self.emit = emit
        self.state = "starting"
        self.detail = ""
        self.count = 0
        self._stop = threading.Event()
        self._thread = None

    def start(self):
        self._thread = threading.Thread(target=self._run_safe, daemon=True,
                                        name=f"watch-{self.key}")
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self.state == "ok":
            self.state = "stopped"

    def _run_safe(self):
        try:
            self.state = "ok"
            self.run()
        except Exception as exc:
            self.state = "error"
            self.detail = f"Stopped: {exc}"

    def out(self, **ev):
        self.count += 1
        ev.setdefault("t", time.time())
        ev.setdefault("origin", self.key)
        self.emit(ev)


# ---------------------------------------------------------------------------
# Processes
# ---------------------------------------------------------------------------

def _proc_info(pid):
    info = {"pid": pid, "name": f"pid {pid}", "exe": "", "cmd": "", "ppid": None,
            "parent": "", "user": "", "started": None}
    try:
        p = psutil.Process(pid)
        with p.oneshot():
            info["name"] = p.name()
            info["ppid"] = p.ppid()
            info["started"] = p.create_time()
            for k, fn in (("exe", p.exe), ("user", p.username)):
                try:
                    info[k] = fn() or ""
                except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
                    pass
            try:
                info["cmd"] = " ".join(p.cmdline())
            except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
                pass
        if info["ppid"]:
            try:
                info["parent"] = psutil.Process(info["ppid"]).name()
            except (psutil.Error, OSError):
                pass
    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
        pass
    return info


class ProcessWatcher(Watcher):
    """Program starts and exits, from a once-a-second look at the process list.
    Something that starts and ends inside one second is missed: the Sources
    tab says so rather than pretending otherwise."""
    key = "process"
    label = "Programs starting and exiting"
    INTERVAL = 1.0

    def run(self):
        self.detail = "Checked once a second; a program that runs for under a second can be missed."
        known = {}
        for pid in psutil.pids():
            known[pid] = None  # filled lazily on exit
        while not self._stop.wait(self.INTERVAL):
            now = set(psutil.pids())
            for pid in now - known.keys():
                info = _proc_info(pid)
                known[pid] = info
                who = info["parent"] or (f"pid {info['ppid']}" if info["ppid"] else "")
                self.out(kind="process", sev="note", t=info["started"] or time.time(),
                         title=f"Started {info['name']}" + (f"  ←  {who}" if who else ""),
                         src=info["name"], detail=info["cmd"] or info["exe"],
                         fields={"Program": info["name"], "Path": info["exe"],
                                 "Command line": info["cmd"], "Process id": pid,
                                 "Started by": f"{info['parent']} (pid {info['ppid']})" if info["ppid"] else "",
                                 "User": info["user"]})
            for pid in list(known.keys() - now):
                info = known.pop(pid)
                if not info:
                    continue  # running before WinScope started; name unknown cheaply
                ran = time.time() - (info["started"] or time.time())
                self.out(kind="process", sev="note",
                         title=f"Exited {info['name']}  ({_dur(ran)})",
                         src=info["name"], detail=info["exe"],
                         fields={"Program": info["name"], "Path": info["exe"],
                                 "Process id": pid, "Ran for": _dur(ran)})


def _dur(s):
    s = max(0, s)
    if s < 60:
        return f"{s:.1f} s" if s < 10 else f"{s:.0f} s"
    if s < 3600:
        return f"{s // 60:.0f} min {s % 60:.0f} s"
    return f"{s // 3600:.0f} h {s % 3600 // 60:.0f} min"


# ---------------------------------------------------------------------------
# Installed programs (Apps & features list)
# ---------------------------------------------------------------------------

UNINSTALL = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"


def _read_uninstall():
    """{(hive, view, key): {name, version, publisher, location}} for every
    entry that Apps & features would show. SystemComponent entries are left
    out: they are MSI parts the Installer events already report one by one."""
    out = {}
    places = [(winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_64KEY, "HKLM"),
              (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_32KEY, "HKLM32"),
              (winreg.HKEY_CURRENT_USER, 0, "HKCU")]
    for hive, view, tag in places:
        try:
            root = winreg.OpenKey(hive, UNINSTALL, 0, winreg.KEY_READ | view)
        except OSError:
            continue
        with root:
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(root, i)
                except OSError:
                    break
                i += 1
                try:
                    with winreg.OpenKey(root, sub) as k:
                        vals = {}
                        for n in ("DisplayName", "DisplayVersion", "Publisher",
                                  "InstallLocation", "SystemComponent", "ParentKeyName"):
                            try:
                                vals[n] = winreg.QueryValueEx(k, n)[0]
                            except OSError:
                                pass
                except OSError:
                    continue
                if not vals.get("DisplayName") or vals.get("SystemComponent") == 1 \
                        or vals.get("ParentKeyName"):
                    continue
                out[(tag, sub)] = {"name": str(vals["DisplayName"]),
                                   "version": str(vals.get("DisplayVersion") or ""),
                                   "publisher": str(vals.get("Publisher") or ""),
                                   "location": str(vals.get("InstallLocation") or "")}
    return out


class ProgramsWatcher(Watcher):
    key = "programs"
    label = "Installed programs (Apps & features)"
    INTERVAL = 4.0

    def run(self):
        self.detail = "Compares the installed-programs list every 4 seconds; catches installers that don't use Windows Installer."
        prev = _read_uninstall()
        while not self._stop.wait(self.INTERVAL):
            cur = _read_uninstall()
            for k in cur.keys() - prev.keys():
                v = cur[k]
                self.out(kind="install", sev="warn",
                         title=f"New program: {v['name']}" + (f" {v['version']}" if v["version"] else ""),
                         src=v["publisher"] or "Apps & features", detail=v["location"],
                         fields={"Program": v["name"], "Version": v["version"],
                                 "Publisher": v["publisher"], "Folder": v["location"],
                                 "Registry": f"{k[0]}\\{UNINSTALL}\\{k[1]}"})
            for k in prev.keys() - cur.keys():
                v = prev[k]
                self.out(kind="install", sev="note",
                         title=f"Program removed: {v['name']}" + (f" {v['version']}" if v["version"] else ""),
                         src=v["publisher"] or "Apps & features", detail=v["location"],
                         fields={"Program": v["name"], "Version": v["version"],
                                 "Publisher": v["publisher"]})
            for k in cur.keys() & prev.keys():
                a, b = prev[k], cur[k]
                if a["version"] != b["version"] and b["version"]:
                    self.out(kind="update", sev="note",
                             title=f"{b['name']} updated {a['version'] or '?'} → {b['version']}",
                             src=b["publisher"] or "Apps & features", detail=b["location"],
                             fields={"Program": b["name"], "From": a["version"],
                                     "To": b["version"], "Publisher": b["publisher"]})
            prev = cur


# ---------------------------------------------------------------------------
# Things set to start with Windows
# ---------------------------------------------------------------------------

RUN_KEYS = [
    (winreg.HKEY_CURRENT_USER, 0, "HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    (winreg.HKEY_CURRENT_USER, 0, "HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_64KEY, "HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
    (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_64KEY, "HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
    (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_32KEY, "HKLM32", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
]


def _startup_folders():
    out = []
    for env, sub in (("APPDATA", r"Microsoft\Windows\Start Menu\Programs\Startup"),
                     ("PROGRAMDATA", r"Microsoft\Windows\Start Menu\Programs\StartUp")):
        base = os.environ.get(env)
        if base:
            out.append(os.path.join(base, sub))
    return out


def _read_startup():
    out = {}
    for hive, view, tag, path in RUN_KEYS:
        try:
            with winreg.OpenKey(hive, path, 0, winreg.KEY_READ | view) as k:
                i = 0
                while True:
                    try:
                        name, val, _ = winreg.EnumValue(k, i)
                    except OSError:
                        break
                    i += 1
                    out[(f"{tag}\\{path}", name)] = str(val)
        except OSError:
            continue
    for folder in _startup_folders():
        try:
            for f in os.listdir(folder):
                if f.lower() == "desktop.ini":
                    continue
                p = os.path.join(folder, f)
                out[(folder, f)] = p
        except OSError:
            continue
    return out


class StartupWatcher(Watcher):
    key = "startup"
    label = "Start with Windows (Run keys, Startup folders)"
    INTERVAL = 4.0

    def run(self):
        self.detail = "Run and RunOnce keys and both Startup folders, compared every 4 seconds."
        prev = _read_startup()
        while not self._stop.wait(self.INTERVAL):
            cur = _read_startup()
            for k in cur.keys() - prev.keys():
                # RunOnce entries are consumed at sign-in; their arrival is the news.
                self.out(kind="startup", sev="warn", title=f"Set to start with Windows: {k[1]}",
                         src=k[0].split("\\")[-1], detail=cur[k],
                         fields={"Entry": k[1], "Where": k[0], "Runs": cur[k]})
            for k in prev.keys() - cur.keys():
                self.out(kind="startup", sev="note", title=f"No longer starts with Windows: {k[1]}",
                         src=k[0].split("\\")[-1], detail=prev[k],
                         fields={"Entry": k[1], "Where": k[0], "Ran": prev[k]})
            for k in cur.keys() & prev.keys():
                if cur[k] != prev[k]:
                    self.out(kind="startup", sev="warn", title=f"Startup entry changed: {k[1]}",
                             src=k[0].split("\\")[-1], detail=cur[k],
                             fields={"Entry": k[1], "Where": k[0], "Was": prev[k], "Now": cur[k]})
            prev = cur


# ---------------------------------------------------------------------------
# Camera, microphone and location
# ---------------------------------------------------------------------------

CONSENT = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"
SENSORS = {"webcam": "camera", "microphone": "microphone", "location": "location"}


def _filetime(v):
    """FILETIME -> epoch seconds; 0 stays 0 ("still in use")."""
    return v / 1e7 - 11644473600 if v else 0.0


def _app_name(key):
    """ConsentStore's key for an app: a path with # for \\, or a Store package
    family name. -> (short name, path)."""
    if "#" in key:
        path = key.replace("#", "\\")
        return path.rsplit("\\", 1)[1], path
    return key.rsplit("_", 1)[0], ""


def _read_consent():
    """{(sensor, app key): (start, stop)}, the times Windows keeps for its own
    "recently used by" list in Settings > Privacy."""
    out = {}

    def read(hive, path, sensor, deeper):
        try:
            k = winreg.OpenKey(hive, path)
        except OSError:
            return
        with k:
            for i in range(winreg.QueryInfoKey(k)[0]):
                try:
                    sub = winreg.EnumKey(k, i)
                except OSError:
                    break
                if sub == "NonPackaged":
                    if deeper:
                        read(hive, path + "\\NonPackaged", sensor, False)
                    continue
                try:
                    with winreg.OpenKey(k, sub) as a:
                        start = winreg.QueryValueEx(a, "LastUsedTimeStart")[0]
                        stop = winreg.QueryValueEx(a, "LastUsedTimeStop")[0]
                except OSError:
                    continue
                was = out.get((sensor, sub))
                if not was or _filetime(start) > was[0]:
                    out[(sensor, sub)] = (_filetime(start), _filetime(stop))

    for sensor in SENSORS:
        for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
            read(hive, f"{CONSENT}\\{sensor}", sensor, True)
    return out


class PrivacyWatcher(Watcher):
    key = "privacy"
    label = "Camera, microphone and location use"
    INTERVAL = 2.0
    LOCATION_EVERY = 600.0      # some apps ask for the location all day

    def run(self):
        self.detail = ("From the times Windows keeps for Settings > Privacy, read every 2 seconds. "
                       "An app asking for the location again and again is shown once every 10 minutes.")
        self.told = {}
        prev = _read_consent()
        boot = psutil.boot_time()
        for (sensor, app), (start, stop) in prev.items():
            # No stop time from before the last boot is a leftover, not use.
            if not stop and start > boot and sensor != "location":
                self._say(sensor, app, start, stop, "is using")
        while not self._stop.wait(self.INTERVAL):
            cur = _read_consent()
            self.compare(prev, cur)
            prev = cur

    def compare(self, prev, cur):
        for k, (start, stop) in cur.items():
            was = prev.get(k, (0.0, 0.0))
            if (start, stop) == was:
                continue
            if k[0] == "location":
                if start > was[0] and start - self.told.get(k[1], 0) >= self.LOCATION_EVERY:
                    self.told[k[1]] = start
                    self._say(*k, start, stop, "looked up")
            elif start > was[0]:
                self._say(*k, start, stop, "started using" if not stop else "used")
            elif stop and not was[1]:
                self._say(*k, start, stop, "stopped using")

    def _say(self, sensor, app, start, stop, verb):
        name, path = _app_name(app)
        what = SENSORS[sensor]
        lasted = _dur(stop - start) if stop and stop >= start else ""
        title = f"{name} {verb} the {what}"
        if sensor != "location" and lasted:
            title += f"  ({lasted})"
        self.out(kind="privacy", sev="warn" if not stop and sensor != "location" else "note",
                 t=stop if verb == "stopped using" else (start or time.time()),
                 title=title, src=name, detail=path or app,
                 fields={"App": name, "Path": path, "Package": "" if path else app,
                         "Used": what, "For": lasted if sensor != "location" else ""})


# ---------------------------------------------------------------------------
# Hosts file, proxy and DNS: where the network sends you
# ---------------------------------------------------------------------------

TCPIP = r"SYSTEM\CurrentControlSet\Services\{}\Parameters\Interfaces"
ADAPTERS = r"SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}"
INTERNET = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"


def _value(hive, path, name):
    try:
        with winreg.OpenKey(hive, path) as k:
            return winreg.QueryValueEx(k, name)[0]
    except OSError:
        return None


def _hosts_path():
    base = _value(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters", "DataBasePath")
    return os.path.join(os.path.expandvars(base or r"%SystemRoot%\System32\drivers\etc"), "hosts")


def read_hosts(path):
    """The lines that do something, comments dropped. None if unreadable, as
    it is for a moment while an editor saves it."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = [" ".join(ln.split("#", 1)[0].split()) for ln in fh]
    except FileNotFoundError:
        return []
    except OSError:
        return None
    return [ln for ln in lines if ln]


def _read_proxy():
    hk = winreg.HKEY_CURRENT_USER
    on = _value(hk, INTERNET, "ProxyEnable")
    return {"Proxy": str(_value(hk, INTERNET, "ProxyServer") or "") if on else "",
            "Setup script": str(_value(hk, INTERNET, "AutoConfigURL") or "")}


def _read_dns():
    """{(family, adapter guid): servers} set by hand or by a program. The ones
    a network hands out (DhcpNameServer) change with every network and aren't
    anybody's doing."""
    out = {}
    for svc, fam in (("Tcpip", "IPv4"), ("Tcpip6", "IPv6")):
        root = TCPIP.format(svc)
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, root) as k:
                for i in range(winreg.QueryInfoKey(k)[0]):
                    guid = winreg.EnumKey(k, i)
                    v = _value(winreg.HKEY_LOCAL_MACHINE, f"{root}\\{guid}", "NameServer")
                    if v:
                        out[(fam, guid)] = ", ".join(re.split(r"[,\s]+", str(v).strip()))
        except OSError:
            continue
    return out


class SettingsWatcher(Watcher):
    key = "netsettings"
    label = "Hosts file, proxy and DNS servers"
    INTERVAL = 4.0

    def run(self):
        self.hosts = _hosts_path()
        self.detail = ("Compared every 4 seconds. DNS servers set on an adapter are shown; the ones a "
                       "network hands out by itself are not. A VPN sets its own each time it connects.")
        prev = (read_hosts(self.hosts), _read_proxy(), _read_dns())
        while not self._stop.wait(self.INTERVAL):
            hosts = read_hosts(self.hosts)
            cur = (prev[0] if hosts is None else hosts, _read_proxy(), _read_dns())
            self.compare(prev, cur)
            prev = cur

    def compare(self, prev, cur):
        a, b = prev[0] or [], cur[0] or []
        if prev[0] is not None and a != b:
            added, gone = [x for x in b if x not in a], [x for x in a if x not in b]
            n = [f"{len(v)} {w}" for v, w in ((added, "added"), (gone, "removed")) if v]
            self.out(kind="network", sev="warn",
                     title="Hosts file changed: " + (", ".join(n) or "lines reordered"),
                     src="Hosts file", detail=" · ".join(["+ " + x for x in added[:20]] + ["- " + x for x in gone[:20]]),
                     fields={"File": self.hosts, "Added": " · ".join(added[:60]), "Removed": " · ".join(gone[:60])})
        for name in cur[1]:
            was, now = prev[1].get(name, ""), cur[1][name]
            if was != now:
                label = "Proxy" if name == "Proxy" else "Proxy setup script"
                self.out(kind="network", sev="warn" if now else "note",
                         title=f"{label} set to {now}" if now else f"{label} turned off",
                         src="Proxy", detail=f"was {was or 'off'}", fields={"Was": was or "off", "Now": now or "off"})
        for k in sorted(cur[2].keys() | prev[2].keys()):
            was, now = prev[2].get(k, ""), cur[2].get(k, "")
            if was != now:
                fam, guid = k
                name = _value(winreg.HKEY_LOCAL_MACHINE, f"{ADAPTERS}\\{guid}\\Connection", "Name") or guid
                self.out(kind="network", sev="warn" if now else "note",
                         title=f"DNS servers on {name} set to {now}" if now else f"DNS servers on {name} back to automatic",
                         src="DNS", detail=f"{fam}, was {was or 'automatic'}",
                         fields={"Adapter": name, "Family": fam, "Was": was or "automatic", "Now": now or "automatic"})


# ---------------------------------------------------------------------------
# Drives, and what appears in their roots
# ---------------------------------------------------------------------------

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p, wt.DWORD, wt.DWORD, wt.HANDLE]
k32.CreateFileW.restype = wt.HANDLE
k32.ReadDirectoryChangesW.argtypes = [wt.HANDLE, ctypes.c_void_p, wt.DWORD, wt.BOOL, wt.DWORD,
                                      ctypes.POINTER(wt.DWORD), ctypes.c_void_p, ctypes.c_void_p]
k32.ReadDirectoryChangesW.restype = wt.BOOL
k32.CancelIoEx.argtypes = [wt.HANDLE, ctypes.c_void_p]
k32.CloseHandle.argtypes = [wt.HANDLE]
k32.GetDriveTypeW.argtypes = [wt.LPCWSTR]
k32.GetDriveTypeW.restype = wt.UINT
k32.GetVolumeInformationW.argtypes = [wt.LPCWSTR, wt.LPWSTR, wt.DWORD, ctypes.c_void_p,
                                      ctypes.c_void_p, ctypes.c_void_p, wt.LPWSTR, wt.DWORD]

INVALID_HANDLE = wt.HANDLE(-1).value
DRIVE_TYPES = {2: "removable", 3: "fixed", 4: "network", 5: "CD/DVD", 6: "RAM disk"}
ACTIONS = {1: "added", 2: "removed", 3: "modified", 4: "renamed_from", 5: "renamed_to"}


def _drives():
    out = {}
    mask = k32.GetLogicalDrives()
    for i, letter in enumerate(string.ascii_uppercase):
        if mask & (1 << i):
            root = f"{letter}:\\"
            kind = DRIVE_TYPES.get(k32.GetDriveTypeW(root), "other")
            label = ctypes.create_unicode_buffer(261)
            fs = ctypes.create_unicode_buffer(261)
            ok = k32.GetVolumeInformationW(root, label, 261, None, None, None, fs, 261)
            out[root] = {"kind": kind, "label": label.value if ok else "",
                         "fs": fs.value if ok else "", "ready": bool(ok)}
    return out


class RootWatch(threading.Thread):
    """ReadDirectoryChangesW on one drive root, not recursive: what appears
    and disappears at the top of a drive, which is where installers and
    updaters drop their scratch folders."""

    def __init__(self, root, owner):
        super().__init__(daemon=True, name=f"root-{root[0]}")
        self.root = root
        self.owner = owner
        self.h = None
        self.alive = True
        self.born = {}

    def run(self):
        h = k32.CreateFileW(self.root, 0x0001, 0x7, None, 3, 0x02000000, None)
        if not h or h == INVALID_HANDLE:
            return
        self.h = h
        try:
            existing = set(os.listdir(self.root))
        except OSError:
            existing = set()
        dirs = {n for n in existing if os.path.isdir(os.path.join(self.root, n))}
        buf = ctypes.create_string_buffer(64 * 1024)
        got = wt.DWORD(0)
        renamed_from = None
        while self.alive:
            ok = k32.ReadDirectoryChangesW(h, buf, len(buf), False, 0x1 | 0x2, ctypes.byref(got), None, None)
            if not ok or not self.alive:
                break
            off = 0
            raw = buf.raw[:got.value]
            while raw:
                nxt, action, nlen = int.from_bytes(raw[off:off + 4], "little"), \
                    int.from_bytes(raw[off + 4:off + 8], "little"), int.from_bytes(raw[off + 8:off + 12], "little")
                name = raw[off + 12:off + 12 + nlen].decode("utf-16-le", "replace")
                renamed_from = self._handle(ACTIONS.get(action, "?"), name, dirs, renamed_from)
                if not nxt:
                    break
                off += nxt
        k32.CloseHandle(h)

    def _handle(self, action, name, dirs, renamed_from):
        path = os.path.join(self.root, name)
        if action == "modified":
            return renamed_from
        if action == "renamed_from":
            return name
        if action in ("added", "renamed_to"):
            is_dir = os.path.isdir(path)
            if is_dir:
                dirs.add(name)
            self.born[name] = time.time()
            what = "Folder" if is_dir else "File"
            if action == "renamed_to" and renamed_from:
                title = f"{what} renamed {self.root}{renamed_from} → {name}"
                dirs.discard(renamed_from)
            else:
                title = f"{what} created {path}"
            hint = folder_hint(name)
            fields = {"Path": path, "What": what.lower(), "Note": hint,
                      "Installers running": _installers_running()}
            self.owner.out(kind="files", sev="note", title=title, src=f"{self.root[:2]} root",
                           detail=hint, fields=fields)
            return None
        if action == "removed":
            is_dir = name in dirs
            dirs.discard(name)
            what = "Folder" if is_dir else "File"
            b = self.born.pop(name, None)
            life = f"  (existed {_dur(time.time() - b)})" if b else ""
            hint = folder_hint(name)
            self.owner.out(kind="files", sev="note", title=f"{what} deleted {path}{life}",
                           src=f"{self.root[:2]} root", detail=hint,
                           fields={"Path": path, "What": what.lower(), "Note": hint,
                                   "Existed for": life.strip(" ()").replace("existed ", "")})
        return None

    def cancel(self):
        self.alive = False
        if self.h:
            k32.CancelIoEx(self.h, None)


INSTALLER_NAMES = re.compile(r"msiexec|setup|install|update|vs_|dotnet|wusa|trustedinstaller|tiworker", re.I)


def _installers_running():
    names = set()
    for p in psutil.process_iter(["name"]):
        n = p.info.get("name") or ""
        if INSTALLER_NAMES.search(n):
            names.add(n)
    return ", ".join(sorted(names)[:8])


class DriveWatcher(Watcher):
    key = "drives"
    label = "Drives, and folders appearing in drive roots"
    INTERVAL = 2.0

    def run(self):
        self.detail = "Drives checked every 2 seconds; each fixed or removable drive's top folder is watched live."
        self.roots = {}
        prev = _drives()
        for root, d in prev.items():
            self._watch(root, d)
        while not self._stop.wait(self.INTERVAL):
            cur = _drives()
            for root in cur.keys() - prev.keys():
                d = cur[root]
                self.out(kind="device", sev="note",
                         title=f"Drive {root[:2]} connected" + (f" ({d['label']})" if d["label"] else ""),
                         src="Drives", detail=f"{d['kind']} drive, {d['fs'] or 'not ready'}",
                         fields={"Drive": root, "Type": d["kind"], "Label": d["label"], "File system": d["fs"]})
                self._watch(root, d)
            for root in prev.keys() - cur.keys():
                d = prev[root]
                self.out(kind="device", sev="note",
                         title=f"Drive {root[:2]} disconnected" + (f" ({d['label']})" if d["label"] else ""),
                         src="Drives", detail=f"{d['kind']} drive",
                         fields={"Drive": root, "Type": d["kind"], "Label": d["label"]})
                w = self.roots.pop(root, None)
                if w:
                    w.cancel()
            prev = cur
        for w in self.roots.values():
            w.cancel()

    def _watch(self, root, d):
        if d["kind"] in ("fixed", "removable") and d["ready"] and root not in self.roots:
            w = RootWatch(root, self)
            self.roots[root] = w
            w.start()
