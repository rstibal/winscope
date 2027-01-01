# -*- coding: utf-8 -*-
"""
Live Windows Event Log subscriptions through wevtapi.dll, by ctypes.

pywin32 would do this too, but it is a large dependency for five functions.
Each channel gets its own subscription so that one channel refusing us (the
Security log without admin) does not take the others down with it, and so
the Sources tab can say which one is missing and why.

A subscription started at the oldest record with a `timediff()` clause
replays the last N hours and then keeps delivering new events, in one
handle, with no gap between the two.
"""

from __future__ import annotations

import ctypes
import re
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from ctypes import wintypes as wt
from datetime import datetime, timezone

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"

EVT_SUBSCRIBE_TO_FUTURE = 1
EVT_SUBSCRIBE_START_AT_OLDEST = 2
EVT_RENDER_EVENT_XML = 1
EVT_FORMAT_MESSAGE_EVENT = 1
ERROR_INSUFFICIENT_BUFFER = 122
ERROR_ACCESS_DENIED = 5
ERROR_EVT_CHANNEL_NOT_FOUND = 15007

OK = False
try:
    _w = ctypes.WinDLL("wevtapi", use_last_error=True)
    EVT_HANDLE = ctypes.c_void_p
    CALLBACK = ctypes.WINFUNCTYPE(wt.DWORD, ctypes.c_int, ctypes.c_void_p, EVT_HANDLE)
    _w.EvtSubscribe.argtypes = [EVT_HANDLE, wt.HANDLE, wt.LPCWSTR, wt.LPCWSTR,
                                EVT_HANDLE, ctypes.c_void_p, CALLBACK, wt.DWORD]
    _w.EvtSubscribe.restype = EVT_HANDLE
    _w.EvtRender.argtypes = [EVT_HANDLE, EVT_HANDLE, wt.DWORD, wt.DWORD, ctypes.c_void_p,
                             ctypes.POINTER(wt.DWORD), ctypes.POINTER(wt.DWORD)]
    _w.EvtRender.restype = wt.BOOL
    _w.EvtFormatMessage.argtypes = [EVT_HANDLE, EVT_HANDLE, wt.DWORD, wt.DWORD, ctypes.c_void_p,
                                    wt.DWORD, wt.DWORD, ctypes.c_void_p, ctypes.POINTER(wt.DWORD)]
    _w.EvtFormatMessage.restype = wt.BOOL
    _w.EvtOpenPublisherMetadata.argtypes = [EVT_HANDLE, wt.LPCWSTR, wt.LPCWSTR, wt.DWORD, wt.DWORD]
    _w.EvtOpenPublisherMetadata.restype = EVT_HANDLE
    _w.EvtClose.argtypes = [EVT_HANDLE]
    _w.EvtClose.restype = wt.BOOL
    OK = True
except Exception:  # pragma: no cover - not Windows
    CALLBACK = None


# ---------------------------------------------------------------------------
# What we watch. `ids` narrows a noisy channel to the events worth showing;
# `suppress` drops known chatter from an otherwise useful one.
# ---------------------------------------------------------------------------

CHANNELS = [
    {"channel": "System", "label": "System log"},
    {"channel": "Application", "label": "Application log",
     # Windows Installer transaction begin/end and the duplicate
     # "installed the product" lines; 11707/11724 say the same thing once.
     "suppress": {"MsiInstaller": [1040, 1042, 1033, 1034]}},
    {"channel": "Security", "label": "Security log (sign-ins, accounts)",
     "ids": [4625, 4720, 4722, 4725, 4726, 4732, 4740, 1102, 4697, 4698, 4699, 4702],
     # Only people signing in: console, unlock, remote desktop, cached.
     # Type 5 (services) and 3 (network) are thousands a day.
     "extra": "<Select Path=\"Security\">*[System[EventID=4624] and EventData["
              "Data[@Name='LogonType']='2' or Data[@Name='LogonType']='7' or "
              "Data[@Name='LogonType']='10' or Data[@Name='LogonType']='11']]</Select>"},
    {"channel": "Microsoft-Windows-Windows Defender/Operational", "label": "Defender",
     "suppress": {"*": [1150, 1151]}},
    {"channel": "Microsoft-Windows-WindowsUpdateClient/Operational", "label": "Windows Update",
     "ids": [19, 20, 25, 31, 41, 43, 44]},
    {"channel": "Microsoft-Windows-Kernel-PnP/Configuration", "label": "Devices (Plug and Play)",
     "ids": [400, 410, 420, 430]},
    {"channel": "Microsoft-Windows-AppXDeploymentServer/Operational", "label": "Store apps",
     "ids": [400, 401, 404]},
    {"channel": "Microsoft-Windows-TaskScheduler/Operational", "label": "Task Scheduler",
     "ids": [100, 101, 103, 106, 111, 140, 141, 201, 203]},
    # Windows 11 writes 2097/2052/2099 for a rule added/deleted/modified; 2071,
    # 2073 and 2004-2006 are the same from earlier builds. Left out: 2010
    # (profile changed on an interface, every VPN reconnect) and 2084
    # (duplicate rule, which changes nothing).
    {"channel": "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall", "label": "Firewall rules",
     "ids": [2002, 2003, 2004, 2005, 2006, 2032, 2033, 2052, 2059, 2060, 2071, 2073, 2082, 2083, 2097, 2099]},
    {"channel": "Microsoft-Windows-NetworkProfile/Operational", "label": "Network connections",
     "ids": [10000, 10001]},
    {"channel": "Microsoft-Windows-WLAN-AutoConfig/Operational", "label": "Wi-Fi",
     "ids": [8001, 8002, 8003]},
]


def build_query(spec, backfill_hours):
    ch = spec["channel"]
    conds = []
    if spec.get("ids"):
        conds.append("(" + " or ".join(f"EventID={i}" for i in spec["ids"]) + ")")
    if backfill_hours > 0:
        conds.append(f"TimeCreated[timediff(@SystemTime) &lt;= {int(backfill_hours * 3600000)}]")
    sysq = "*[System[" + " and ".join(conds) + "]]" if conds else "*"
    attr = _xml_attr(ch)
    selects = [f"<Select Path=\"{attr}\">{sysq}</Select>"]
    if spec.get("extra"):
        extra = spec["extra"]
        if backfill_hours > 0:
            extra = extra.replace(
                "*[System[EventID=4624]",
                f"*[System[EventID=4624 and TimeCreated[timediff(@SystemTime) &lt;= "
                f"{int(backfill_hours * 3600000)}]]")
        selects.append(extra)
    for prov, ids in (spec.get("suppress") or {}).items():
        idq = " or ".join(f"EventID={i}" for i in ids)
        if prov == "*":
            selects.append(f"<Suppress Path=\"{attr}\">*[System[({idq})]]</Suppress>")
        else:
            selects.append(f"<Suppress Path=\"{attr}\">*[System[Provider[@Name='{_xml_attr(prov)}'] "
                           f"and ({idq})]]</Suppress>")
    return f"<QueryList><Query Id=\"0\">{''.join(selects)}</Query></QueryList>"


def _xml_attr(s):
    return s.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;")


def channel_enabled(channel):
    """True/False from `wevtutil gl`, None if it can't tell. Its key names are
    not localized; only the values would be, and those are true/false."""
    try:
        out = subprocess.run(["wevtutil", "gl", channel], capture_output=True, text=True,
                             timeout=5, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except Exception:
        return None
    if out.returncode != 0:
        return None
    m = re.search(r"^enabled:\s*(\w+)", out.stdout, re.M)
    return None if not m else m.group(1).lower() == "true"


def enable_hint(channel):
    """How to turn a disabled log on, spelled out for this log. In Event Viewer
    "Enable Log" is on the log (Operational), not on the folder above it, and
    it needs Event Viewer run as administrator: the vague version of this
    sent Rob looking for it on the folder."""
    cmd = "wevtutil sl " + (f'"{channel}"' if " " in channel else channel) + " /e:true"
    if "/" in channel:
        folder, log = channel.split("/", 1)
        folder = folder.removeprefix("Microsoft-Windows-")
        where = (f"Applications and Services Logs > Microsoft > Windows > {folder}, "
                 f"right-click {log} (the log, not the {folder} folder) and choose Enable Log.")
    else:
        where = f"Windows Logs, right-click {channel} and choose Enable Log."
    lines = ["This log is turned off in Windows. To turn it on:"]
    if channel == "Microsoft-Windows-TaskScheduler/Operational":
        lines.append("• Task Scheduler: select Task Scheduler Library, then click "
                     "Enable All Tasks History in the Actions pane.")
    lines += [f"• Event Viewer, run as administrator: {where}",
              f"• Or in an administrator PowerShell: {cmd}",
              "WinScope starts reading it within a few seconds; no restart needed."]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

_pub_lock = threading.Lock()
_publishers = {}


def _publisher(name):
    with _pub_lock:
        if name not in _publishers:
            h = _w.EvtOpenPublisherMetadata(None, name, None, 0, 0)
            _publishers[name] = h or None
        return _publishers[name]


def render_xml(h):
    used, props = wt.DWORD(0), wt.DWORD(0)
    _w.EvtRender(None, h, EVT_RENDER_EVENT_XML, 0, None, ctypes.byref(used), ctypes.byref(props))
    if ctypes.get_last_error() != ERROR_INSUFFICIENT_BUFFER:
        return None
    buf = ctypes.create_string_buffer(used.value)
    if not _w.EvtRender(None, h, EVT_RENDER_EVENT_XML, used.value, buf,
                        ctypes.byref(used), ctypes.byref(props)):
        return None
    return buf.raw[:used.value].decode("utf-16-le", "replace").rstrip("\x00")


def format_message(provider, h):
    pub = _publisher(provider)
    if not pub:
        return ""
    used = wt.DWORD(0)
    _w.EvtFormatMessage(pub, h, 0, 0, None, EVT_FORMAT_MESSAGE_EVENT, 0, None, ctypes.byref(used))
    if ctypes.get_last_error() != ERROR_INSUFFICIENT_BUFFER or not used.value:
        return ""
    buf = ctypes.create_unicode_buffer(used.value)
    if not _w.EvtFormatMessage(pub, h, 0, 0, None, EVT_FORMAT_MESSAGE_EVENT, used.value, buf,
                               ctypes.byref(used)):
        return ""
    return buf.value.strip()


def parse_time(s):
    """'2026-12-14T20:18:42.1234567Z' -> epoch seconds."""
    if not s:
        return time.time()
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?", s)
    if not m:
        return time.time()
    dt = datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    frac = float("0." + m.group(2)) if m.group(2) else 0.0
    return dt.timestamp() + frac


def parse_event_xml(xml):
    """The fields the classifier needs, from one rendered event."""
    root = ET.fromstring(xml)
    sysn = root.find(NS + "System")
    out = {"provider": "", "id": 0, "level": 4, "channel": "", "t": time.time(),
           "pid": None, "user_sid": None, "data": {}, "data_list": []}
    if sysn is not None:
        p = sysn.find(NS + "Provider")
        if p is not None:
            out["provider"] = p.get("Name") or p.get("EventSourceName") or ""
        e = sysn.find(NS + "EventID")
        if e is not None and (e.text or "").strip().isdigit():
            out["id"] = int(e.text.strip())
        lv = sysn.find(NS + "Level")
        if lv is not None and (lv.text or "").strip().isdigit():
            out["level"] = int(lv.text.strip())
        c = sysn.find(NS + "Channel")
        if c is not None:
            out["channel"] = c.text or ""
        tc = sysn.find(NS + "TimeCreated")
        if tc is not None:
            out["t"] = parse_time(tc.get("SystemTime"))
        ex = sysn.find(NS + "Execution")
        if ex is not None and (ex.get("ProcessID") or "").isdigit():
            out["pid"] = int(ex.get("ProcessID"))
        sec = sysn.find(NS + "Security")
        if sec is not None:
            out["user_sid"] = sec.get("UserID")
    ed = root.find(NS + "EventData")
    if ed is not None:
        for d in ed:
            name, val = d.get("Name"), (d.text or "").strip()
            if name:
                out["data"][name] = val
            out["data_list"].append(val)
    ud = root.find(NS + "UserData")
    if ud is not None:
        for el in ud.iter():
            if len(el) == 0 and (el.text or "").strip():
                tag = el.tag.split("}")[-1]
                out["data"].setdefault(tag, el.text.strip())
                out["data_list"].append(el.text.strip())
    return out


_sid_cache = {}


def sid_name(sid):
    """'S-1-5-18' -> 'NT AUTHORITY\\SYSTEM'; the SID itself if it can't be named."""
    if not sid:
        return ""
    if sid in _sid_cache:
        return _sid_cache[sid]
    name = sid
    try:
        adv = ctypes.WinDLL("advapi32", use_last_error=True)
        psid = ctypes.c_void_p()
        if adv.ConvertStringSidToSidW(ctypes.c_wchar_p(sid), ctypes.byref(psid)):
            n, d = wt.DWORD(256), wt.DWORD(256)
            nb, db = ctypes.create_unicode_buffer(256), ctypes.create_unicode_buffer(256)
            use = wt.DWORD()
            if adv.LookupAccountSidW(None, psid, nb, ctypes.byref(n), db, ctypes.byref(d), ctypes.byref(use)):
                name = f"{db.value}\\{nb.value}" if db.value else nb.value
            ctypes.windll.kernel32.LocalFree(psid)
    except Exception:
        pass
    _sid_cache[sid] = name
    return name


# ---------------------------------------------------------------------------
# Subscription
# ---------------------------------------------------------------------------

class ChannelWatch:
    """One live subscription. `on_event(parsed, message, xml, backfill)`."""

    def __init__(self, spec, on_event, backfill_hours=3.0):
        self.spec = spec
        self.on_event = on_event
        self.backfill_hours = backfill_hours
        self.handle = None
        self.state = "starting"
        self.detail = ""
        self.count = 0
        self.started = None
        self._waiting = False
        self._closed = False
        self._cb = CALLBACK(self._callback) if OK else None

    def start(self):
        if not OK:
            self.state, self.detail = "error", "wevtapi.dll is not available"
            return
        ch = self.spec["channel"]
        enabled = channel_enabled(ch)
        if enabled is False:
            self.state = "off"
            self.detail = enable_hint(ch)
            if not self._waiting:
                self._waiting = True
                threading.Thread(target=self._wait_enabled, daemon=True,
                                 name="wait " + ch).start()
            return
        q = build_query(self.spec, self.backfill_hours)
        flags = EVT_SUBSCRIBE_START_AT_OLDEST if self.backfill_hours > 0 else EVT_SUBSCRIBE_TO_FUTURE
        self.started = time.time()
        h = _w.EvtSubscribe(None, None, None, q, None, None, self._cb, flags)
        if not h:
            err = ctypes.get_last_error()
            if err == ERROR_ACCESS_DENIED:
                self.state = "admin"
                self.detail = "Needs administrator rights. Use Restart as administrator in the tray menu."
            elif err == ERROR_EVT_CHANNEL_NOT_FOUND:
                self.state = "missing"
                self.detail = "This Windows doesn't have this log."
            else:
                self.state = "error"
                self.detail = f"Subscribing failed (Windows error {err})."
            return
        self.handle = h
        self.state = "ok"
        self.detail = ""

    def _wait_enabled(self):
        """A log turned on while WinScope runs is subscribed to then, so the
        hint never has to say "restart WinScope"."""
        try:
            while not self._closed and self.state == "off":
                time.sleep(3)
                if not self._closed and channel_enabled(self.spec["channel"]):
                    self.start()
        finally:
            self._waiting = False

    def _callback(self, action, ctx, h):
        try:
            if action == 0:  # error; h carries the code
                self.detail = f"Windows reported error {h or 0} on this subscription."
                return 0
            xml = render_xml(h)
            if not xml:
                return 0
            parsed = parse_event_xml(xml)
            msg = format_message(parsed["provider"], h) if parsed["provider"] else ""
            self.count += 1
            backfill = parsed["t"] < (self.started or 0) - 2
            self.on_event(parsed, msg, xml, backfill)
        except Exception as exc:  # never let an exception cross into wevtapi
            self.detail = f"Last event failed to read: {exc}"
        return 0

    def stop(self):
        self._closed = True
        if self.handle:
            _w.EvtClose(self.handle)
            self.handle = None
        if self.state == "ok":
            self.state = "stopped"
