# -*- coding: utf-8 -*-
"""
Turns a raw Windows event into a WinScope row: a kind, a severity, a short
"what happened" title and the source to credit it to.

Kinds are the footer chips and the table's pill. Severity is the mark in the
first column: `high` (red) for things worth a look now, `warn` (orange) for
things worth knowing, `note` for the rest. Event log Level 2 (Error) maps to
warn, not high: the System log is full of routine errors (DCOM 10016 alone
is several a day), and a table of red rows reads as noise.
"""

from __future__ import annotations

import re

KINDS = ["install", "update", "process", "service", "startup", "task",
         "device", "power", "security", "crash", "files", "system"]

KIND_LABEL = {
    "install": "Install", "update": "Update", "process": "Process",
    "service": "Service", "startup": "Startup", "task": "Task",
    "device": "Device", "power": "Power", "security": "Security",
    "crash": "Crash", "files": "Files", "system": "System",
}

_INVISIBLE = dict.fromkeys(map(ord, "‎‏‪‫‬‭‮"), None)

LOGON_TYPES = {"2": "at the console", "7": "unlocked", "10": "by Remote Desktop",
               "11": "with cached credentials"}

# (provider, id) -> (kind, severity, title template). Templates use {msg1}
# (the message's first sentence) and EventData names.
RULES = {
    ("MsiInstaller", 11707): ("install", "note", "Installed {product}"),
    ("MsiInstaller", 11708): ("install", "warn", "Install failed: {product}"),
    ("MsiInstaller", 11724): ("install", "note", "Removed {product}"),
    ("MsiInstaller", 11725): ("install", "warn", "Removal failed: {product}"),
    ("MsiInstaller", 11728): ("install", "note", "Reconfigured {product}"),
    ("MsiInstaller", 1035): ("install", "note", "Reconfigured {product}"),
    ("MsiInstaller", 1036): ("install", "note", "Updated {product}"),
    ("Microsoft-Windows-RestartManager", 10000): ("install", "note", "Installer checking for files in use"),
    ("Microsoft-Windows-RestartManager", 10001): ("install", "note", "Installer finished checking files in use"),
    ("Microsoft-Windows-RestartManager", 10010): ("install", "note", "{msg1}"),

    ("Service Control Manager", 7036): ("service", "note", "{svcstate}"),
    ("Service Control Manager", 7045): ("service", "warn", "Service installed: {ServiceName}"),
    ("Service Control Manager", 7040): ("service", "note", "{msg1}"),
    ("Service Control Manager", 7000): ("service", "warn", "{msg1}"),
    ("Service Control Manager", 7009): ("service", "warn", "{msg1}"),
    ("Service Control Manager", 7011): ("service", "warn", "{msg1}"),
    ("Service Control Manager", 7023): ("service", "warn", "{msg1}"),
    ("Service Control Manager", 7031): ("crash", "warn", "{msg1}"),
    ("Service Control Manager", 7034): ("crash", "warn", "{msg1}"),

    ("Application Error", 1000): ("crash", "warn", "{app} crashed"),
    ("Application Hang", 1002): ("crash", "warn", "{app} stopped responding"),
    (".NET Runtime", 1026): ("crash", "warn", ".NET program crashed: {app}"),
    ("Windows Error Reporting", 1001): ("crash", "note", "Problem report: {wer}"),

    ("Microsoft-Windows-Kernel-Power", 41): ("power", "high", "The computer restarted without shutting down cleanly"),
    ("Microsoft-Windows-Kernel-Power", 42): ("power", "note", "Going to sleep"),
    ("Microsoft-Windows-Kernel-Power", 107): ("power", "note", "Woke from sleep"),
    ("Microsoft-Windows-Kernel-Power", 109): ("power", "note", "Shutdown started by the kernel"),
    ("Microsoft-Windows-Power-Troubleshooter", 1): ("power", "note", "Woke from sleep"),
    ("Microsoft-Windows-Kernel-General", 12): ("power", "note", "Windows started"),
    ("Microsoft-Windows-Kernel-General", 13): ("power", "note", "Windows shut down"),
    ("Microsoft-Windows-Kernel-General", 1): ("system", "note", "System time changed"),
    ("EventLog", 6005): ("power", "note", "Event log service started (boot)"),
    ("EventLog", 6006): ("power", "note", "Event log service stopped (shutdown)"),
    ("EventLog", 6008): ("power", "warn", "The previous shutdown was unexpected"),
    ("User32", 1074): ("power", "note", "{proc} asked Windows to {action}"),

    ("Microsoft-Windows-WindowsUpdateClient", 19): ("update", "note", "Update installed: {updateTitle}"),
    ("Microsoft-Windows-WindowsUpdateClient", 20): ("update", "warn", "Update failed: {updateTitle}"),
    ("Microsoft-Windows-WindowsUpdateClient", 25): ("update", "warn", "Windows Update couldn't check for updates"),
    ("Microsoft-Windows-WindowsUpdateClient", 31): ("update", "warn", "Update download failed: {updateTitle}"),
    ("Microsoft-Windows-WindowsUpdateClient", 41): ("update", "note", "Update downloaded"),
    ("Microsoft-Windows-WindowsUpdateClient", 43): ("update", "note", "Installing update: {updateTitle}"),
    ("Microsoft-Windows-WindowsUpdateClient", 44): ("update", "note", "Downloading update: {updateTitle}"),

    ("Microsoft-Windows-Windows Defender", 1116): ("security", "high", "Defender found a threat: {Threat Name}"),
    ("Microsoft-Windows-Windows Defender", 1117): ("security", "high", "Defender acted on a threat: {Threat Name}"),
    ("Microsoft-Windows-Windows Defender", 1006): ("security", "high", "Defender found malware"),
    ("Microsoft-Windows-Windows Defender", 5001): ("security", "high", "Defender real-time protection was turned off"),
    ("Microsoft-Windows-Windows Defender", 5010): ("security", "high", "Defender scanning for spyware was turned off"),
    ("Microsoft-Windows-Windows Defender", 5007): ("security", "warn", "Defender settings changed"),
    ("Microsoft-Windows-Windows Defender", 1000): ("security", "note", "Defender scan started"),
    ("Microsoft-Windows-Windows Defender", 1001): ("security", "note", "Defender scan finished"),
    ("Microsoft-Windows-Windows Defender", 2000): ("update", "note", "Defender definitions updated"),
    ("Microsoft-Windows-Windows Defender", 2010): ("security", "note", "Defender asked the cloud about a file"),

    ("Microsoft-Windows-Kernel-PnP", 400): ("device", "note", "Device set up: {device}"),
    ("Microsoft-Windows-Kernel-PnP", 410): ("device", "note", "Device started: {device}"),
    ("Microsoft-Windows-Kernel-PnP", 420): ("device", "note", "Device removed: {device}"),
    ("Microsoft-Windows-Kernel-PnP", 430): ("device", "warn", "Device needs further installation: {device}"),

    ("Microsoft-Windows-AppXDeployment-Server", 400): ("install", "note", "Store app: {appx}"),
    ("Microsoft-Windows-AppXDeployment-Server", 401): ("install", "warn", "Store app operation failed: {appx}"),
    ("Microsoft-Windows-AppXDeployment-Server", 404): ("install", "warn", "Store app operation failed: {appx}"),

    ("Microsoft-Windows-TaskScheduler", 100): ("task", "note", "Task started: {TaskName}"),
    ("Microsoft-Windows-TaskScheduler", 101): ("task", "warn", "Task failed to start: {TaskName}"),
    ("Microsoft-Windows-TaskScheduler", 103): ("task", "warn", "Task failed to start: {TaskName}"),
    ("Microsoft-Windows-TaskScheduler", 106): ("task", "warn", "Scheduled task created: {TaskName}"),
    ("Microsoft-Windows-TaskScheduler", 111): ("task", "warn", "Task stopped: {TaskName}"),
    ("Microsoft-Windows-TaskScheduler", 140): ("task", "note", "Scheduled task changed: {TaskName}"),
    ("Microsoft-Windows-TaskScheduler", 141): ("task", "warn", "Scheduled task deleted: {TaskName}"),
    ("Microsoft-Windows-TaskScheduler", 201): ("task", "note", "Task finished: {TaskName}"),
    ("Microsoft-Windows-TaskScheduler", 203): ("task", "warn", "Task action failed: {TaskName}"),

    ("Microsoft-Windows-Security-Auditing", 4624): ("security", "note", "{TargetUserName} signed in {logon}"),
    ("Microsoft-Windows-Security-Auditing", 4625): ("security", "warn", "Failed sign-in for {TargetUserName}"),
    ("Microsoft-Windows-Security-Auditing", 4720): ("security", "high", "User account created: {TargetUserName}"),
    ("Microsoft-Windows-Security-Auditing", 4722): ("security", "warn", "User account enabled: {TargetUserName}"),
    ("Microsoft-Windows-Security-Auditing", 4725): ("security", "warn", "User account disabled: {TargetUserName}"),
    ("Microsoft-Windows-Security-Auditing", 4726): ("security", "warn", "User account deleted: {TargetUserName}"),
    ("Microsoft-Windows-Security-Auditing", 4732): ("security", "high", "{MemberName} added to group {TargetUserName}"),
    ("Microsoft-Windows-Security-Auditing", 4740): ("security", "warn", "Account locked out: {TargetUserName}"),
    ("Microsoft-Eventlog", 1102): ("security", "high", "The Security log was cleared"),
    ("Microsoft-Windows-Security-Auditing", 4697): ("service", "warn", "Service installed: {ServiceName}"),
    ("Microsoft-Windows-Security-Auditing", 4698): ("task", "warn", "Scheduled task created: {TaskName}"),
    ("Microsoft-Windows-Security-Auditing", 4699): ("task", "warn", "Scheduled task deleted: {TaskName}"),
    ("Microsoft-Windows-Security-Auditing", 4702): ("task", "note", "Scheduled task changed: {TaskName}"),
}

# Provider -> kind, for events with no rule of their own.
PROVIDER_KIND = {
    "MsiInstaller": "install", "Microsoft-Windows-RestartManager": "install",
    "Microsoft-Windows-AppXDeployment-Server": "install",
    "Service Control Manager": "service",
    "Application Error": "crash", "Application Hang": "crash", "Windows Error Reporting": "crash",
    "Microsoft-Windows-Kernel-Power": "power", "Microsoft-Windows-Kernel-Boot": "power",
    "Microsoft-Windows-Power-Troubleshooter": "power", "Microsoft-Windows-Kernel-General": "power",
    "EventLog": "power", "User32": "power",
    "Microsoft-Windows-WindowsUpdateClient": "update", "Microsoft-Windows-Servicing": "update",
    "Microsoft-Windows-Windows Defender": "security", "Microsoft-Windows-Security-Auditing": "security",
    "Microsoft-Windows-Kernel-PnP": "device", "Microsoft-Windows-UserPnp": "device",
    "Microsoft-Windows-DriverFrameworks-UserMode": "device",
    "Microsoft-Windows-TaskScheduler": "task",
}

# Short names for the Source column, so "Microsoft-Windows-" doesn't eat it.
def short_provider(p):
    p = p or ""
    for pre in ("Microsoft-Windows-", "Microsoft-"):
        if p.startswith(pre):
            return p[len(pre):]
    return p


def clean(s):
    return (s or "").translate(_INVISIBLE).replace("\r", "").strip()


def first_sentence(msg, limit=160):
    msg = clean(msg)
    if not msg:
        return ""
    line = msg.split("\n", 1)[0].strip()
    m = re.match(r"(.+?[.!?])(\s|$)", line)
    s = m.group(1) if m and len(m.group(1)) > 12 else line
    return s if len(s) <= limit else s[:limit - 1] + "…"


def _fields(ev, msg):
    """Everything a title template may ask for."""
    d = dict(ev.get("data") or {})
    lst = ev.get("data_list") or []
    m = clean(msg)
    f = {k: v for k, v in d.items()}
    f["msg1"] = first_sentence(m)
    pm = re.search(r"Product:\s*(.+?)\s+--", m)
    f["product"] = pm.group(1) if pm else (lst[0] if lst else "a program")
    # Service Control Manager 7036: param1 = name, param2 = state.
    if ev.get("provider") == "Service Control Manager" and ev.get("id") == 7036:
        name = d.get("param1") or (lst[0] if lst else "A service")
        state = (d.get("param2") or (lst[1] if len(lst) > 1 else "")).strip()
        f["svcstate"] = f"{name} {state}".strip() if state else f["msg1"]
    f["ServiceName"] = d.get("ServiceName") or (lst[0] if lst else "")
    # Application Error / Hang: first data is the program's file name.
    f["app"] = d.get("AppName") or d.get("Application") or (lst[0] if lst else "A program")
    if ev.get("provider") == "Windows Error Reporting":
        f["wer"] = (lst[2] if len(lst) > 2 and lst[2] else (lst[0] if lst else "")) or "report"
        f["wer"] = re.sub(r"\s+", " ", f["wer"])
    if ev.get("provider") == "User32":
        f["proc"] = (lst[0] if lst else "A program").split("\\")[-1].split(" (")[0]
        act = (d.get("param5") or (lst[4] if len(lst) > 4 else "")).lower()
        f["action"] = act or "restart or shut down"
    f["updateTitle"] = d.get("updateTitle") or (lst[0] if lst else "")
    dev = d.get("DeviceInstanceId") or (lst[0] if lst else "")
    f["device"] = dev
    am = re.search(r"Package (\S+)", m)
    op = re.search(r"Deployment (\w+?)(?:Operation)? operation", m)
    f["appx"] = ((op.group(1) + " ") if op else "") + (am.group(1).split("_")[0] if am else "package")
    tn = d.get("TaskName") or ""
    f["TaskName"] = tn
    f["logon"] = LOGON_TYPES.get(d.get("LogonType", ""), "")
    f.setdefault("TargetUserName", "")
    f.setdefault("MemberName", d.get("MemberName") or d.get("MemberSid") or "")
    f.setdefault("Threat Name", "")
    return f


class _Safe(dict):
    def __missing__(self, k):
        return ""


def classify(ev, msg):
    """-> dict(kind, sev, title, src, detail) for one parsed event-log event."""
    prov = ev.get("provider", "")
    eid = ev.get("id", 0)
    lvl = ev.get("level", 4)
    f = _fields(ev, msg)
    rule = RULES.get((prov, eid))
    if rule:
        kind, sev, tpl = rule
        title = tpl.format_map(_Safe(f)).strip()
        title = re.sub(r"[:\s]+$", "", title) or f["msg1"]
    else:
        kind = PROVIDER_KIND.get(prov, "system")
        sev = "high" if lvl == 1 else ("warn" if lvl in (2, 3) else "note")
        title = f["msg1"]
    if not title:
        # No message text registered: name the provider and show its data.
        lst = [x for x in ev.get("data_list") or [] if x and not x.startswith("S-1-")]
        if lst:
            title = short_provider(prov) + ": " + first_sentence(" · ".join(lst[:3]), 140)
    if not title:
        title = f["msg1"] or f"{short_provider(prov)} event {eid}"
    detail = clean(msg)
    if not detail:
        lst = [x for x in ev.get("data_list") or [] if x]
        detail = " · ".join(lst[:8])
    return {"kind": kind, "sev": sev, "title": title,
            "src": short_provider(prov) or ev.get("channel", ""), "detail": detail}


# ---------------------------------------------------------------------------
# Names worth explaining when they turn up in a drive's root
# ---------------------------------------------------------------------------

FOLDER_HINTS = [
    (re.compile(r"^MSI[0-9A-Fa-f]{1,8}\.tmp$"),
     "Windows Installer scratch folder: made while something installs, updates "
     "or repairs, and removed when it finishes."),
    (re.compile(r"^Config\.Msi$", re.I),
     "Windows Installer rollback folder: holds what's needed to undo an install "
     "in progress."),
    (re.compile(r"^\$RECYCLE\.BIN$", re.I), "The Recycle Bin for this drive."),
    (re.compile(r"^System Volume Information$", re.I),
     "Windows' own folder for restore points, indexing and volume data."),
    (re.compile(r"^\$WinREAgent$", re.I), "Windows Recovery Environment update staging."),
    (re.compile(r"^\$Windows\.~(BT|WS)$", re.I), "Windows feature-update staging."),
    (re.compile(r"^[0-9a-f]{16,32}$", re.I),
     "A random hex name in a drive root is typical of an installer or updater's "
     "temporary extraction folder (Visual C++ redistributables and .NET do this)."),
    (re.compile(r"^(pagefile|swapfile|hiberfil)\.sys$", re.I), "Windows memory and hibernation file."),
]


def folder_hint(name):
    for rx, text in FOLDER_HINTS:
        if rx.search(name):
            return text
    return ""
