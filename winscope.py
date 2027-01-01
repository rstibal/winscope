# -*- coding: utf-8 -*-
"""
WinScope - a live view of what Windows is doing.

Installs and removals, updates, programs starting and exiting, services,
things set to start with Windows, scheduled tasks, devices and drives,
sleep and power, crashes, Defender and sign-ins, camera and microphone use,
firewall and network changes, new programs and downloads: read from the Event Log as
it is written, plus a few watchers for what the Event Log doesn't say. Shown
in a browser dashboard on 127.0.0.1, with a tray icon.

    WinScope.exe                       dashboard in the browser, console open
    WinScopeTray.exe                   the same in the tray, no console
    WinScope.exe --backfill 6          start with the last 6 hours (default 3)
    WinScope.exe --port 8478           change the dashboard port
    WinScope.exe --demo                made-up events, for trying the page

Sibling of NetScope: same look, same conventions.
"""

from __future__ import annotations

import argparse
import bisect
import collections
import ctypes
import json
import os
import random
import secrets
import socket
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

VERSION = "0.6.0"
DEFAULT_PORT = 8478   # NetScope is 8477
MAX_EVENTS = 20000


# ---------------------------------------------------------------------------
# Store
# ---------------------------------------------------------------------------

class EventStore:
    """Every event, in arrival order by id. The page asks for everything after
    the last id it has; ids only grow, so a backfilled event (old time, new id)
    is never skipped. The page places rows by time itself."""

    def __init__(self, maxlen=MAX_EVENTS):
        self.lock = threading.Lock()
        self.events = collections.deque(maxlen=maxlen)
        self.by_id = {}
        self.next_id = 1
        self.counts = collections.Counter()
        self.sev_counts = collections.Counter()
        self.minutes = collections.Counter()   # epoch minute -> live events
        self.running = True
        self.gen = secrets.token_hex(4)       # changes on Clear

    def add(self, ev):
        if not self.running:
            return
        with self.lock:
            ev["id"] = self.next_id
            self.next_id += 1
            ev.setdefault("t", time.time())
            ev.setdefault("sev", "note")
            ev.setdefault("src", "")
            ev.setdefault("detail", "")
            if len(self.events) == self.events.maxlen:
                old = self.events[0]
                self.by_id.pop(old["id"], None)
            self.events.append(ev)
            self.by_id[ev["id"]] = ev
            self.counts[ev["kind"]] += 1
            self.sev_counts[ev["sev"]] += 1
            self.minutes[int(ev["t"] // 60)] += 1

    def since(self, after, limit=3000):
        with self.lock:
            if not self.events or self.events[-1]["id"] <= after:
                return [], self.next_id - 1
            ids = [e["id"] for e in self.events]
            i = bisect.bisect_right(ids, after)
            out = [_public(e) for e in list(self.events)[i:i + limit]]
            return out, out[-1]["id"] if out else after

    def get(self, eid):
        with self.lock:
            return self.by_id.get(eid)

    def clear(self):
        with self.lock:
            self.events.clear()
            self.by_id.clear()
            self.counts.clear()
            self.sev_counts.clear()
            self.minutes.clear()
            self.gen = secrets.token_hex(4)

    def per_minute(self, n=60):
        now = int(time.time() // 60)
        with self.lock:
            return [self.minutes.get(m, 0) for m in range(now - n + 1, now + 1)]

    def recent_rate(self):
        """Events in the last 60 seconds."""
        cut = time.time() - 60
        with self.lock:
            n = 0
            for e in reversed(self.events):
                if e["t"] < cut and not e.get("backfill"):
                    break
                if e["t"] >= cut:
                    n += 1
            return n


def _public(e):
    """What the table needs; fields and raw XML are fetched per row."""
    return {k: e[k] for k in ("id", "t", "kind", "sev", "title", "src", "detail", "backfill", "origin")
            if k in e}


# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------

def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


class App:
    def __init__(self, store, sources, token, demo=False, backfill=3.0):
        self.store = store
        self.sources = sources
        self.token = token
        self.demo = demo
        self.backfill = backfill
        self.admin = is_admin()
        self.started = time.time()

    def state(self, after):
        evs, last = self.store.since(after)
        s = self.store
        return {
            "version": VERSION, "demo": self.demo, "admin": self.admin,
            "running": s.running, "gen": s.gen, "events": evs, "last": last,
            "total": len(s.events), "counts": dict(s.counts), "sev": dict(s.sev_counts),
            "rate": s.recent_rate(), "per_minute": s.per_minute(60),
            "backfill": self.backfill,
        }

    def sources_info(self):
        out = []
        for w in self.sources:
            out.append({"label": w.label if hasattr(w, "label") and w.label else w.spec["label"],
                        "what": getattr(w, "key", None) or w.spec["channel"],
                        "state": w.state, "detail": w.detail, "count": w.count})
        return out

    def toggle(self):
        self.store.running = not self.store.running
        return self.store.running

    def status(self):
        return {"running": self.store.running, "total": len(self.store.events),
                "rate": self.store.recent_rate(),
                "high": self.store.sev_counts.get("high", 0)}


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------

class Server(ThreadingHTTPServer):
    """Binds with SO_EXCLUSIVEADDRUSE, as NetScope does: with the default
    SO_REUSEADDR a second copy binds the same port silently and serves a page
    whose token the first copy rejects."""
    daemon_threads = True
    allow_reuse_address = False

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


class Handler(BaseHTTPRequestHandler):
    app: App = None
    server_version = "WinScope"

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype=None):
        if isinstance(body, (dict, list)):
            data = json.dumps(body).encode()
            ctype = "application/json"
        else:
            data = body.encode() if isinstance(body, str) else body
            ctype = ctype or "text/html; charset=utf-8"
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(data)

    def _authed(self, q):
        given = self.headers.get("X-WinScope-Token") or (q.get("t") or [""])[0]
        return secrets.compare_digest(given, self.app.token)

    def _host_ok(self):
        # Refuse DNS rebinding: only our own address may name us.
        host = (self.headers.get("Host") or "").split(":")[0]
        return host in ("127.0.0.1", "localhost")

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if not self._host_ok():
            return self._send(403, {"error": "bad host"})
        if u.path == "/":
            if not self._authed(q):
                return self._send(403, "<h1>403</h1><p>This link's access token is out of date. "
                                       "Open WinScope from its tray icon or the address it printed: "
                                       "a fresh token is made each run.</p>")
            from winscope_ui import PAGE_HTML
            return self._send(200, PAGE_HTML)
        if not self._authed(q):
            return self._send(403, {"error": "bad token"})
        if u.path == "/api/state":
            after = int((q.get("after") or ["0"])[0] or 0)
            return self._send(200, self.app.state(after))
        if u.path == "/api/event":
            e = self.app.store.get(int((q.get("id") or ["0"])[0] or 0))
            if not e:
                return self._send(404, {"error": "gone"})
            return self._send(200, {k: v for k, v in e.items()})
        if u.path == "/api/sources":
            import winscope_tray as T
            auto = {**T.task_status(), "cli": T.cli_command()}
            return self._send(200, {"sources": self.app.sources_info(), "admin": self.app.admin,
                                    "autostart": auto})
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if not self._host_ok() or not self._authed(q):
            return self._send(403, {"error": "bad token"})
        if u.path == "/api/toggle":
            return self._send(200, {"running": self.app.toggle()})
        if u.path == "/api/clear":
            self.app.store.clear()
            return self._send(200, {"ok": True})
        return self._send(404, {"error": "not found"})


# ---------------------------------------------------------------------------
# Wiring
# ---------------------------------------------------------------------------

def start_sources(store, backfill):
    import winscope_eventlog as EL
    from winscope_classify import classify
    from winscope_files import FilesWatcher
    from winscope_watchers import (DriveWatcher, PrivacyWatcher, ProcessWatcher, ProgramsWatcher,
                                   SettingsWatcher, StartupWatcher)

    def on_event(parsed, msg, xml, backfill_flag):
        c = classify(parsed, msg)
        if not c:
            return
        fields = {"Log": parsed["channel"], "Provider": parsed["provider"],
                  "Event ID": parsed["id"], "Level": parsed["level"],
                  "Process id": parsed["pid"], "User": EL.sid_name(parsed["user_sid"])}
        for k, v in (parsed["data"] or {}).items():
            if v and len(fields) < 40:
                fields[k] = v
        store.add({**c, "t": parsed["t"], "backfill": backfill_flag,
                   "origin": f"{parsed['channel']} · {parsed['id']}",
                   "fields": fields, "xml": xml})

    sources = []
    for w in (ProcessWatcher(store.add), ProgramsWatcher(store.add),
              StartupWatcher(store.add), DriveWatcher(store.add), FilesWatcher(store.add),
              PrivacyWatcher(store.add), SettingsWatcher(store.add)):
        w.start()
        sources.append(w)
    for spec in EL.CHANNELS:
        cw = EL.ChannelWatch(spec, on_event, backfill_hours=backfill)
        cw.start()
        sources.append(cw)
    return sources


class DemoSource:
    label = "Demo events"
    key = "demo"

    def __init__(self, store):
        self.store, self.state, self.detail, self.count = store, "ok", "Made-up events.", 0

    def start(self):
        threading.Thread(target=self._run, daemon=True).start()

    def stop(self):
        self.state = "stopped"

    SAMPLES = [
        ("install", "note", "Installed Microsoft Visual Studio Setup Test MSI", "MsiInstaller"),
        ("install", "note", "Removed Microsoft.NET.Sdk.Android.Manifest-11.0.100 (x64)", "MsiInstaller"),
        ("files", "note", "Folder created D:\\MSI6d7c6.tmp", "D: root"),
        ("files", "note", "Folder deleted D:\\MSI6d7c6.tmp  (existed 4.2 s)", "D: root"),
        ("process", "note", "Started msiexec.exe  ←  services.exe", "msiexec.exe"),
        ("process", "note", "Exited setup.exe  (41 s)", "setup.exe"),
        ("service", "note", "Windows Installer running", "Service Control Manager"),
        ("service", "warn", "Service installed: ExampleUpdaterSvc", "Service Control Manager"),
        ("update", "note", "Defender definitions updated", "Windows Defender"),
        ("device", "note", "Drive E: connected (BACKUP)", "Drives"),
        ("startup", "warn", "Set to start with Windows: ExampleHelper", "Run"),
        ("crash", "warn", "ExampleApp.exe crashed", "Application Error"),
        ("power", "note", "Woke from sleep", "Power-Troubleshooter"),
        ("security", "warn", "Failed sign-in for rob", "Security-Auditing"),
        ("security", "warn", "Firewall rule added: ExampleApp  (allow in)", "Firewall"),
        ("privacy", "warn", "ExampleMeet.exe started using the microphone", "ExampleMeet.exe"),
        ("privacy", "note", "ExampleMeet.exe stopped using the microphone  (12 min 4 s)", "ExampleMeet.exe"),
        ("network", "note", "Wi-Fi joined ExampleNet", "Wi-Fi"),
        ("network", "warn", "Hosts file changed: 1 added", "Hosts file"),
        ("files", "note", "New in Downloads: ExampleSetup.exe", "Downloads"),
        ("files", "note", "214 program files created in C:\\Program Files\\Example", "Program files"),
    ]

    def _run(self):
        while self.state == "ok":
            k, s, title, src = random.choice(self.SAMPLES)
            self.count += 1
            self.store.add({"kind": k, "sev": s, "title": title, "src": src,
                            "detail": "Demo event.", "origin": "demo",
                            "fields": {"Demo": "yes"}})
            time.sleep(random.uniform(0.2, 1.8))


def relaunch_as_admin():
    """Start an elevated copy with the same arguments, then the caller quits."""
    if getattr(sys, "frozen", False):
        exe, params = sys.executable, " ".join(f'"{a}"' for a in sys.argv[1:])
    else:
        exe = sys.executable
        params = " ".join(f'"{a}"' for a in [os.path.abspath(sys.argv[0])] + sys.argv[1:])
    r = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
    return r > 32


def main(argv=None):
    ap = argparse.ArgumentParser(prog="WinScope", description="A live view of what Windows is doing.")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"dashboard port (default {DEFAULT_PORT})")
    ap.add_argument("--backfill", type=float, default=3.0,
                    help="hours of Event Log history to show at start (default 3, 0 for none)")
    ap.add_argument("--tray", action="store_true", help="run in the system tray")
    ap.add_argument("--quiet", action="store_true", help="don't open the browser at start")
    ap.add_argument("--demo", action="store_true", help="made-up events, nothing read from Windows")
    ap.add_argument("--install-task", action="store_true",
                    help="start WinScope as administrator at sign-in (needs an elevated prompt), then exit")
    ap.add_argument("--remove-task", action="store_true", help="stop starting WinScope at sign-in, then exit")
    ap.add_argument("--version", action="version", version=f"WinScope {VERSION}")
    frozen_tray = getattr(sys, "frozen", False) and os.path.basename(sys.executable).lower().startswith("winscopetray")
    args = ap.parse_args(argv)
    if frozen_tray:
        args.tray = True
    if args.install_task or args.remove_task:
        import winscope_tray as T
        ok, msg = T.install_task() if args.install_task else T.remove_task()
        text = (("WinScope will start as administrator when you sign in:\n" + msg) if args.install_task
                else "WinScope will no longer start when you sign in.") if ok else msg
        print(text, flush=True)
        # Started elevated from a shortcut or UAC, the console is ours and
        # closes the moment we return: say it in a box too.
        # --quiet: run by the tray's Start with Windows, which says nothing
        # on success and shows its own box on failure.
        if (T.owns_console() or args.tray) and not args.quiet:
            T.message_box("WinScope", text, error=not ok)
        return 0 if ok else 1

    store = EventStore()
    token = secrets.token_urlsafe(18)
    if args.demo:
        sources = [DemoSource(store)]
        sources[0].start()
    else:
        sources = start_sources(store, args.backfill)
    app = App(store, sources, token, demo=args.demo, backfill=args.backfill)
    Handler.app = app

    try:
        httpd = Server(("127.0.0.1", args.port), Handler)
    except OSError:
        msg = (f"Port {args.port} is already in use - WinScope is probably already running "
               f"(look for its tray icon). To run a second copy, pass a different --port.")
        if args.tray:
            import winscope_tray
            winscope_tray.fatal_message("WinScope", msg)
        print(msg, file=sys.stderr)
        return 2
    url = f"http://127.0.0.1:{args.port}/?t={token}"
    threading.Thread(target=httpd.serve_forever, daemon=True, name="http").start()

    print(f"WinScope {VERSION}  ·  {url}", flush=True)
    if not app.admin and not args.demo:
        print("Not running as administrator: the Security log (sign-ins, accounts) is unavailable.",
              flush=True)
    if not args.quiet:
        webbrowser.open(url)

    def quit_all():
        for s in sources:
            try:
                s.stop()
            except Exception:
                pass
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    if args.tray:
        import winscope_tray as T
        T.hide_console()
        tray = T.Tray(url, on_quit=quit_all, on_toggle=app.toggle, status_fn=app.status,
                      on_elevate=(None if app.admin else relaunch_as_admin),
                      autostart=not args.demo)
        if tray.run():
            return 0
        print(f"Tray unavailable ({T.TRAY_ERROR}); running in this console. Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        quit_all()
    return 0


if __name__ == "__main__":
    sys.exit(main())
