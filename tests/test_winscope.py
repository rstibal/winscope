# -*- coding: utf-8 -*-
"""WinScope unit tests. Windows only: run with  python tests\\test_winscope.py"""

import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import xml.dom.minidom

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import winscope  # noqa: E402
import winscope_classify as C  # noqa: E402
import winscope_eventlog as E  # noqa: E402
import winscope_watchers as W  # noqa: E402

SAMPLE = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>
<Provider Name='MsiInstaller'/><EventID Qualifiers='0'>11707</EventID><Level>4</Level>
<TimeCreated SystemTime='2026-12-14T20:18:42.1234567Z'/><Execution ProcessID='5512' ThreadID='1'/>
<Channel>Application</Channel><Security UserID='S-1-5-18'/></System>
<EventData><Data>Product: Example App -- Installation completed successfully.</Data><Data>(NULL)</Data></EventData></Event>"""


class TestParse(unittest.TestCase):
    def test_parse_event_xml(self):
        p = E.parse_event_xml(SAMPLE)
        self.assertEqual(p["provider"], "MsiInstaller")
        self.assertEqual(p["id"], 11707)
        self.assertEqual(p["channel"], "Application")
        self.assertEqual(p["pid"], 5512)
        self.assertAlmostEqual(p["t"] % 60, 42.1234567, places=4)

    def test_queries_are_valid_xml(self):
        for spec in E.CHANNELS:
            for hours in (0, 3):
                xml.dom.minidom.parseString(E.build_query(spec, hours))

    def test_enable_hint_names_the_log(self):
        h = E.enable_hint("Microsoft-Windows-TaskScheduler/Operational")
        self.assertIn("Microsoft > Windows > TaskScheduler", h)
        self.assertIn("right-click Operational (the log, not the TaskScheduler folder)", h)
        self.assertIn("Enable All Tasks History", h)
        self.assertIn("wevtutil sl Microsoft-Windows-TaskScheduler/Operational /e:true", h)
        self.assertNotIn("restart WinScope", h)
        d = E.enable_hint("Microsoft-Windows-Windows Defender/Operational")
        self.assertIn('wevtutil sl "Microsoft-Windows-Windows Defender/Operational" /e:true', d)
        self.assertNotIn("Task Scheduler Library", d)

    def test_sid_name(self):
        self.assertIn("SYSTEM", E.sid_name("S-1-5-18"))
        self.assertEqual(E.sid_name("S-1-9-99"), "S-1-9-99")


class TestClassify(unittest.TestCase):
    def ev(self, provider, eid, data=None, data_list=None, level=4):
        return {"provider": provider, "id": eid, "level": level, "channel": "x",
                "data": data or {}, "data_list": data_list or []}

    def test_msi_install(self):
        c = C.classify(self.ev("MsiInstaller", 11707),
                       "Product: Microsoft Visual Studio Setup WMI Provider -- Installation completed successfully.")
        self.assertEqual(c["kind"], "install")
        self.assertEqual(c["title"], "Installed Microsoft Visual Studio Setup WMI Provider")

    def test_msi_removal(self):
        c = C.classify(self.ev("MsiInstaller", 11724), "Product: Foo (x64) -- Removal completed successfully.")
        self.assertEqual(c["title"], "Removed Foo (x64)")

    def test_service_state(self):
        c = C.classify(self.ev("Service Control Manager", 7036,
                               {"param1": "Windows Installer", "param2": "running"}),
                       "The Windows Installer service entered the running state.")
        self.assertEqual((c["kind"], c["title"]), ("service", "Windows Installer running"))

    def test_unknown_provider_uses_message_and_level(self):
        c = C.classify(self.ev("SomeVendor", 5, level=2), "Something broke.\r\nMore lines.")
        self.assertEqual((c["kind"], c["sev"], c["title"]), ("system", "warn", "Something broke."))

    def test_no_message_names_provider_and_data(self):
        c = C.classify(self.ev("Microsoft-Windows-Configuration-Change-Monitor", 1,
                               data_list=["S-1-5-18", "netsh.exe", "interface show"]), "")
        self.assertEqual(c["title"], "Configuration-Change-Monitor: netsh.exe · interface show")

    def test_invisible_marks_removed(self):
        self.assertEqual(C.clean("‎2026‎-12"), "2026-12")

    def test_folder_hints(self):
        self.assertIn("Windows Installer", C.folder_hint("MSI6d7c6.tmp"))
        self.assertIn("rollback", C.folder_hint("Config.Msi"))
        self.assertEqual(C.folder_hint("Games"), "")


class TestStore(unittest.TestCase):
    def test_since_and_clear(self):
        s = winscope.EventStore(maxlen=5)
        for i in range(8):
            s.add({"kind": "system", "title": str(i)})
        evs, last = s.since(0)
        self.assertEqual([e["title"] for e in evs], ["3", "4", "5", "6", "7"])
        self.assertEqual(last, 8)
        self.assertEqual(s.since(8)[0], [])
        self.assertIsNone(s.get(1))
        g = s.gen
        s.clear()
        self.assertNotEqual(g, s.gen)
        self.assertEqual(s.since(0)[0], [])

    def test_paused_drops(self):
        s = winscope.EventStore()
        s.running = False
        s.add({"kind": "system", "title": "x"})
        self.assertEqual(len(s.events), 0)


class TestRootWatch(unittest.TestCase):
    """The drive-root watcher on a scratch folder: an installer-style folder
    appears, lives a moment and goes, and both ends are reported."""

    def test_folder_created_and_deleted(self):
        root = tempfile.mkdtemp(prefix="winscope-test-") + "\\"
        got = []

        class Owner:
            def out(self, **ev):
                got.append(ev)

        w = W.RootWatch(root, Owner())
        w.start()
        time.sleep(0.5)
        p = os.path.join(root, "MSI6d7c6.tmp")
        os.mkdir(p)
        time.sleep(0.6)
        os.rmdir(p)
        time.sleep(0.6)
        w.cancel()
        shutil.rmtree(root, ignore_errors=True)
        titles = [e["title"] for e in got]
        self.assertTrue(any(t.startswith("Folder created") and "MSI6d7c6.tmp" in t for t in titles), titles)
        self.assertTrue(any(t.startswith("Folder deleted") and "existed" in t for t in titles), titles)
        self.assertIn("Windows Installer", got[0]["fields"]["Note"])


class TestLiveLog(unittest.TestCase):
    def test_application_log_subscribes(self):
        got = []
        cw = E.ChannelWatch({"channel": "Application", "label": "x"},
                            lambda *a: got.append(a), backfill_hours=24)
        cw.start()
        time.sleep(2)
        cw.stop()
        self.assertIn(cw.state, ("stopped", "ok"))
        self.assertTrue(got, "a day of the Application log should hold something")

    def test_log_turned_on_later_is_picked_up(self):
        answers = iter([False])          # off at start, on from then on
        real = E.channel_enabled
        E.channel_enabled = lambda ch: next(answers, True)
        try:
            cw = E.ChannelWatch({"channel": "Application", "label": "x"},
                                lambda *a: None, backfill_hours=0)
            cw.start()
            self.assertEqual(cw.state, "off")
            self.assertIn("Enable Log", cw.detail)
            for _ in range(50):
                if cw.state != "off":
                    break
                time.sleep(0.2)
            self.assertEqual(cw.state, "ok")
            self.assertEqual(cw.detail, "")
            cw.stop()
        finally:
            E.channel_enabled = real


class TestTask(unittest.TestCase):
    def test_task_xml_is_valid_and_elevated(self):
        import winscope_tray as T
        x = T.TASK_XML.format(task="WinScope", user="PC\\me", command=r"C:\WinScope\WinScopeTray.exe",
                              arguments="--tray --quiet", workdir=r"C:\WinScope")
        doc = xml.dom.minidom.parseString(x.replace('encoding="UTF-16"', ""))
        self.assertEqual(doc.getElementsByTagName("RunLevel")[0].firstChild.data, "HighestAvailable")
        self.assertEqual(doc.getElementsByTagName("URI")[0].firstChild.data, "\\WinScope")
        self.assertEqual(doc.getElementsByTagName("ExecutionTimeLimit")[0].firstChild.data, "PT0S")

    def test_task_status_reads_the_task_xml(self):
        import winscope_tray as T
        xml_out = T.TASK_XML.format(task="WinScope", user="S-1-5-18", command=r"C:\Win Scope\WinScopeTray.exe",
                                    arguments="--tray --quiet", workdir=r"C:\Win Scope")
        real = T._run
        T._run = lambda cmd: (0, xml_out)
        T._status_cache["value"] = None
        try:
            s = T.task_status()
        finally:
            T._run = real
            T._status_cache["value"] = None
        self.assertTrue(s["exists"])
        self.assertEqual(s["command"], r"C:\Win Scope\WinScopeTray.exe --tray --quiet")
        self.assertIn("SYSTEM", s["run_as"])       # the SID, named
        self.assertTrue(s["elevated"])

    def test_task_status_when_missing(self):
        import winscope_tray as T
        real = T._run
        T._run = lambda cmd: (1, "ERROR: The system cannot find the file specified.")
        T._status_cache["value"] = None
        try:
            self.assertEqual(T.task_status(), {"supported": True, "exists": False})
        finally:
            T._run = real
            T._status_cache["value"] = None

    def test_install_refuses_without_admin(self):
        import winscope_tray as T
        if T.is_admin():
            self.skipTest("running elevated")
        ok, msg = T.install_task()
        self.assertFalse(ok)
        self.assertIn("administrator", msg)


class TestServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.store = winscope.EventStore()
        cls.store.add({"kind": "install", "title": "Installed X", "fields": {"a": 1}, "xml": "<x/>"})
        winscope.Handler.app = winscope.App(cls.store, [], "tok")
        cls.httpd = winscope.Server(("127.0.0.1", 0), winscope.Handler)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()

    def get(self, path, token="tok", host=None):
        r = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}")
        if token:
            r.add_header("X-WinScope-Token", token)
        if host:
            r.add_header("Host", host)
        with urllib.request.urlopen(r, timeout=5) as resp:
            return resp.status, resp.read()

    def test_state(self):
        code, body = self.get("/api/state?after=0")
        s = json.loads(body)
        self.assertEqual(s["events"][0]["title"], "Installed X")
        self.assertNotIn("xml", s["events"][0])

    def test_sources_carry_start_with_windows(self):
        code, body = self.get("/api/sources")
        a = json.loads(body)["autostart"]
        self.assertTrue(a["supported"])
        self.assertIn("exists", a)
        self.assertIn("winscope", a["cli"].lower())

    def test_event_detail(self):
        code, body = self.get("/api/event?id=1")
        self.assertEqual(json.loads(body)["xml"], "<x/>")

    def test_token_required(self):
        with self.assertRaises(urllib.error.HTTPError) as cm:
            self.get("/api/state", token="nope")
        self.assertEqual(cm.exception.code, 403)

    def test_foreign_host_refused(self):
        with self.assertRaises(urllib.error.HTTPError) as cm:
            self.get("/api/state", host="evil.example")
        self.assertEqual(cm.exception.code, 403)

    def test_page(self):
        code, body = self.get("/?t=tok", token=None)
        self.assertIn(b"WinScope", body)

    def test_second_bind_fails(self):
        with self.assertRaises(OSError):
            winscope.Server(("127.0.0.1", self.port), winscope.Handler)


if __name__ == "__main__":
    unittest.main(verbosity=2)
