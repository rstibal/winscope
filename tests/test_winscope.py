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
import winscope_files as F  # noqa: E402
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


class TestFirewallAndNetwork(unittest.TestCase):
    def one(self, prov, eid, **data):
        return C.classify({"provider": prov, "id": eid, "level": 4, "data": data,
                           "data_list": list(data.values())}, "First line.\nmore")

    def test_rules(self):
        r = self.one(C.FIREWALL, 2097, RuleName="Foo", Direction="1", Action="3")
        self.assertEqual((r["kind"], r["sev"], r["src"]), ("security", "warn", "Firewall"))
        self.assertEqual(r["title"], "Firewall rule added: Foo  (allow in)")
        r = self.one(C.FIREWALL, 2097, RuleName="Foo", Direction="1", Action="2")
        self.assertEqual(r["sev"], "note")
        r = self.one(C.FIREWALL, 2052, RuleName="Foo", RuleId="{x}")
        self.assertEqual(r["title"], "Firewall rule deleted: Foo")

    def test_firewall_off_is_red(self):
        r = self.one(C.FIREWALL, 2082, SettingType="1", SettingValue="00000000", Profiles="4")
        self.assertEqual((r["sev"], r["title"]), ("high", "Firewall turned off for public networks"))
        r = self.one(C.FIREWALL, 2082, SettingType="1", SettingValue="01000000", Profiles="4")
        self.assertEqual((r["sev"], r["title"]), ("note", "Firewall turned on for public networks"))
        r = self.one(C.FIREWALL, 2082, SettingType="5", SettingValue="00000000", Profiles="4")
        self.assertEqual((r["sev"], r["title"]), ("warn", "First line."))

    def test_boot_housekeeping_is_not_an_alarm(self):
        self.assertIsNone(self.one(C.FIREWALL, 2059, **{"Store Type": "12"}))
        self.assertEqual(self.one(C.FIREWALL, 2059, **{"Store Type": "2"})["sev"], "high")
        self.assertIsNone(self.one(C.FIREWALL, 2083, SettingType="2", SettingValue="04000000"))

    def test_network(self):
        p = "Microsoft-Windows-NetworkProfile"
        self.assertEqual(self.one(p, 10000, Name="Home")["title"], "Connected to Home")
        self.assertIsNone(self.one(p, 10000, Name="Identifying..."))

    def test_every_kind_is_on_the_page(self):
        import winscope_ui as U
        for k in C.KINDS:
            self.assertIn(f"'{k}'", U.PAGE_HTML)
            self.assertIn(f".pr.{k}{{", U.PAGE_HTML)


class TestPrivacy(unittest.TestCase):
    def setUp(self):
        self.got = []
        self.w = W.PrivacyWatcher(self.got.append)
        self.w.told = {}

    def test_microphone_start_and_stop(self):
        k = ("microphone", "C:#Apps#Meet.exe")
        self.w.compare({k: (100.0, 110.0)}, {k: (200.0, 0.0)})
        self.w.compare({k: (200.0, 0.0)}, {k: (200.0, 265.0)})
        self.assertEqual([e["title"] for e in self.got],
                         ["Meet.exe started using the microphone", "Meet.exe stopped using the microphone  (1 min 5 s)"])
        self.assertEqual([e["sev"] for e in self.got], ["warn", "note"])
        self.assertEqual(self.got[0]["fields"]["Path"], r"C:\Apps\Meet.exe")

    def test_use_between_two_looks_is_one_row(self):
        k = ("webcam", "Microsoft.WindowsCamera_8wekyb3d8bbwe")
        self.w.compare({}, {k: (200.0, 201.5)})
        self.assertEqual([e["title"] for e in self.got], ["Microsoft.WindowsCamera used the camera  (1.5 s)"])

    def test_location_is_not_repeated(self):
        k = ("location", "C:#a#b.exe")
        self.w.compare({}, {k: (1000.0, 1000.0)})
        self.w.compare({k: (1000.0, 1000.0)}, {k: (1100.0, 1100.0)})
        self.assertEqual(len(self.got), 1)
        self.w.compare({k: (1100.0, 1100.0)}, {k: (1700.0, 1700.0)})
        self.assertEqual(len(self.got), 2)


class TestSettings(unittest.TestCase):
    def test_hosts_file(self):
        d = tempfile.mkdtemp()
        try:
            p = os.path.join(d, "hosts")
            self.assertEqual(W.read_hosts(p), [])
            with open(p, "w") as fh:
                fh.write("# comment\n\n127.0.0.1   a.test  # why\n")
            self.assertEqual(W.read_hosts(p), ["127.0.0.1 a.test"])
        finally:
            shutil.rmtree(d)

    def test_changes(self):
        got = []
        w = W.SettingsWatcher(got.append)
        w.hosts = "hosts"
        off = {"Proxy": "", "Setup script": ""}
        w.compare((["1.1.1.1 a"], off, {}),
                  (["1.1.1.1 a", "2.2.2.2 b"], {"Proxy": "p:8080", "Setup script": ""}, {("IPv4", "{x}"): "9.9.9.9"}))
        self.assertEqual([e["title"] for e in got], ["Hosts file changed: 1 added", "Proxy set to p:8080",
                                                     "DNS servers on {x} set to 9.9.9.9"])
        w.compare((["a"], off, {}), (["a"], off, {}))
        self.assertEqual(len(got), 3)


class TestFiles(unittest.TestCase):
    WHERE = {"c:\\users\\me\\downloads\\": "download", "c:\\program files\\": "folder",
             "c:\\windows\\system32\\drivers\\": "driver"}

    def sort(self, path, is_dir=False):
        return F.sort_path(path, self.WHERE, lambda: is_dir)

    def test_what_is_kept(self):
        self.assertEqual(self.sort(r"C:\Users\me\Downloads\a.pdf"), "download")
        self.assertEqual(self.sort(r"C:\Program Files\Foo", True), "folder")
        self.assertEqual(self.sort(r"C:\Program Files\Foo\foo.exe"), "program")
        self.assertEqual(self.sort(r"C:\Windows\System32\drivers\x.sys"), "driver")
        self.assertEqual(self.sort(r"D:\tools\run.PS1"), "program")

    def test_what_is_left_out(self):
        for p in (r"C:\Users\me\Downloads\a.zip.crdownload", r"C:\Users\me\AppData\Local\x\Cache\a.dll",
                  r"C:\Windows\WinSxS\a\b.dll", r"D:\notes\a.txt", r"D:\setup.exe",
                  r"C:\Users\me\AppData\Local\Temp\_MEI123\a.exe", r"C:\Users\me\AppData\Local\Temp\x\a.dll",
                  r"C:\Program Files\Foo\sub\notes"):
            self.assertIsNone(self.sort(p, True), p)

    def test_bucket(self):
        self.assertEqual(F.bucket(r"C:\Program Files\Foo\bin\x\a.dll"), r"C:\Program Files\Foo")
        self.assertEqual(F.bucket(r"C:\Users\me\AppData\Local\Programs\Foo\a.exe"),
                         r"C:\Users\me\AppData\Local\Programs\Foo")

    def test_live_burst_is_one_row(self):
        got = []
        d = os.path.realpath(tempfile.mkdtemp())
        w = F.FilesWatcher(got.append, roots=[d])
        w.QUIET = 0.6
        w.start()
        try:
            for _ in range(50):
                if w.trees:
                    break
                time.sleep(0.1)
            time.sleep(0.3)
            os.mkdir(os.path.join(d, "app"))
            for i in range(20):
                open(os.path.join(d, "app", f"p{i}.exe"), "w").close()
                open(os.path.join(d, "app", f"p{i}.txt"), "w").close()
            time.sleep(2.5)
            self.assertEqual(len(got), 1, got)
            self.assertEqual(got[0]["fields"]["Count"], 20)
            self.assertIn("20 program files created in", got[0]["title"])
            part = os.path.join(d, "app", "setup.tmp")
            open(part, "w").close()
            os.rename(part, os.path.join(d, "app", "setup.exe"))
            time.sleep(2.5)
            self.assertEqual(got[1]["title"], "New program file setup.exe")
            self.assertEqual(got[1]["fields"]["Renamed from"], "setup.tmp")
        finally:
            w.stop()
            time.sleep(0.8)
            shutil.rmtree(d, ignore_errors=True)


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


class TestTrayMenu(unittest.TestCase):
    """0.6.0: the menu matches NetScope's, and Start with Windows elevates
    only itself when WinScope isn't elevated."""

    def _labels(self, **kw):
        import types
        from unittest import mock
        import winscope_tray as T

        class Item:
            def __init__(self, text, action=None, default=False, checked=None):
                self.text, self.checked = text, checked

            def label(self):
                return self.text(None) if callable(self.text) else self.text

        class Menu:
            SEPARATOR = Item("---")

            def __init__(self, *items):
                self.items = items

        class Icon:
            def __init__(self, name, icon, title, menu):
                self.menu = menu

            def run(self):
                pass

        fake = types.SimpleNamespace(MenuItem=Item, Menu=Menu, Icon=Icon)
        tr = T.Tray("http://x", on_quit=lambda: None, **kw)
        with mock.patch.object(T, "pystray", fake, create=True), \
                mock.patch.object(T, "TRAY_OK", True), mock.patch.object(T.threading, "Thread"):
            tr.run()
        return [i.label() for i in tr.icon.menu.items]

    def test_menu_matches_netscope(self):
        self.assertEqual(self._labels(), ["Open dashboard", "Pause watching", "Start with Windows",
                                          "Show console", "---", "Quit"])
        got = self._labels(on_elevate=lambda: True)
        self.assertEqual(got[2:4], ["Start with Windows", "Restart as administrator"])
        self.assertNotIn("Start with Windows", self._labels(autostart=False))

    def _toggle(self, elevated, exists, run=(True, 0)):
        from unittest import mock
        import winscope_tray as T
        calls = []
        with mock.patch.object(T, "task_exists", return_value=exists), \
                mock.patch.object(T, "install_task", side_effect=lambda: calls.append("install") or (True, "x")), \
                mock.patch.object(T, "remove_task", side_effect=lambda: calls.append("remove") or (True, "")), \
                mock.patch.object(T, "run_elevated", side_effect=lambda a: calls.append(a) or run):
            return T.toggle_start_with_windows(elevated), calls

    def test_switch(self):
        r, c = self._toggle(True, False)
        self.assertEqual((r[0], c), (True, ["install"]))
        r, c = self._toggle(False, False)
        self.assertEqual((r[0], c), (True, [["--install-task", "--quiet"]]))
        r, c = self._toggle(False, True)
        self.assertEqual(c, [["--remove-task", "--quiet"]])
        r, c = self._toggle(False, False, run=(False, None))      # UAC declined
        self.assertEqual(r, (True, ""))
        r, c = self._toggle(False, False, run=(True, 1))
        self.assertFalse(r[0])
        self.assertIn("logon task", r[1])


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
