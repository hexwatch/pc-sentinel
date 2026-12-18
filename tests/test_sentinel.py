"""Unit tests. Run from projects/pc-sentinel:  python -m unittest discover -s tests"""
from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pc_sentinel import checks, config, explain, notify, runner, scam  # noqa: E402
from pc_sentinel.models import EVENT, Finding, Severity  # noqa: E402
from pc_sentinel.state import State  # noqa: E402

GB = 1024 ** 3
T0 = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)


def cfg(**kw) -> config.Config:
    c = config.Config()
    for k, v in kw.items():
        setattr(c, k, v)
    return c


class ConfigTests(unittest.TestCase):
    def test_empty_and_missing_file_give_defaults(self):
        self.assertEqual(config.load(None).interval_seconds, 120)
        self.assertEqual(config.load(Path("does-not-exist.toml")).sustain_cycles, 3)

    def test_template_loads_and_relative_paths_follow_the_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "sentinel.toml"
            p.write_text(config.TEMPLATE.format(topic="pc-sentinel-abc"), encoding="utf-8")
            c = config.load(p)
            self.assertTrue(c.ntfy.enabled)
            self.assertEqual(c.ntfy.topic, "pc-sentinel-abc")
            self.assertEqual(c.ntfy.min_severity, Severity.WARNING)
            self.assertEqual(c.state_path, Path(d) / "sentinel-state.json")

    def test_file_saved_with_bom_still_loads(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "s.toml"
            p.write_bytes(b"\xef\xbb\xbf[ntfy]\nenabled = false\n")
            self.assertFalse(config.load(p).ntfy.enabled)

    def test_unknown_and_wrong_type_settings_are_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "s.toml"
            p.write_text("intervall_seconds = 5\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                config.load(p)
            p.write_text("[ntfy]\nenabled = \"yes\"\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                config.load(p)

    def test_topics_are_random_and_url_safe(self):
        a, b = config.new_topic(), config.new_topic()
        self.assertNotEqual(a, b)
        self.assertRegex(a, r"^pc-sentinel-[a-z0-9]+$")


class CheckLogicTests(unittest.TestCase):
    def test_disk_thresholds(self):
        c = cfg()
        self.assertIsNone(checks.evaluate_disk("C:\\", 500 * GB, 100 * GB, c))
        self.assertEqual(checks.evaluate_disk("C:\\", 500 * GB, 40 * GB, c).severity, Severity.WARNING)
        self.assertEqual(checks.evaluate_disk("C:\\", 500 * GB, 15 * GB, c).severity, Severity.CRITICAL)
        # small drive: 3 GB free is 30% but still below the absolute minimum
        f = checks.evaluate_disk("E:\\", 10 * GB, 3 * GB, c)
        self.assertEqual(f.severity, Severity.CRITICAL)
        self.assertEqual(f.key, "disk:E:")

    def test_memory_and_cpu(self):
        c = cfg()
        self.assertIsNone(checks.evaluate_memory(70, 4 * GB, c))
        self.assertEqual(checks.evaluate_memory(92, 1 * GB, c).severity, Severity.WARNING)
        self.assertEqual(checks.evaluate_memory(98, GB // 4, c).severity, Severity.CRITICAL)
        self.assertTrue(checks.evaluate_memory(92, GB, c).sustain)
        self.assertIsNone(checks.evaluate_cpu(50, c))
        self.assertTrue(checks.evaluate_cpu(99, c).sustain)

    def test_hung_windows_grouped_per_app(self):
        fs = checks.evaluate_hung([
            {"pid": 1, "title": "Book1 - Excel", "exe": "EXCEL.EXE"},
            {"pid": 1, "title": "Book2 - Excel", "exe": "EXCEL.EXE"},
            {"pid": 7, "title": "", "exe": "game.exe"}])
        self.assertEqual(sorted(f.key for f in fs), ["hung:excel.exe", "hung:game.exe"])
        self.assertTrue(all(f.sustain for f in fs))

    def test_security_center_state_decoding(self):
        self.assertEqual(checks.decode_product_state(0x061100), (True, True))     # on, up to date
        self.assertEqual(checks.decode_product_state(0x060100), (False, True))    # off
        self.assertEqual(checks.decode_product_state(0x061110), (True, False))    # on, outdated
        off = checks.evaluate_security_center([{"displayName": "Defender", "productState": 0x060100}])
        self.assertEqual(off[0].severity, Severity.CRITICAL)
        self.assertEqual(checks.evaluate_security_center([])[0].key, "av:none")
        self.assertEqual(checks.evaluate_security_center(
            [{"displayName": "X", "productState": 0x061100}]), [])

    def test_defender_detections_and_realtime(self):
        status = {"service": True, "antivirus": True, "realtime": False, "signature_age": 12,
                  "detections": [
                      {"id": "a", "threat": "Trojan:Win32/Test", "time": "2026-12-18T11:00:00Z",
                       "action_ok": False, "resources": ["file:_C:\\Users\\x\\Downloads\\bad.exe"]},
                      {"id": "b", "threat": "Old:Thing", "time": "2026-12-01T00:00:00Z", "action_ok": True}]}
        fs = checks.evaluate_defender(status, cfg(), since=T0 - timedelta(hours=2))
        keys = {f.key: f for f in fs}
        self.assertEqual(keys["defender:realtime"].severity, Severity.CRITICAL)
        self.assertIn("defender:signatures", keys)
        det = keys["defender:detection:trojan:win32/test"]
        self.assertEqual(det.severity, Severity.CRITICAL)
        self.assertEqual(det.kind, EVENT)
        self.assertIn("bad.exe", det.detail)
        self.assertNotIn("defender:detection:old:thing", keys)   # older than the last scan
        # the same threat found repeatedly is one finding with a count
        rep = {"service": True, "antivirus": True, "realtime": True, "signature_age": 0, "detections": [
            {"id": str(i), "threat": "Hosts:Hijack", "time": f"2026-12-1{i}T00:00:00Z", "action_ok": True,
             "resources": ["file:_C:\\Windows\\System32\\drivers\\etc\\hosts"]} for i in range(4)]}
        fs = checks.evaluate_defender(rep, cfg(), since=None)
        self.assertEqual(len(fs), 1)
        self.assertIn("4 times", fs[0].detail)
        self.assertEqual(fs[0].severity, Severity.WARNING)
        # Defender switched off because another antivirus is in charge: no Defender findings
        self.assertEqual(checks.evaluate_defender({"service": True, "antivirus": False}, cfg(), None), [])

    def test_events_are_grouped_and_ranked(self):
        evs = [{"log": "System", "provider": "Microsoft-Windows-Kernel-Power", "id": 41,
                "time": "2026-12-18T03:12:00Z", "subject": "0"}]
        evs += [{"log": "Application", "provider": "Application Error", "id": 1000,
                 "time": f"2026-12-18T0{i}:00:00Z", "subject": "chrome.exe"} for i in range(3)]
        evs += [{"log": "Application", "provider": "Application Error", "id": 1000,
                 "time": "2026-12-18T05:00:00Z", "subject": "notepad.exe"}]
        evs += [{"log": "System", "provider": "Something Else", "id": 1, "time": "2026-12-18T05:00:00Z"}]
        fs = {f.key: f for f in checks.evaluate_events(evs)}
        self.assertEqual(fs["event:Microsoft-Windows-Kernel-Power:41:"].severity, Severity.CRITICAL)
        self.assertEqual(fs["event:Application Error:1000:chrome.exe"].severity, Severity.WARNING)
        self.assertIn("3 times", fs["event:Application Error:1000:chrome.exe"].detail)
        self.assertEqual(fs["event:Application Error:1000:notepad.exe"].severity, Severity.INFO)
        self.assertEqual(len(fs), 3)

    def test_uptime_and_reboot(self):
        fs = checks.evaluate_uptime(30 * 86400, True, cfg())
        self.assertEqual({f.key for f in fs}, {"reboot:pending", "uptime"})
        self.assertEqual(checks.evaluate_uptime(3600, False, cfg()), [])


def F(key, sev=Severity.WARNING, sustain=False, kind="condition", check="x"):
    return Finding(key=key, check=check, severity=sev, title=key, sustain=sustain, kind=kind)


class StateTests(unittest.TestCase):
    def decide(self, st, fs, now, **kw):
        kw.setdefault("sustain_cycles", 3)
        kw.setdefault("cooldown_minutes", 60)
        return st.decide(fs, now=now, **kw)

    def test_sustained_condition_needs_repeats(self):
        st = State(None)
        f = F("cpu", sustain=True)
        self.assertEqual(self.decide(st, [f], T0).alerts, [])
        self.assertEqual(self.decide(st, [f], T0 + timedelta(minutes=2)).alerts, [])
        self.assertEqual([a.key for a in self.decide(st, [f], T0 + timedelta(minutes=4)).alerts], ["cpu"])

    def test_a_gap_resets_the_streak(self):
        st = State(None)
        f = F("cpu", sustain=True)
        self.decide(st, [f], T0)
        self.decide(st, [f], T0)
        self.decide(st, [], T0)
        self.assertEqual(self.decide(st, [f], T0).alerts, [])

    def test_cooldown_and_escalation(self):
        st = State(None)
        self.assertEqual(len(self.decide(st, [F("disk:C:")], T0).alerts), 1)
        self.assertEqual(self.decide(st, [F("disk:C:")], T0 + timedelta(minutes=30)).alerts, [])
        worse = self.decide(st, [F("disk:C:", Severity.CRITICAL)], T0 + timedelta(minutes=31))
        self.assertEqual(len(worse.alerts), 1)
        self.assertEqual(len(self.decide(st, [F("disk:C:", Severity.CRITICAL)], T0 + timedelta(hours=2)).alerts), 1)

    def test_resolved_notice_once_but_not_when_the_check_failed(self):
        st = State(None)
        self.decide(st, [F("disk:C:", check="disk")], T0)
        d = self.decide(st, [], T0 + timedelta(minutes=5), failed_checks={"disk"})
        self.assertEqual(d.resolved, [])
        d = self.decide(st, [], T0 + timedelta(minutes=10))
        self.assertEqual([r["key"] for r in d.resolved], ["disk:C:"])
        self.assertEqual(self.decide(st, [], T0 + timedelta(minutes=15)).resolved, [])

    def test_info_items_clear_silently(self):
        st = State(None)
        self.decide(st, [F("reboot:pending", Severity.INFO)], T0)
        self.assertEqual(self.decide(st, [], T0 + timedelta(minutes=5)).resolved, [])

    def test_events_never_resolve(self):
        st = State(None)
        self.decide(st, [F("event:x", kind=EVENT)], T0)
        self.assertEqual(self.decide(st, [], T0 + timedelta(minutes=5)).resolved, [])

    def test_state_survives_a_restart(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "state.json"
            st = State(p)
            st.last_event_scan = T0
            self.decide(st, [F("disk:C:")], T0)
            st.save()
            again = State(p)
            self.assertEqual(again.last_event_scan, T0)
            self.assertEqual(self.decide(again, [F("disk:C:")], T0 + timedelta(minutes=1)).alerts, [])

    def test_corrupt_state_file_is_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "state.json"
            p.write_text("{not json", encoding="utf-8")
            self.assertEqual(State(p).alerted, {})


class NotifyTests(unittest.TestCase):
    def setUp(self):
        self.calls = []

    def post(self, url, body, headers):
        self.calls.append((url, body, headers))
        return 200

    def test_message_text(self):
        crit = Finding("defender:realtime", "antivirus", Severity.CRITICAL, "Defender is OFF",
                       detail="d", advice="turn it on")
        m = notify.build_message([crit, F("disk:C:")], [], "It looks bad.", host="PC1")
        self.assertEqual(m.title, "PC1: 2 problems found")
        self.assertEqual(m.severity, Severity.CRITICAL)
        self.assertTrue(m.body.startswith("[CRITICAL] Defender is OFF"))
        self.assertIn("What to do: turn it on", m.body)
        self.assertIn("In plain words: It looks bad.", m.body)
        cleared = notify.build_message([], [{"key": "k", "title": "Drive C: is almost full"}], host="PC1")
        self.assertEqual(cleared.title, "PC1: problem cleared")
        self.assertIsNone(notify.build_message([], []))

    def test_ntfy_request(self):
        c = cfg()
        c.ntfy.enabled, c.ntfy.topic = True, "pc-sentinel-t"
        n = notify.NtfyNotifier(c, self.post)
        n.send(notify.Message("PC1: \u0627\u062d\u062a\u0645\u0627\u0644 \u0627\u062d\u062a\u064a\u0627\u0644", "body \u2713", Severity.CRITICAL, ["warning"]))
        url, body, headers = self.calls[0]
        self.assertEqual(url, "https://ntfy.sh/")
        sent = json.loads(body.decode("utf-8"))
        self.assertEqual(sent["topic"], "pc-sentinel-t")
        self.assertEqual(sent["priority"], 5)
        self.assertEqual(sent["title"], "PC1: \u0627\u062d\u062a\u0645\u0627\u0644 \u0627\u062d\u062a\u064a\u0627\u0644")   # Arabic survives (JSON, not a header)
        self.assertEqual(sent["message"], "body \u2713")
        self.assertNotIn("Authorization", headers)

    def test_ntfy_without_topic_is_a_setup_problem(self):
        c = cfg()
        c.ntfy.enabled = True
        ready, problems = notify.build_notifiers(c, self.post)
        self.assertEqual([n.name for n in ready], ["desktop"])
        self.assertIn("ntfy.topic", problems[0])

    def test_telegram_needs_token_from_environment(self):
        c = cfg()
        c.desktop.enabled = False
        c.telegram.enabled, c.telegram.chat_id = True, "123"
        c.telegram.token_env = "PC_SENTINEL_TEST_TOKEN_UNSET"
        ready, problems = notify.build_notifiers(c, self.post)
        self.assertEqual(ready, [])
        self.assertIn("PC_SENTINEL_TEST_TOKEN_UNSET", problems[0])

    def test_telegram_request(self):
        import os
        os.environ["PC_SENTINEL_TEST_TOKEN"] = "42:abc"
        try:
            c = cfg()
            c.telegram.enabled, c.telegram.chat_id, c.telegram.token_env = True, "123", "PC_SENTINEL_TEST_TOKEN"
            notify.TelegramNotifier(c, self.post).send(notify.Message("t", "b", Severity.WARNING, []))
        finally:
            del os.environ["PC_SENTINEL_TEST_TOKEN"]
        url, body, _ = self.calls[0]
        self.assertEqual(url, "https://api.telegram.org/bot42:abc/sendMessage")
        self.assertEqual(json.loads(body)["chat_id"], "123")

    def test_severity_filter(self):
        c = cfg()
        c.ntfy.topic, c.ntfy.min_severity = "t", Severity.CRITICAL
        n = notify.NtfyNotifier(c, self.post)
        warn = notify.Message("t", "b", Severity.WARNING, [])
        self.assertFalse(n.wants(warn, has_alerts=True))
        self.assertTrue(n.wants(notify.Message("t", "b", Severity.CRITICAL, []), has_alerts=True))


class FakeModel(BaseHTTPRequestHandler):
    reply = "The disk is nearly full. <think>hidden</think>Free some space."
    seen: list = []

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        FakeModel.seen.append(body)
        out = json.dumps({"choices": [{"message": {"content": FakeModel.reply}}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *a):
        pass


class ExplainTests(unittest.TestCase):
    def test_local_model_explanation(self):
        srv = HTTPServer(("127.0.0.1", 0), FakeModel)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            c = cfg()
            c.ai.enabled = True
            c.ai.endpoint = f"http://127.0.0.1:{srv.server_port}/v1/chat/completions"
            text = explain.explain([F("disk:C:")], c)
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual(text, "The disk is nearly full. Free some space.")
        sent = FakeModel.seen[-1]
        self.assertIn("disk:C:", sent["messages"][1]["content"])
        # reasoning models must be told not to think, or they return no answer
        self.assertIs(sent["chat_template_kwargs"]["enable_thinking"], False)
        self.assertIs(sent["think"], False)

    def test_most_urgent_fact_goes_first(self):
        text = explain.facts([F("cpu", Severity.WARNING), F("defender:realtime", Severity.CRITICAL)])
        self.assertTrue(text.startswith("- [critical] defender:realtime"))

    def test_model_down_means_no_explanation_not_an_error(self):
        c = cfg()
        c.ai.enabled, c.ai.timeout_seconds = True, 2
        c.ai.endpoint = "http://127.0.0.1:9/v1/chat/completions"
        self.assertEqual(explain.explain([F("x")], c), "")

    def test_disabled_does_nothing(self):
        self.assertEqual(explain.explain([F("x")], cfg()), "")


class Recorder(notify.Notifier):
    name = "rec"

    def __init__(self, fail=False):
        self.sent, self.fail = [], fail

    def send(self, msg):
        if self.fail:
            raise RuntimeError("offline")
        self.sent.append(msg)


def win(exe, title, pid=10):
    return {"pid": pid, "exe": exe, "title": title, "hung": False}


class ScamTests(unittest.TestCase):
    def ev(self, procs=(), wins=(), **kw):
        kw.setdefault("trusted", [])
        kw.setdefault("extra_keywords", [])
        return scam.evaluate(list(procs), list(wins), 1, **kw)

    def test_nothing_open_is_quiet(self):
        self.assertEqual(self.ev(wins=[win("chrome.exe", "Al Rajhi Bank - Online Banking")]), [])

    def test_remote_tool_window_is_a_warning(self):
        fs = self.ev(wins=[win("AnyDesk.exe", "AnyDesk"), win("notepad.exe", "notes")])
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0].severity, Severity.WARNING)
        self.assertEqual(fs[0].key, "scam:remote:anydesk")
        self.assertFalse(fs[0].sustain)

    def test_tray_only_tool_is_ignored_but_session_only_process_counts(self):
        # AnyDesk sitting in the tray: process, no window -> not "in use"
        self.assertEqual(self.ev(procs=[{"pid": 1, "exe": "AnyDesk.exe", "session": 1}]), [])
        # Quick Assist only runs during a session
        fs = self.ev(procs=[{"pid": 2, "exe": "QuickAssist.exe", "session": 1}])
        self.assertEqual(fs[0].key, "scam:remote:quick assist")
        # ...but not in another user's session or as a service
        self.assertEqual(self.ev(procs=[{"pid": 2, "exe": "QuickAssist.exe", "session": 0}]), [])

    def test_remote_plus_bank_is_critical_with_popup(self):
        fs = self.ev(wins=[win("TeamViewer.exe", "TeamViewer"),
                           win("msedge.exe", "Online Banking | Wells Fargo - Microsoft Edge")], language="en")
        self.assertEqual(len(fs), 1)
        f = fs[0]
        self.assertEqual((f.key, f.severity), ("scam:remote+money", Severity.CRITICAL))
        self.assertTrue(f.data["popup"])
        self.assertIn("Wells Fargo", f.detail)
        self.assertIn("hang up", f.advice)

    def test_bank_word_outside_a_browser_does_not_count(self):
        fs = self.ev(wins=[win("AnyDesk.exe", "AnyDesk"), win("WINWORD.EXE", "Bank statement.docx - Word")])
        self.assertEqual(fs[0].severity, Severity.WARNING)

    def test_keywords_whole_words_for_latin_anywhere_for_arabic(self):
        pat = scam._keyword_regex(scam.MONEY_KEYWORDS)
        self.assertTrue(pat.search("PayPal: Send money"))
        self.assertTrue(pat.search("مصرف الراجحي"))
        self.assertTrue(pat.search("البنك الأهلي السعودي"))       # بنك inside البنك
        self.assertFalse(pat.search("Snowboarding tips - YouTube"))  # "ing" is not a word here
        self.assertFalse(pat.search("Bankruptcy of Rome - Wikipedia"))
        self.assertFalse(pat.search("Weather in Riyadh"))

    def test_trusted_tools_are_ignored(self):
        self.assertEqual(self.ev(wins=[win("TeamViewer.exe", "TeamViewer")], trusted=["teamviewer"]), [])

    def test_extra_keywords(self):
        fs = self.ev(wins=[win("rustdesk.exe", "RustDesk"), win("firefox.exe", "MyCreditCo login")],
                     extra_keywords=["MyCreditCo"])
        self.assertEqual(fs[0].severity, Severity.CRITICAL)

    def test_arabic_and_bilingual_text(self):
        fs = self.ev(wins=[win("AnyDesk.exe", "AnyDesk"), win("chrome.exe", "مصرف الراجحي")], language="both")
        self.assertIn("Possible scam", fs[0].title.splitlines()[0])
        self.assertIn("احتمال احتيال", fs[0].title)
        title, body = scam.popup_text(fs[0], "both")
        self.assertIn("STOP", title)
        self.assertIn("توقف", title)
        self.assertIn("AnyDesk", body)
        self.assertIn("اتصل ببنكك", body)

    def test_popup_runs_in_a_thread(self):
        shown = []
        f = self.ev(wins=[win("AnyDesk.exe", "x"), win("chrome.exe", "PayPal")])[0]
        scam.show_popup(f, "en", box=lambda t, b: shown.append(t)).join(2)
        self.assertEqual(shown, ["STOP - possible scam"])

    def test_config_section(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "s.toml"
            p.write_text('[scam]\ntrusted_tools = ["AnyDesk"]\nlanguage = "ar"\n', encoding="utf-8")
            c = config.load(p)
            self.assertEqual(c.scam.trusted_tools, ["AnyDesk"])
            p.write_text('[scam]\nlanguage = "fr"\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                config.load(p)


class RunnerTests(unittest.TestCase):
    def test_scam_popup_and_alert_in_one_cycle(self):
        def fake_scam(ctx):
            return scam.evaluate([], [win("AnyDesk.exe", "AnyDesk"), win("chrome.exe", "PayPal")], 1,
                                 trusted=[], extra_keywords=[], language="en")
        popups, rec = [], Recorder()
        r = runner.cycle(cfg(), State(None), [rec], registry={"scam": fake_scam},
                         explainer=lambda a, c: "", popup=lambda f, lang: popups.append(f.key), now=T0)
        self.assertEqual(popups, ["scam:remote+money"])
        self.assertEqual(r.popups, 1)
        self.assertEqual(rec.sent[0].severity, Severity.CRITICAL)

    def test_fast_cycle_does_not_clear_slow_problems(self):
        st, rec = State(None), Recorder()
        reg = {"disk": lambda ctx: [checks.evaluate_disk("C:\\", 500 * GB, 10 * GB, ctx.cfg)],
               "scam": lambda ctx: []}
        runner.cycle(cfg(), st, [rec], registry=reg, explainer=lambda a, c: "", now=T0)
        r = runner.cycle(cfg(), st, [rec], registry=reg, only={"scam"}, explainer=lambda a, c: "",
                         now=T0 + timedelta(seconds=15))
        self.assertEqual(r.ran, {"scam"})
        self.assertEqual(r.resolved, [])                 # disk wasn't checked, so it isn't "cleared"
        self.assertIn("disk:C:", st.alerted)

    def test_loop_runs_fast_checks_between_full_ones(self):
        c = cfg(interval_seconds=60, fast_interval_seconds=15)
        t = [0.0]
        calls = []
        orig = runner.cycle

        def fake_cycle(cfg_, state, notifiers, only=None, **kw):
            calls.append("full" if only is None else "fast")
            return runner.CycleResult()

        runner.cycle = fake_cycle
        try:
            runner.loop(c, State(None), [], stop=lambda: len(calls) >= 9,
                        clock=lambda: t[0], sleep=lambda s: t.__setitem__(0, t[0] + s))
        finally:
            runner.cycle = orig
        self.assertEqual(calls, ["full", "fast", "fast", "fast", "full", "fast", "fast", "fast", "full"])


    def test_cycle_end_to_end(self):
        def disk(ctx):
            return [checks.evaluate_disk("C:\\", 500 * GB, 10 * GB, ctx.cfg)]

        def broken(ctx):
            raise OSError("access denied")

        rec, bad = Recorder(), Recorder(fail=True)
        st = State(None)
        r = runner.cycle(cfg(), st, [rec, bad], registry={"disk": disk, "events": broken},
                         explainer=lambda a, c: "", now=T0)
        self.assertEqual([a.key for a in r.alerts], ["disk:C:"])
        self.assertEqual(r.sent_to, ["rec"])
        self.assertEqual(r.send_errors, ["rec: offline"])
        self.assertEqual(r.errors[0].check, "events")
        self.assertIsNone(st.last_event_scan)   # events failed, so rescan that window next time
        r2 = runner.cycle(cfg(), st, [rec], registry={"disk": disk, "events": lambda ctx: []},
                          explainer=lambda a, c: "", now=T0)
        self.assertEqual(r2.alerts, [])          # cooldown
        self.assertEqual(st.last_event_scan, T0)

    def test_disabled_checks_are_skipped(self):
        called = []
        c = cfg(disabled_checks=["cpu"])
        runner.run_checks(c, None, T0, {"cpu": lambda ctx: called.append(1) or []})
        self.assertEqual(called, [])


if __name__ == "__main__":
    unittest.main()
