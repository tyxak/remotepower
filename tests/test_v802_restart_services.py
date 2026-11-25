#!/usr/bin/env python3
"""8.0.2 (D-B): the services that still run code an update replaced, and the agent's own service during an upgrade.

A package update replaces a library or an interpreter file, and a running service keeps the old copy until it is restarted. Where `needrestart` is installed, the Linux agent asks it
(`needrestart -b`: nothing is restarted, one NEEDRESTART-SVC line per service) about once an hour, in a thread of its own, and sends the names with the system information. The
server cleans them (`service_restarts.clean`), leaves them out of the hosts list and shows a "Services to restart" row on the Checks page.

The upgrade the server starts on an apt host runs inside the agent's own service. needrestart restarts the services it lists at the end of an apt run (on Ubuntu 24.04 by itself,
also with nobody there), the agent's service is one of them after an update of Python or OpenSSL, and a restart of it ends the run that is still going. For the length of an upgrade
the command writes the file Ubuntu documents for leaving a unit out of the restarts (`override_rc`) and removes it when the run ends.

The agent's functions run here on the text a real needrestart prints; the upgrade command runs under `sh` with stand-ins for the tools and a directory in place of
/etc/needrestart/conf.d; the payload goes through the real heartbeat handler. The planted faults are in `<scratchpad>/spec_db.py`.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

_TMP = []


def _tmp(prefix):
    d = tempfile.mkdtemp(prefix=prefix)
    _TMP.append(d)
    return d


_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
_CGI = _ROOT / "server" / "cgi-bin"
for _p in (str(_CGI), str(_HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)
os.environ.setdefault("RP_DATA_DIR", _tmp("rp-restartsvc-"))

import checks  # noqa: E402
import rag_index  # noqa: E402
import service_restarts as SR  # noqa: E402
import win_host_support as S  # noqa: E402

import api  # noqa: E402

agent = S.load_agent("rp_restart_agent", _ROOT / "client" / "remotepower-agent.py")


def setUpModule():
    import api_guard

    api_guard.save(__name__)


def tearDownModule():
    import api_guard

    api_guard.restore(__name__)
    for d in _TMP:
        if os.environ.get("RP_DATA_DIR") != d:
            shutil.rmtree(d, ignore_errors=True)


# What needrestart 3.6 prints in batch mode on a host with an old kernel and three services (README.batch.md of the package, with the lines of its example).
BATCH = "\n".join(
    [
        "NEEDRESTART-VER: 3.6",
        "NEEDRESTART-KCUR: 6.8.0-45-generic",
        "NEEDRESTART-KEXP: 6.8.0-48-generic",
        "NEEDRESTART-KSTA: 3",
        "NEEDRESTART-UCSTA: 1",
        "NEEDRESTART-SVC: ssh.service",
        "NEEDRESTART-SVC: cron.service",
        "NEEDRESTART-SVC: user@1000.service",
        "NEEDRESTART-SESS: alice @ session #3",
        "NEEDRESTART-CONT: LXC web1",
    ]
)


# ── the module ──────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestTheServerCleansIt(unittest.TestCase):
    def test_names_are_kept_sorted_each_once_and_the_count_is_a_whole_number(self):
        got = SR.clean({"services": ["ssh.service", "cron.service", "ssh.service"], "count": 3})
        self.assertEqual(got, {"services": ["cron.service", "ssh.service"], "count": 3})

    def test_the_count_is_never_smaller_than_the_names_kept(self):
        self.assertEqual(SR.clean({"services": ["a.service", "b.service"], "count": 1})["count"], 2)
        self.assertEqual(SR.clean({"services": ["a.service", "b.service"]})["count"], 2)

    def test_the_count_is_a_whole_number_or_nothing(self):
        for bad in (True, False, 1.5, "3", None, -4, SR.MAX_COUNT + 1, [3], {"n": 3}):
            self.assertEqual(SR.clean({"services": ["a.service"], "count": bad})["count"], 1, bad)
            self.assertEqual(SR.clean({"services": [], "count": bad})["count"], 0, "a number that is not one says nothing, whatever the names are")
            self.assertEqual(SR.count({"services": [], "count": bad}), 0, bad)
        self.assertEqual(SR.clean({"services": ["a.service"], "count": SR.MAX_COUNT})["count"], SR.MAX_COUNT)
        self.assertEqual(SR.clean({"services": [], "count": 0}), {"services": [], "count": 0})

    def test_a_report_that_is_not_a_report(self):
        for raw in (None, 5, "x", [], {}, {"services": "x"}, {"services": None}, {"count": 3}, {"services": {"a": 1}}):
            self.assertIsNone(SR.clean(raw), raw)

    def test_a_name_has_to_look_like_a_unit_name(self):
        good = ["ssh.service", "user@1000.service", "systemd-logind.service", "php8.3-fpm.service", "dev-sda1.device", "foo\\x2dbar.service", "a:b.service", "A_B.service"]
        bad = ["", " ", "has space.service", "a;b", "a|b", "a&b", "a`b`", "$(x)", "<img src=x>", "a/b", "a\nb", "a\x00b", "é.service", "²", "a" * 129, "x" * 500, None, 5, ["a"], {"a": 1}]
        got = SR.clean({"services": good + bad})
        self.assertEqual(got["services"], sorted(good))
        self.assertEqual(SR.clean({"services": ["a" * 128]})["services"], ["a" * 128])

    def test_at_most_a_hundred_names_and_the_count_says_how_many_there_were(self):
        got = SR.clean({"services": ["svc%03d.service" % n for n in range(250)], "count": 250})
        self.assertEqual((len(got["services"]), got["count"]), (100, 250))
        self.assertEqual(got["services"][0], "svc000.service")

    def test_the_row_for_the_checks_page(self):
        self.assertIsNone(SR.row({}))
        self.assertIsNone(SR.row(None))
        for junk in ("x", 5, [1], {"services": "x"}, {"services": None}):
            self.assertIsNone(SR.row({"restart_services": junk}), junk)
        self.assertEqual(SR.row({"restart_services": {"services": [], "count": 0}}), ("ok", "none"))
        self.assertEqual(SR.row({"restart_services": SR.clean({"services": ["ssh.service"], "count": 1})}), ("warning", "1 service run code an update replaced: ssh.service"))
        two = SR.row({"restart_services": SR.clean({"services": ["b.service", "a.service"], "count": 2})})
        self.assertEqual(two, ("warning", "2 services run code an update replaced: a.service, b.service"))

    def test_the_row_names_five_and_counts_the_rest(self):
        names = ["svc%d.service" % n for n in range(8)]
        status, text = SR.row({"restart_services": SR.clean({"services": names, "count": 8})})
        self.assertEqual(status, "warning")
        self.assertEqual(text, "8 services run code an update replaced: svc0.service, svc1.service, svc2.service, svc3.service, svc4.service and 3 more")
        cut = SR.row({"restart_services": SR.clean({"services": ["svc%03d.service" % n for n in range(120)], "count": 120})})
        self.assertTrue(cut[1].startswith("120 services run code an update replaced: svc000.service"), cut)
        self.assertTrue(cut[1].endswith("and 115 more"), cut)

    def test_a_stored_shape_that_is_wrong_does_not_stop_the_row(self):
        self.assertEqual(SR.row({"restart_services": {"services": [None, 5, "a.service"], "count": "x"}}), ("warning", "1 service run code an update replaced: a.service"))
        self.assertEqual(SR.row({"restart_services": {"services": [], "count": 7}}), ("warning", "7 services run code an update replaced"))


# ── the agent ───────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestTheAgentReadsNeedrestart(unittest.TestCase):
    def test_a_batch_answer(self):
        self.assertEqual(agent.parse_needrestart(BATCH), {"services": ["cron.service", "ssh.service", "user@1000.service"], "count": 3})

    def test_an_answer_with_no_service_is_an_answer(self):
        quiet = "NEEDRESTART-VER: 3.6\nNEEDRESTART-KSTA: 1\n"
        self.assertEqual(agent.parse_needrestart(quiet), {"services": [], "count": 0})

    def test_text_that_is_not_the_output_of_needrestart_is_no_answer(self):
        for text in ("", "needrestart: you must be root\n", "Usage: needrestart [-vn] [-c <cfg>]", "SVC: ssh.service", " NEEDRESTART-SVC: ssh.service", None, 5, b"NEEDRESTART-VER: 3", ["x"]):
            self.assertIsNone(agent.parse_needrestart(text), text)

    def test_a_line_must_be_a_service_line_and_a_unit_name(self):
        text = "\n".join(
            [
                "NEEDRESTART-VER: 3.6",
                "NEEDRESTART-SVC: good.service",
                "NEEDRESTART-SVC:   spaced.service  ",
                "NEEDRESTART-SVC:",
                "NEEDRESTART-SVC: has space.service",
                "NEEDRESTART-SVC: a;rm -rf.service",
                "NEEDRESTART-SVC: <b>.service",
                "NEEDRESTART-SVCX: other.service",
                "NEEDRESTART-SESS: user.service",
                "NEEDRESTART-SVC: " + "a" * 129,
                "XNEEDRESTART-SVC: late.service",
            ]
        )
        self.assertEqual(agent.parse_needrestart(text)["services"], ["good.service", "spaced.service"])

    def test_duplicates_and_the_cut(self):
        text = "NEEDRESTART-VER: 3.6\n" + "\n".join("NEEDRESTART-SVC: svc%03d.service" % (n % 130) for n in range(300))
        got = agent.parse_needrestart(text)
        self.assertEqual((len(got["services"]), got["count"]), (agent.MAX_RESTART_SERVICES, 130))

    def test_an_answer_that_is_far_too_long_is_no_answer(self):
        self.assertIsNone(agent.parse_needrestart("NEEDRESTART-VER: 3\n" + "x" * (agent.MAX_NEEDRESTART_OUTPUT + 1)))
        self.assertIsNotNone(agent.parse_needrestart("NEEDRESTART-VER: 3\n" + "x" * 1000))

    def test_a_carriage_return_does_not_hide_a_service(self):
        self.assertEqual(agent.parse_needrestart("NEEDRESTART-VER: 3.6\r\nNEEDRESTART-SVC: a.service\r\n")["services"], ["a.service"])


class _Fake:
    """`subprocess.run` for the one command: records how it was called."""

    def __init__(self, stdout=BATCH, returncode=0, raises=None):
        self.stdout, self.returncode, self.raises, self.calls = stdout, returncode, raises, []

    def __call__(self, argv, **kw):
        self.calls.append((argv, kw))
        if self.raises:
            raise self.raises
        return subprocess.CompletedProcess(argv, self.returncode, self.stdout, "")


class TestTheAgentCollects(unittest.TestCase):
    def setUp(self):
        self.bindir = Path(_tmp("rp-restartsvc-bin-"))
        self.tool = self.bindir / "needrestart"
        self.tool.write_text("#!/bin/sh\n")
        self.tool.chmod(0o755)
        for p in (
            mock.patch.object(agent, "_restart_state", {"at": 0.0, "value": None, "busy": False}),
            mock.patch.object(agent, "IN_CONTAINER", False),
            mock.patch.object(agent.os, "geteuid", lambda: 0),
            mock.patch.object(agent, "_capability_dirs", lambda: [str(self.bindir)]),
        ):
            p.start()
            self.addCleanup(p.stop)

    def collect(self, fake=None, now=1000.0, wait=True):
        return agent.collect_restart_services(now=now, run=fake or _Fake(), wait=wait)

    def test_the_command_is_batch_mode_only(self):
        fake = _Fake()
        got = self.collect(fake)
        self.assertEqual(got, {"services": ["cron.service", "ssh.service", "user@1000.service"], "count": 3})
        (argv, kw), = fake.calls
        self.assertEqual(argv, [str(self.tool), "-b"], "batch mode restarts nothing")
        self.assertEqual(kw["timeout"], agent.NEEDRESTART_TIMEOUT_S)
        self.assertEqual(kw["env"]["LC_ALL"], "C")
        self.assertIs(kw["capture_output"], True)

    def test_it_does_not_wait_for_a_run_that_is_not_finished(self):
        gate = threading.Event()

        def slow(argv, **kw):
            gate.wait(5)
            return subprocess.CompletedProcess(argv, 0, BATCH, "")

        started = time.time()
        first = agent.collect_restart_services(now=1000.0, run=slow)
        self.assertIsNone(first, "the first call has no answer yet")
        self.assertLess(time.time() - started, 2, "and it did not wait for one")
        self.assertTrue(agent._restart_state["busy"])
        gate.set()
        for _ in range(100):
            if not agent._restart_state["busy"]:
                break
            time.sleep(0.05)
        self.assertEqual(agent.collect_restart_services(now=1001.0, run=slow)["count"], 3)

    def test_the_answer_is_kept_for_an_hour_and_asked_again_after_it(self):
        fake = _Fake()
        self.collect(fake, now=1000.0)
        self.collect(fake, now=1000.0 + agent.NEEDRESTART_TTL_S - 1)
        self.assertEqual(len(fake.calls), 1, "one run for the hour")
        fake.stdout = "NEEDRESTART-VER: 3.6\n"
        self.collect(fake, now=1000.0 + agent.NEEDRESTART_TTL_S)
        self.assertEqual(len(fake.calls), 2)
        self.assertEqual(self.collect(fake, now=1000.0 + agent.NEEDRESTART_TTL_S + 5), {"services": [], "count": 0})

    def test_a_run_never_starts_while_another_is_going(self):
        agent._restart_state["busy"] = True
        fake = _Fake()
        self.assertIsNone(agent.collect_restart_services(now=99999.0, run=fake, wait=True))
        self.assertEqual(fake.calls, [])

    def test_nothing_is_sent_where_the_answer_would_be_wrong_or_is_not_there(self):
        fake = _Fake()
        with mock.patch.object(agent, "IN_CONTAINER", True):
            self.assertIsNone(self.collect(fake), "a container sees its own processes")
        with mock.patch.object(agent.os, "geteuid", lambda: 1000):
            self.assertIsNone(self.collect(fake), "needrestart reads every process: it needs root")
        with mock.patch.object(agent.sys, "platform", "darwin"):
            self.assertIsNone(self.collect(fake))
        self.assertEqual(fake.calls, [])

    def test_a_host_without_needrestart_sends_nothing_and_is_looked_at_again_in_an_hour(self):
        self.tool.unlink()
        fake = _Fake()
        self.assertIsNone(self.collect(fake))
        self.assertEqual(fake.calls, [])
        self.tool.write_text("#!/bin/sh\n")
        self.tool.chmod(0o755)
        self.assertIsNone(self.collect(fake, now=1000.0 + 60), "not asked again at once")
        self.assertEqual(self.collect(fake, now=1000.0 + agent.NEEDRESTART_TTL_S)["count"], 3, "found after the hour, without a restart of the agent")

    def test_a_file_that_is_not_executable_is_not_the_tool(self):
        self.tool.chmod(0o644)
        self.assertIsNone(self.collect(_Fake()))

    def test_a_run_that_fails_is_no_answer_and_does_not_keep_the_old_one(self):
        self.assertEqual(self.collect(_Fake(), now=1000.0)["count"], 3)
        for fake in (_Fake(returncode=1), _Fake(stdout="needrestart: you must be root\n"), _Fake(raises=subprocess.TimeoutExpired(["x"], 90)), _Fake(raises=OSError("gone")), _Fake(stdout="")):
            with self.subTest(fake=fake.returncode, out=fake.stdout[:20]):
                agent._restart_state.update({"at": 0.0, "value": {"services": ["old.service"], "count": 1}, "busy": False})
                self.assertIsNone(self.collect(fake, now=5000.0), "a stale answer is not carried over a failed run")

    def test_a_run_that_raises_is_no_answer_whatever_it_raises(self):
        for exc in (subprocess.TimeoutExpired(["x"], 90), OSError("gone"), RuntimeError("odd"), ValueError("odd"), KeyError("odd")):
            self.assertIsNone(agent._needrestart_run(str(self.tool), _Fake(raises=exc)), repr(exc))
        self.assertEqual(agent._needrestart_run(str(self.tool), _Fake())["count"], 3, "control: the same call with a run that works")

    def test_a_tool_that_is_gone_takes_its_old_answer_with_it(self):
        self.assertEqual(self.collect(_Fake(), now=1000.0)["count"], 3)
        self.tool.unlink()
        self.assertIsNone(self.collect(_Fake(), now=1000.0 + agent.NEEDRESTART_TTL_S), "needrestart was removed: what it said an hour ago is not what the host says now")

    def test_a_failure_that_is_not_the_runs_clears_the_answer_and_the_busy_flag(self):
        agent._restart_state.update({"at": 0.0, "value": {"services": ["old.service"], "count": 1}, "busy": False})
        with mock.patch.object(agent, "_needrestart_run", mock.Mock(side_effect=RuntimeError("a bug of ours"))):
            self.assertIsNone(agent.collect_restart_services(now=5000.0, run=_Fake(), wait=True))
        self.assertFalse(agent._restart_state["busy"])
        self.assertIsNone(agent._restart_state["value"])

    def test_a_failure_in_the_thread_does_not_leave_the_state_busy(self):
        def boom(argv, **kw):
            raise RuntimeError("boom")

        self.assertIsNone(agent.collect_restart_services(now=1000.0, run=boom, wait=True))
        self.assertFalse(agent._restart_state["busy"])


class TestTheAgentSendsIt(unittest.TestCase):
    def test_it_is_sent_with_the_system_information_and_after_sysinfo_is_built(self):
        import srcpin

        src = (_ROOT / "client" / "remotepower-agent.py").read_text(encoding="utf-8")
        call = "sysinfo['restart_services'] = _restarts"
        self.assertEqual(src.count(call), 1)
        i = src.index(call)
        self.assertGreater(i, src.rindex("if send_sysinfo:", 0, i), "inside `if send_sysinfo:`")
        self.assertGreater(i, src.rindex("sysinfo = {", 0, i), "and after `sysinfo = {...}`")
        self.assertEqual(srcpin.py_function(src, "collect_restart_services").count("threading.Thread("), 1)

    def test_the_linux_copies_are_the_same_file(self):
        self.assertEqual((_ROOT / "client" / "remotepower-agent").read_bytes(), (_ROOT / "client" / "remotepower-agent.py").read_bytes())

    def test_the_other_agents_do_not_have_it(self):
        for name in ("remotepower-agent-win.py", "remotepower-agent-mac.py"):
            self.assertNotIn("needrestart", (_ROOT / "client" / name).read_text(encoding="utf-8").lower(), name)


# ── the heartbeat, the Checks page, the hosts list ──────────────────────────────────────────────────────────────────────


class TestTheHeartbeat(unittest.TestCase):
    TOKEN = "token-restart"

    def setUp(self):
        api.save(
            api.DEVICES_FILE,
            {"lx": {"name": "web-host", "hostname": "web-host", "os": "Ubuntu 24.04", "token": self.TOKEN, "last_seen": int(time.time()), "enrolled": int(time.time()), "tags": [], "group": "",
                    "sysinfo": {}, "agentless": False}},
        )
        api._LOAD_CACHE.clear()
        self.addCleanup(lambda: (api.save(api.DEVICES_FILE, {}), api._LOAD_CACHE.clear()))

    def stored(self):
        api._LOAD_CACHE.clear()
        return api.load(api.DEVICES_FILE)["lx"].get("sysinfo") or {}

    def beat(self, **si):
        status, body = S.beat(api, "lx", self.TOKEN, dict({"hostname": "web-host"}, **si))
        self.assertEqual(status, 200, body)

    def test_the_report_is_stored_cleaned_and_replaced_by_the_next_one(self):
        self.beat(restart_services={"services": ["ssh.service", "bad name", "cron.service"], "count": 9})
        self.assertEqual(self.stored()["restart_services"], {"services": ["cron.service", "ssh.service"], "count": 9})
        self.beat(restart_services={"services": [], "count": 0})
        self.assertEqual(self.stored()["restart_services"], {"services": [], "count": 0}, "none is an answer")
        self.beat()
        self.assertNotIn("restart_services", self.stored())

    def test_what_a_host_makes_up_is_cleaned(self):
        self.beat(restart_services={"services": ["<script>alert(1)</script>", "x" * 9999] + ["svc%d.service" % n for n in range(500)], "count": 10**12, "extra": "y" * 99999})
        got = self.stored()["restart_services"]
        self.assertEqual(set(got), {"services", "count"})
        self.assertEqual(len(got["services"]), 100)
        self.assertEqual(got["count"], 500, "a count that is not a believable number is the number of names")
        for raw in ("x", 5, [1], None, {"services": "x"}):
            self.beat(restart_services=raw)
            self.assertNotIn("restart_services", self.stored())

    def test_the_hosts_list_leaves_it_out_and_the_drawer_reads_it_from_the_hosts_own_sysinfo(self):
        self.beat(restart_services={"services": ["ssh.service"], "count": 1})
        status, body = S.call(api, api.handle_devices_list)
        self.assertNotIn("restart_services", next(r for r in body if r["id"] == "lx")["sysinfo"])
        status, body = S.call(api, api.handle_sysinfo, "lx", role="viewer")
        self.assertEqual((status, body["sysinfo"]["restart_services"]["services"]), (200, ["ssh.service"]))

    def test_the_checks_page_shows_a_row_for_a_host_that_sent_a_report_and_none_for_one_that_did_not(self):
        self.beat(restart_services={"services": ["ssh.service", "cron.service"], "count": 2})
        status, body = S.call(api, api.handle_device_checks, "lx")
        self.assertEqual(status, 200, body)
        rows = {r["key"]: r for r in (body["checks"] if isinstance(body, dict) else body)}
        self.assertEqual((rows["restart_services"]["name"], rows["restart_services"]["group"], rows["restart_services"]["status"]), ("Services to restart", "patch", "warning"))
        self.assertEqual(rows["restart_services"]["output"], "2 services run code an update replaced: cron.service, ssh.service")
        self.beat()
        status, body = S.call(api, api.handle_device_checks, "lx")
        self.assertNotIn("restart_services", {r["key"] for r in (body["checks"] if isinstance(body, dict) else body)})

    def test_a_host_with_nothing_to_restart_has_a_green_row(self):
        dev = {"last_seen": int(time.time()), "sysinfo": {"restart_services": {"services": [], "count": 0}}}
        rows = {r["key"]: r for r in checks._host_checks("lx", dev, now=int(time.time()))}
        self.assertEqual((rows["restart_services"]["status"], rows["restart_services"]["output"]), ("ok", "none"))

    def test_the_row_can_be_switched_off_like_any_other(self):
        dev = {"last_seen": int(time.time()), "sysinfo": {"restart_services": {"services": ["a.service"], "count": 1}}}
        rows = {r["key"]: r for r in checks._host_checks("lx", dev, now=int(time.time()), disabled=["restart_services"])}
        self.assertIs(rows["restart_services"]["enabled"], False)

    def test_the_row_name_is_in_the_dictionary_of_all_six_languages(self):
        js = (_ROOT / "server" / "html" / "static" / "js" / "i18n.js").read_text(encoding="utf-8")
        line = next(ln for ln in js.splitlines() if ln.strip().startswith('"Services to restart":'))
        for lang in ("fr", "de", "zh", "hi", "es", "ar"):
            self.assertIn(f'"{lang}":', line)

    def test_the_roster_omit_list_names_it(self):
        src = (_CGI / "api.py").read_text(encoding="utf-8")
        i = src.index("_ROSTER_SYSINFO_OMIT = frozenset(")
        self.assertIn("'restart_services'", src[i : src.index("\n", i)])


class TestTheCorpusKnowsIt(unittest.TestCase):
    """tests/test_v643_rag_signal_coverage.py reads a persisted signal that is in no chunk of the corpus as forgotten: the services are counted in the patch chunk and not named."""

    def docs(self, **si):
        host = {"id": "l1", "name": "WEB-ONE", "os": "Ubuntu 24.04", "last_seen": int(time.time()), "monitored": True, "sysinfo": si}
        return {d["id"]: d["text"] for d in rag_index.build_live_state_corpus([host], now=int(time.time()))}

    def test_the_count_is_in_the_patch_chunk_and_no_name_is(self):
        report = SR.clean({"services": ["ssh.service", "internal-billing.service"], "count": 2})
        text = self.docs(packages={"manager": "apt", "upgradable": 1}, restart_services=report)["live/l1#patches"]
        self.assertIn("services that run code an update replaced: 2", text)
        self.assertNotIn("internal-billing", text)
        self.assertIn("services that run code an update replaced: 0", self.docs(packages={"manager": "apt", "upgradable": 0}, restart_services={"services": [], "count": 0})["live/l1#patches"])

    def test_a_host_that_sent_none_has_no_line_and_no_stored_shape_stops_the_builder(self):
        self.assertNotIn("run code an update replaced", "\n".join(self.docs(packages={"manager": "apt", "upgradable": 1}).values()))
        for junk in ("x", 5, [1], {}, {"services": "x"}, {"services": [None], "count": "x"}):
            with self.subTest(junk=junk):
                docs = self.docs(packages={"manager": "apt", "upgradable": 1}, restart_services=junk)
                self.assertGreater(len(docs), 0)


# ── the upgrade command ─────────────────────────────────────────────────────────────────────────────────────────────────

LINE = '$nrconf{"override_rc"}{qr(^remotepower-agent\\.service$)} = 0;'


class _Shell(unittest.TestCase):
    """Runs the real command string under sh with a PATH of stand-ins and a directory in place of /etc/needrestart/conf.d (the same idea as tests/test_v621_patch_safety.py)."""

    REAL = ("cat", "grep", "mktemp", "rm", "date", "tail", "mkdir", "printf", "sh", "ls", "sort")

    def setUp(self):
        self.dir = Path(_tmp("rp-restartsvc-sh-"))
        self.bin = self.dir / "bin"
        self.realbin = self.dir / "realbin"
        self.confd = self.dir / "conf.d"
        for d in (self.bin, self.realbin, self.confd):
            d.mkdir()
        for tool in self.REAL:
            src = shutil.which(tool)
            if src:
                os.symlink(src, self.realbin / tool)
        self.calls = self.dir / "calls.log"
        self.calls.write_text("")
        self.env = {"PATH": f"{self.bin}:{self.realbin}", "CALLS": str(self.calls), "RP_NEEDRESTART_CONFD": str(self.confd)}
        self.stub("uname", "echo 0.0.0-rpfake")

    def stub(self, name, body):
        p = self.bin / name
        p.write_text("#!/bin/sh\n" + body + "\n")
        p.chmod(0o755)

    def apt_that_looks(self, rc=0):
        """An apt-get that writes down what is in the directory while it runs."""
        self.stub("apt-get", 'echo "APT $*" >> "$CALLS"; for f in "$RP_NEEDRESTART_CONFD"/*; do [ -e "$f" ] && { echo "FILE ${f##*/}" >> "$CALLS"; cat "$f" >> "$CALLS"; }; done; exit %d' % rc)

    def run_sh(self, cmd, env=None):
        return subprocess.run(["/bin/sh", "-c", cmd], capture_output=True, text=True, timeout=60, env=env or self.env)

    def called(self):
        return self.calls.read_text()

    def left(self):
        return sorted(p.name for p in self.confd.iterdir())


class TestTheUpgradeLeavesTheAgentsServiceAlone(_Shell):
    def test_the_file_is_there_while_apt_runs_with_the_line_ubuntu_documents(self):
        self.apt_that_looks()
        r = self.run_sh(api._UPGRADE_CMD)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        calls = self.called()
        self.assertIn("APT -o DPkg::Lock::Timeout=300 -y upgrade", calls)
        self.assertRegex(calls, r"FILE zz-remotepower-run-[0-9]+\.conf\n")
        self.assertIn(LINE + "\n", calls, "exactly the line, and a newline after it")
        self.assertEqual(calls.count("FILE "), 4, "one file, listed by each of the four apt-get runs")

    def test_it_is_taken_away_when_the_run_ends_whatever_the_outcome(self):
        for rc in (0, 100):
            with self.subTest(rc=rc):
                self.apt_that_looks(rc)
                r = self.run_sh(api._UPGRADE_CMD)
                self.assertEqual(r.returncode, rc, r.stdout + r.stderr)
                self.assertEqual(self.left(), [], "a failed run leaves nothing either")

    def _dead_pid(self):
        p = subprocess.Popen(["/bin/sh", "-c", "exit 0"])
        p.wait()
        return p.pid

    def test_a_file_a_run_that_was_killed_left_behind_is_removed_and_other_files_are_not(self):
        dead = self._dead_pid()
        (self.confd / ("zz-remotepower-run-%d.conf" % dead)).write_text("stale\n")
        (self.confd / "zz-remotepower-run-x9.conf").write_text("no process number\n")
        (self.confd / "zz-remotepower-run-.conf").write_text("none at all\n")
        (self.confd / "50-keep.conf").write_text("$nrconf{restart} = 'l';\n")
        (self.confd / "zz-remotepower-run-notes.txt").write_text("not ours\n")
        self.apt_that_looks()
        self.assertEqual(self.run_sh(api._UPGRADE_CMD).returncode, 0)
        self.assertNotIn("stale", self.called())
        self.assertNotIn("no process number", self.called())
        self.assertEqual(self.left(), ["50-keep.conf", "zz-remotepower-run-notes.txt"])
        self.assertEqual((self.confd / "50-keep.conf").read_text(), "$nrconf{restart} = 'l';\n", "the host's own settings are not touched")

    def test_the_file_of_a_run_that_is_still_going_is_left_alone(self):
        sleeper = subprocess.Popen(["/bin/sh", "-c", "sleep 30"])
        self.addCleanup(sleeper.kill)
        mine = self.confd / ("zz-remotepower-run-%d.conf" % sleeper.pid)
        mine.write_text("the other run's\n")
        self.apt_that_looks()
        self.assertEqual(self.run_sh(api._UPGRADE_CMD).returncode, 0)
        self.assertEqual(self.left(), [mine.name], "a second run does not take the file of the first away")
        self.assertIn("the other run's", self.called(), "and apt of the second run can see both")

    def test_no_word_in_braces_is_left_in_the_command_for_the_action_catalog_to_fill(self):
        """The autonomy catalog builds its patch action from this text and reads every {word} as a parameter: the perl key was one, and the action refused with missing_parameter."""
        self.assertEqual(re.findall(r"\{(\w+)\}", api._UPGRADE_CMD), [])

    def test_a_host_without_needrestart_has_no_directory_and_nothing_is_written(self):
        gone = self.dir / "no" / "such" / "dir"
        self.apt_that_looks()
        r = self.run_sh(api._UPGRADE_CMD, env=dict(self.env, RP_NEEDRESTART_CONFD=str(gone)))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertFalse(gone.exists(), "the directory is not made for it")
        self.assertIn("APT", self.called())

    @unittest.skipIf(os.geteuid() == 0, "root writes into a directory whatever its mode")
    def test_a_directory_that_cannot_be_written_does_not_stop_the_upgrade(self):
        self.confd.chmod(0o555)
        self.addCleanup(self.confd.chmod, 0o755)
        self.apt_that_looks()
        r = self.run_sh(api._UPGRADE_CMD)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.left(), [])
        self.assertIn("APT", self.called())
        self.assertNotIn("FILE", self.called())

    def test_two_runs_at_once_do_not_share_a_file_name(self):
        self.assertIn("zz-remotepower-run-$$.conf", api._UPGRADE_CMD, "named for the shell that runs it")

    def test_the_other_package_managers_do_not_touch_the_directory(self):
        for tool in ("dnf", "yum", "pacman"):
            with self.subTest(tool=tool):
                for old in self.bin.iterdir():
                    if old.name != "uname":
                        old.unlink()
                self.stub(tool, 'echo "%s $*" >> "$CALLS"; ls "$RP_NEEDRESTART_CONFD" >> "$CALLS"' % tool)
                (self.confd / "zz-remotepower-run-1.conf").write_text("x\n")
                r = self.run_sh(api._UPGRADE_CMD)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertEqual(self.left(), ["zz-remotepower-run-1.conf"], "only the apt branch writes or removes it")
                (self.confd / "zz-remotepower-run-1.conf").unlink()

    def test_the_scheduled_commands_run_the_same_upgrade(self):
        self.assertIn(api._UPGRADE_CMD, api._SCHED_UPGRADE_CMD)
        self.assertIn(api._UPGRADE_CMD, api._SCHED_UPGRADE_REBOOT_CMD)

    def test_the_agents_unit_is_not_made_to_exclude_itself_from_the_sandbox_rules(self):
        unit = (_ROOT / "client" / "remotepower-agent.service").read_text(encoding="utf-8")
        for line in unit.splitlines():
            self.assertFalse(line.strip().startswith(("ProtectSystem", "KillMode")), line)

    @unittest.skipUnless(shutil.which("perl"), "perl is not installed")
    def test_the_line_is_valid_perl_and_names_the_agents_unit_and_no_other(self):
        self.apt_that_looks()
        self.run_sh(api._UPGRADE_CMD)
        written = next(ln for ln in self.called().splitlines() if ln.startswith("$nrconf"))
        script = (
            "use strict; my %nrconf; "
            + written
            + ' my ($rx) = keys %{$nrconf{override_rc}}; die "no key" unless defined $rx; '
            + 'print join(",", map { ($_ =~ /$rx/) ? 1 : 0 } @ARGV), "\\n"; print scalar(keys %{$nrconf{override_rc}}), "\\n";'
        )
        names = ["remotepower-agent.service", "xremotepower-agent.service", "remotepower-agent.service.d", "remotepower-agent-extra.service", "remotepower-agent.timer", "ssh.service", "remotepower-agentXservice"]
        r = subprocess.run(["perl", "-e", script, *names], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.splitlines(), ["1,0,0,0,0,0,0", "1"])


class TestTheAutonomyPatchActionRunsTheUpgradeScriptAsItIs(unittest.TestCase):
    """The autonomy catalog resolves a template with str.format. The upgrade script holds braces of its own (a shell's ${var:-x}, a perl hash subscript): the action refused with
    missing_parameter, or the sweep raised, on every patch alert of a Linux host."""

    def test_the_script_is_returned_whole_with_no_problem(self):
        dev = {"name": "h", "os": "Ubuntu 24.04"}
        tmpl = api._command_for("patch", "linux", dev)
        self.assertEqual(tmpl, "exec:" + api._linux_upgrade_cmd(dev))
        self.assertIn("${RP_NEEDRESTART_CONFD:-", tmpl, "the script does hold braces")
        cmd, problem = api._resolve_params(tmpl, {"name": "web01"}, "d1")
        self.assertIsNone(problem)
        self.assertEqual(cmd, tmpl, "not a character of it is changed")

    def test_a_template_with_a_parameter_is_still_filled(self):
        cmd, problem = api._resolve_params("exec:pkill -TERM -x -- {process}", {"process": "php-fpm8.3"}, "d1")
        self.assertIsNone(problem)
        self.assertEqual(cmd, "exec:pkill -TERM -x -- php-fpm8.3")
        cmd, problem = api._resolve_params("exec:pkill -TERM -x -- {process}", {}, "d1")
        self.assertEqual((cmd, problem), ("", "missing_parameter"))


class TestTheDocs(unittest.TestCase):
    def test_the_capability_row_names_what_the_agent_now_does(self):
        row = next(t for t in __import__("agent_capabilities").TOOLS if t["key"] == "needrestart")
        self.assertEqual(row["feature"], "Services that need a restart after an update")
        self.assertEqual(row["applies"], "apt")

    def test_the_patches_guide_says_what_the_agent_does_and_what_it_writes(self):
        text = (_ROOT / "docs" / "patches.md").read_text(encoding="utf-8")
        i = text.index("## Services that run old code")
        section = text[i : text.index("\n## ", i + 10)]
        for word in ("needrestart -b", "once an hour", "/etc/needrestart/conf.d", "Services to restart", "remotepower-agent.service"):
            self.assertIn(word, section)


if __name__ == "__main__":
    unittest.main()
