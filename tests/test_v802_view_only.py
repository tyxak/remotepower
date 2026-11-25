#!/usr/bin/env python3
"""8.0.2 (G25): the remote desktop can be opened view only, and the audit line of the ticket says so.

The VNC dialog has a **View only (no keyboard or mouse)** switch. With it on, the viewer (noVNC) is told `viewOnly`, so it sends no keys and no pointer, and the ticket for the session
carries the intent (`vnc_view`, or `vnc` without the switch), which `POST /api/webterm/auth` writes into the audit line of the ticket. Only the three words the handler knows are written.
It is a convenience and not a lock: the daemon passes the stream through, and an administrator can open the session again without the switch.

The ticket handler is asked through the real dispatcher; the dialog's functions run under node on stand-ins for the page, the socket and the viewer. The planted faults are in
`<scratchpad>/spec_g25.py`.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
_JS = _ROOT / "server" / "html" / "static" / "js"
for _p in (str(_HERE), str(_ROOT / "server" / "cgi-bin")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
os.environ.setdefault("RP_DATA_DIR", tempfile.mkdtemp(prefix="rp-viewonly-"))

import srcpin  # noqa: E402
from request_harness import RequestCase  # noqa: E402

_NODE = shutil.which("node")
PASSWORD = "correct horse battery"


class _Tickets(RequestCase):
    def setUp(self):
        super().setUp()
        self.audit = []
        self.api.audit_log = lambda actor, action, detail="", *a, **k: self.audit.append((actor, action, detail))
        self.put({"w1": {"name": "win-host", "os": "Windows 11", "ip": "10.0.0.5", "monitored": True, "last_seen": 2000000000, "sysinfo": {}}})
        users = self.api.load(self.api.USERS_FILE)
        users["admin"] = dict(users.get("admin") or {}, role="admin", password_hash=self.api.hash_password(PASSWORD))
        self.api.save(self.api.USERS_FILE, users)
        self.api._LOAD_CACHE.clear()

    def ticket(self, purpose=None, password=PASSWORD, **extra):
        body = {"device_id": "w1", "admin_password": password}
        if purpose is not None:
            body["intent"] = purpose
        body.update(extra)
        return self.request("/api/webterm/auth", "POST", token="k", body=body)

    def issued(self):
        return [d for (_a, action, d) in self.audit if action == "webterm_ticket_issued"]


class TestTheTicketSaysWhatItIsFor(_Tickets):
    def test_the_positive_control_a_ticket_is_issued_and_audited(self):
        status, out = self.ticket()
        self.assertEqual(status, 200, out)
        self.assertTrue(out["ticket"])
        self.assertEqual(len(self.issued()), 1)

    def test_a_view_only_session_is_written_down_as_one(self):
        status, out = self.ticket("vnc_view")
        self.assertEqual(status, 200, out)
        self.assertEqual(self.issued(), ["device=w1 expires_in=%ds intent=vnc_view" % self.api.WEBTERM_TICKET_TTL])

    def test_a_session_with_control_says_vnc_and_a_ticket_with_no_intent_says_nothing(self):
        self.ticket("vnc")
        self.ticket()
        self.ticket("")
        self.assertEqual(self.issued(), ["device=w1 expires_in=%ds intent=vnc" % self.api.WEBTERM_TICKET_TTL] + ["device=w1 expires_in=%ds" % self.api.WEBTERM_TICKET_TTL] * 2)

    def test_only_the_words_the_handler_knows_are_written(self):
        for intent in ("vnc_view; rm -rf /", "view", "VNC_VIEW2", "vnc view", "x" * 5000, "\n", "ssh", "<script>alert(1)</script>", "vnc_view\nintent=rdp", " ", "null", "0"):
            self.audit.clear()
            status, out = self.ticket(intent)
            self.assertEqual(status, 200, (intent, out))
            self.assertEqual(self.issued(), ["device=w1 expires_in=%ds" % self.api.WEBTERM_TICKET_TTL], repr(intent))

    def test_a_word_in_another_case_or_with_blanks_is_the_word(self):
        self.ticket("  VNC_View ")
        self.assertTrue(self.issued()[0].endswith(" intent=vnc_view"), self.issued())

    def test_a_value_that_is_not_text_is_not_an_intent(self):
        for intent in (["vnc_view"], {"a": 1}, 5, True, None):
            self.audit.clear()
            status, out = self.ticket(None, intent=intent)
            self.assertEqual(status, 200, (intent, out))
            self.assertNotIn("vnc_view", " ".join(self.issued()), repr(intent))

    def test_rdp_is_still_off_until_it_is_switched_on_and_is_then_written_down(self):
        status, out = self.ticket("rdp")
        self.assertEqual(status, 403, out)
        self.assertEqual(self.issued(), [])
        self.put({"w1": {"name": "win-host", "os": "Windows 11", "ip": "10.0.0.5", "monitored": True, "last_seen": 2000000000, "sysinfo": {}}}, rdp_enabled=True)
        status, out = self.ticket("rdp")
        self.assertEqual(status, 200, out)
        self.assertTrue(self.issued()[0].endswith(" intent=rdp"))

    def test_a_wrong_password_issues_nothing_whatever_the_intent(self):
        status, out = self.ticket("vnc_view", password="wrong")
        self.assertEqual(status, 403, out)
        self.assertEqual(self.issued(), [])
        self.assertEqual([a for (_x, a, _d) in self.audit if a == "webterm_auth_failed"], ["webterm_auth_failed"])

    def test_the_ticket_does_not_carry_the_intent_and_the_answer_does_not_echo_it(self):
        status, out = self.ticket("vnc_view")
        self.assertNotIn("intent", out)
        tickets = self.api.load(self.api.WEBTERM_TICKETS_FILE)
        self.assertEqual(set(tickets[out["ticket"]]), {"actor", "device_id", "created", "expires", "used", "source_ip"}, "the daemon reads this record: nothing new in it")


# ── the dialog ──────────────────────────────────────────────────────────────────────────────────────────────────────────

_APP_REMOTE = (_JS / "app-remote.js").read_text(encoding="utf-8")

_HARNESS = r"""
const els = {};
const el = id => els[id] || (els[id] = { id, value: '', checked: false, textContent: '', innerHTML: '', style: {}, classList: { add() {}, remove() {}, toggle() {} } });
const document = { getElementById: el, querySelector: () => ({ textContent: '' }), addEventListener() {} };
const window = { location: { protocol: 'https:', host: 'rp.example' } };
const devices = [{ id: 'w1', ip: '10.0.0.5' }];
let calls = [];
let ticket = { ticket: 'T1', daemon_url: '/api/webterm/connect', device: { name: 'win-host' } };
async function api(m, p, body) { calls.push({ m, p, body }); return ticket; }
function escHtml(s) { return String(s); }
function openModal() {}
function closeModal() {}
async function uiPrompt() { return ''; }
const sockets = [];
class WebSocket { constructor(url) { this.url = url; this.sent = []; sockets.push(this); } send(x) { this.sent.push(x); } close() {} }
const rfbs = [];
class RFB { constructor(div, ws, opts) { this.div = div; this.ws = ws; this.opts = opts; this.listeners = {}; rfbs.push(this); } addEventListener(n, f) { this.listeners[n] = f; } disconnect() {} sendCredentials() {} }
async function _loadNoVncOnce() { return RFB; }
let _vncActiveSession = null;
"""


def _harness(body):
    names = ("openVnc", "vncConnect")
    code = _HARNESS + "\n".join(("async " if f"async function {n}(" in _APP_REMOTE else "") + srcpin.js_function(_APP_REMOTE, n) for n in names) + "\n(async () => {\n" + body + "\n})().catch(e => { console.error(e); process.exit(1); });\n"
    d = Path(tempfile.mkdtemp(prefix="rp-viewonly-js-"))
    try:
        f = d / "run.js"
        f.write_text(code)
        r = subprocess.run([str(_NODE), str(f)], capture_output=True, text=True, timeout=60)
    finally:
        shutil.rmtree(d, ignore_errors=True)
    if r.returncode != 0:
        raise AssertionError("node failed: " + r.stderr[-900:])
    return json.loads(r.stdout)


_FILL = """
  openVnc('w1', 'win-host');
  el('vnc-host').value = '10.0.0.5'; el('vnc-user').value = 'root'; el('vnc-port').value = '22'; el('vnc-display-port').value = '5900';
  el('vnc-ssh-pw').value = 'sshpw'; el('vnc-admin-pw').value = 'adminpw';
"""


@unittest.skipUnless(_NODE, "node is not installed")
class TestTheDialog(unittest.TestCase):
    def session(self, view_only):
        return _harness(_FILL + """
  el('vnc-view-only').checked = %s;
  await vncConnect();
  const ws = sockets[0];
  ws.onopen();
  ws.onmessage({ data: JSON.stringify({ type: 'connected', session_id: 'S1' }) });
  console.log(JSON.stringify({ call: calls[0], wsUrl: ws.url, hello: JSON.parse(ws.sent[0]), viewOnly: rfbs.length ? rfbs[0].viewOnly : null, rfbs: rfbs.length,
    title: el('vnc-screen-title').textContent, status: el('vnc-screen-status').textContent, rfbOpts: rfbs.length ? rfbs[0].opts : null }));
""" % ("true" if view_only else "false"))

    def test_with_the_switch_on_the_ticket_says_vnc_view_and_the_viewer_is_told_not_to_send_input(self):
        got = self.session(True)
        self.assertEqual(got["call"]["p"], "/webterm/auth")
        self.assertEqual(got["call"]["body"], {"device_id": "w1", "admin_password": "adminpw", "intent": "vnc_view"})
        self.assertIs(got["viewOnly"], True)
        self.assertEqual(got["rfbs"], 1)
        self.assertEqual(got["title"], "root@10.0.0.5  (win-host) · view only")
        self.assertEqual(got["status"], "connected (session S1), view only")

    def test_without_it_the_session_is_as_it_was(self):
        got = self.session(False)
        self.assertEqual(got["call"]["body"], {"device_id": "w1", "admin_password": "adminpw", "intent": "vnc"})
        self.assertIs(got["viewOnly"], False)
        self.assertEqual(got["title"], "root@10.0.0.5  (win-host)")
        self.assertEqual(got["status"], "connected (session S1)")

    def test_the_connection_itself_is_the_same_either_way(self):
        a, b = self.session(True), self.session(False)
        self.assertEqual(a["hello"], b["hello"])
        self.assertEqual(a["hello"], {"host": "10.0.0.5", "user": "root", "port": 22, "password": "sshpw", "mode": "vnc", "vnc_port": 5900})
        self.assertEqual(a["wsUrl"], "wss://rp.example/api/webterm/connect?ticket=T1")

    def test_each_dialog_starts_with_control_as_before(self):
        got = _harness("""
  openVnc('w1', 'win-host'); el('vnc-view-only').checked = true;
  openVnc('w1', 'win-host');
  console.log(JSON.stringify({ checked: el('vnc-view-only').checked }));
""")
        self.assertEqual(got, {"checked": False})

    def test_a_ticket_that_was_refused_opens_no_viewer(self):
        got = _harness(_FILL + """
  ticket = { error: 'Admin password did not match' };
  el('vnc-view-only').checked = true;
  await vncConnect();
  console.log(JSON.stringify({ sockets: sockets.length, rfbs: rfbs.length, error: el('vnc-error').textContent }));
""")
        self.assertEqual(got, {"sockets": 0, "rfbs": 0, "error": "Admin password did not match"})


class TestTheMarkupAndTheDocs(unittest.TestCase):
    def test_the_dialog_has_the_switch_once_and_it_is_not_ticked_to_start_with(self):
        html = (_ROOT / "server" / "html" / "index.html").read_text(encoding="utf-8")
        self.assertEqual(html.count('id="vnc-view-only"'), 1)
        i = html.index('id="vnc-view-only"')
        self.assertNotIn("checked", html[i : html.index(">", i)])
        self.assertIn('<label class="form-label" for="vnc-view-only"><input type="checkbox" id="vnc-view-only"> View only (no keyboard or mouse)</label>', html)
        self.assertLess(html.index('id="vnc-admin-pw"'), i)
        self.assertLess(i, html.index('id="vnc-error"'))

    def test_both_sentences_are_in_the_dictionary_in_every_language(self):
        js = (_JS / "i18n.js").read_text(encoding="utf-8")
        for key in ("View only (no keyboard or mouse)", "You watch the screen and cannot type or click. The audit log records the session as view only."):
            line = next(ln for ln in js.splitlines() if ln.strip().startswith('"' + key))
            for lang in ("fr", "de", "zh", "hi", "es", "ar"):
                self.assertIn(f'"{lang}":', line, key)

    def test_the_guide_says_what_it_is_and_what_it_is_not(self):
        text = (_ROOT / "docs" / "remote-access.md").read_text(encoding="utf-8")
        i = text.index("## Remote desktop and RDP")
        section = text[i : text.index("\n## ", i + 5)].replace("\n", " ")
        for word in ("View only", "intent=vnc_view", "a convenience and not a lock"):
            self.assertIn(word, section)

    def test_the_changelog_says_it_in_the_unreleased_section(self):
        text = (_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        i = text.index("**The remote desktop can be opened view only.**")
        self.assertLess(i, text.index("## v8.0.1"), "in the section of the release that is not out")
        held = text.find("tests/test_v802_view_only.py", i)
        self.assertGreater(held, i)
        self.assertLess(held, text.index("### Windows hosts", i), "the entry names its test before the next heading")

    def test_the_handler_names_the_three_intents(self):
        src = (_ROOT / "server" / "cgi-bin" / "webterm_handlers.py").read_text(encoding="utf-8")
        body = srcpin.py_function(src, "handle_webterm_auth")
        self.assertIn("_intent in ('rdp', 'vnc', 'vnc_view')", body)
        self.assertEqual(len(re.findall(r"intent=\{_purpose\}", body)), 1)


if __name__ == "__main__":
    unittest.main()
