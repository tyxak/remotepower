"""8.0.5: Sign out ends the session on the server before the page reloads. The reload ran 50 ms after the click whatever the preference
save was doing, and the logout, which waits for that save, left only if the browser still ran the save's failure handler on its way out."""
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import srcpin  # noqa: E402

_NODE = shutil.which('node')

# doLogout with a clock that moves when the script says so, and a page that records what left it and when it reloaded
STUBS = r"""
const happened = [], timers = [];
let now = 0;
const setTimeout = (fn, ms) => { timers.push({at: now + (ms || 0), fn}); return timers.length; };
const tick = async () => { for (let i = 0; i < 20; i++) await null; };
async function until(ms) {
  for (;;) {
    await tick();
    timers.sort((a, b) => a.at - b.at);
    if (!timers.length || timers[0].at > ms) break;
    const next = timers.shift(); now = next.at; next.fn();
  }
  now = ms;
}
let answerTheSave, _uiPrefs = {clock: 'h24'}, _uiPrefsLoaded = true, refreshTimer = 0;
const saved = new Promise(done => { answerTheSave = done; });
function flushUiPrefs() { return saved; }
function getToken() { return 'the-token'; }
function clearInterval() {}
const store = () => ({removeItem() {}});
const sessionStorage = store(), localStorage = store(), window = {};
const document = {getElementById: () => ({style: {}})};
const location = {reload: () => happened.push(['reload', now])};
function fetch(url, opts) { happened.push([url, now, opts.headers['X-Token'], !!opts.keepalive]); return Promise.resolve(); }
"""


@unittest.skipUnless(_NODE, 'node is needed to run the client function')
class TestSignOutEndsTheSessionBeforeTheReload(unittest.TestCase):

    def run_js(self, script):
        app = (ROOT / 'server/html/static/js/app.js').read_text()
        parts = [STUBS, srcpin.js_function(app, 'doLogout'),
                 '(async () => { %s\nprocess.stdout.write(JSON.stringify(happened)); })();' % script]
        r = subprocess.run([str(_NODE), '-e', '\n'.join(parts)], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def test_a_save_that_does_not_answer_holds_the_reload_and_the_session_ends_anyway(self):
        happened = self.run_js('doLogout(); await until(60000);')
        self.assertEqual(happened, [['/api/logout', 2000, 'the-token', True], ['reload', 2050]])

    def test_a_save_that_answers_is_followed_by_the_logout_and_then_the_reload(self):
        happened = self.run_js('doLogout(); await until(300); answerTheSave(); await until(60000);')
        self.assertEqual(happened, [['/api/logout', 300, 'the-token', True], ['reload', 350]])


if __name__ == '__main__':
    unittest.main()
