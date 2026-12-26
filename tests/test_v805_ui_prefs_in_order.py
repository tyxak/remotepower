"""8.0.5: the server replaces a person's preferences (and favourites) with each save, so two saves on their way at once could land in either
order and the older one stay (choosing Automatic for the date and then for the clock could keep the clock). The page sends one at a time."""
import json
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import srcpin  # noqa: E402

_NODE = shutil.which('node')

# the save functions of app.js with a server that answers when the script says so
STUBS = r"""
let _uiPrefs = {date_order: 'dmy', clock: 'h24'}, _uiPrefsLoaded = true, _uiPrefsFlushTimer = null, token = 'first';
const sent = [], answers = [];
function getToken() { return token; }
function api(method, path, body, extra) {
  sent.push([JSON.stringify(body), (extra && extra.headers && extra.headers['X-Token']) || token]);
  return new Promise((ok, no) => answers.push({ok, no}));
}
const tick = () => new Promise(r => setTimeout(r, 0));
"""


@unittest.skipUnless(_NODE, 'node is needed to run the client functions')
class TestPreferenceSavesGoInOrder(unittest.TestCase):

    def run_js(self, script):
        app = (ROOT / 'server/html/static/js/app.js').read_text()
        parts = [STUBS]
        parts += re.findall(r'^const _lastSave[^\n]*$', app, re.M)
        for name in ('_saveInOrder', '_postUiPrefs', '_pushFavoritesToServer'):
            if 'function %s(' % name in app:
                parts.append(srcpin.js_function(app, name))
        parts.append('async ' + srcpin.js_function(app, 'flushUiPrefs'))
        parts.append('(async () => { %s\nprocess.stdout.write(JSON.stringify(sent)); process.exit(0); })();' % script)
        r = subprocess.run([_NODE, '-e', '\n'.join(parts)], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def test_the_second_save_waits_for_the_first_and_each_carries_its_own_state(self):
        sent = self.run_js("""
            delete _uiPrefs.date_order; flushUiPrefs();
            delete _uiPrefs.clock; flushUiPrefs();
            await tick();
            if (sent.length !== 1) { sent.push(['two saves were on their way at once', '']); return; }
            answers[0].ok({ok: true}); await tick();""")
        self.assertEqual(sent, [['{"clock":"h24"}', 'first'], ['{}', 'first']])

    def test_the_last_save_of_a_sign_out_keeps_the_document_and_the_token_it_was_asked_with(self):
        sent = self.run_js("""
            flushUiPrefs(); _uiPrefs.clock = 'h12'; flushUiPrefs();
            _uiPrefs = {}; _uiPrefsLoaded = false; token = null;       // what doLogout does next
            await tick(); answers[0].ok({ok: true}); await tick();""")
        self.assertEqual(sent[-1], ['{"date_order":"dmy","clock":"h12"}', 'first'])
        self.assertEqual(len(sent), 2, sent)

    def test_two_stars_are_saved_in_the_order_they_were_clicked(self):
        sent = self.run_js("""
            const favs = ['p:home']; _pushFavoritesToServer(favs);
            favs.push('p:cve'); _pushFavoritesToServer(favs);
            await tick();
            if (sent.length !== 1) { sent.push(['two saves were on their way at once', '']); return; }
            answers[0].ok({ok: true}); await tick();""")
        self.assertEqual(sent, [['{"favorites":["p:home"]}', 'first'], ['{"favorites":["p:home","p:cve"]}', 'first']])

    def test_a_save_that_fails_does_not_hold_up_the_next(self):
        sent = self.run_js("""
            flushUiPrefs(); flushUiPrefs();
            await tick(); answers[0].no(new Error('gone')); await tick();""")
        self.assertEqual(len(sent), 2, sent)


if __name__ == '__main__':
    unittest.main()
