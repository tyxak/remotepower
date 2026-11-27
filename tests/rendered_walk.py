"""Shared parts of the rendered walks (a browser on the seeded stack that visits every page and every dialog).

Not a test module. `test_v430_typography`, `test_v643_box_overflow_rendered` and `test_v802_spacing_rendered` use it, so the three
walks sign in, enumerate pages and wait for a page the same way. Three things in it exist because a copy of each, written per module,
went wrong in one of them:

* `settle` waits for the active page to stop changing, not for a fixed time. A fixed wait is too short on a loaded machine (a loader
  has not drawn yet, so the box or the text is never measured and a clean result says nothing) and wasted on a quiet one.
* `nav_pages` and `modal_ids` read the pages and dialogs from index.html, so a new page is walked without anyone listing it.
* `signed_in` turns the page-section tabs off (every card is on the page) and marks the tour as done, which would otherwise sit on top
  of every page.
"""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_INDEX = ROOT / 'server' / 'html' / 'index.html'

# Resolves when the active page has not changed its DOM for `quiet` ms, or after `max` ms (a page with a clock that ticks
# never goes quiet; the cap ends the wait).
SETTLE_JS = """(opts) => new Promise(resolve => {
  const root = document.querySelector(opts.root || '#app .page.active') || document.body;
  let timer = null, done = false;
  const finish = () => { if (done) return; done = true; mo.disconnect(); clearTimeout(timer); resolve(true); };
  const arm = () => { clearTimeout(timer); timer = setTimeout(finish, opts.quiet); };
  const mo = new MutationObserver(arm);
  mo.observe(root, {childList: true, subtree: true, attributes: true, characterData: true});
  arm();
  setTimeout(finish, opts.max);
})"""

INIT_SCRIPT = ("try { localStorage.setItem('rp_pagetabs', 'stacked'); localStorage.setItem('rp_tour_done', '1'); } catch (e) {}")


def nav_pages():
    """The pages of the sidebar, in order, from index.html."""
    html = _INDEX.read_text(encoding='utf-8')
    seen, out = set(), []
    for m in re.finditer(r'class="nav-btn[^"]*"[^>]*?\sdata-page="([a-z-]+)"', html):
        if m.group(1) not in seen:
            seen.add(m.group(1))
            out.append(m.group(1))
    return out


def modal_ids():
    """The id of every static dialog (`.modal-overlay`) of index.html."""
    html = _INDEX.read_text(encoding='utf-8')
    ids = []
    for pat in (r'<div[^>]*\bid="([a-z0-9-]+)"[^>]*class="[^"]*\bmodal-overlay\b',
                r'<div[^>]*class="[^"]*\bmodal-overlay\b[^"]*"[^>]*\bid="([a-z0-9-]+)"'):
        for m in re.finditer(pat, html):
            if m.group(1) not in ids:
                ids.append(m.group(1))
    return ids


def signed_in(browser, base, width=1440, height=900, lang=None, theme=None):
    """(context, page) of alice on the seeded stack, the app drawn. `lang` is one of the six codes (the dictionary is loaded first);
    `theme` is `light` or `dark` (the id the theme toggle stores; the app applies it at start)."""
    ctx = browser.new_context(viewport={'width': width, 'height': height})
    ctx.add_init_script(INIT_SCRIPT)
    if theme:
        ctx.add_init_script("try { localStorage.setItem('rp_theme', %r); } catch (e) {}" % theme)
    page = ctx.new_page()
    page.goto(base + '/index.html')
    page.fill('#login-user', 'alice')
    page.fill('#login-pass', 'demo')
    page.click('#login-form button[type="submit"]')
    page.wait_for_selector('#app', state='visible', timeout=90000)
    page.wait_for_timeout(6000)
    if lang and lang != 'en':
        page.evaluate("() => _ensureI18n()")
        page.wait_for_timeout(800)
        page.evaluate("l => RPi18n.setLang(l, false)", lang)
        page.wait_for_timeout(700)
    return ctx, page


def show(page, name, quiet=500, max_ms=6000):
    """Open a page the way a click does and wait until it has drawn."""
    page.evaluate("n => { try { showPage(n) } catch (e) {} }", name)
    page.evaluate(SETTLE_JS, {'quiet': quiet, 'max': max_ms})


# ── lists of 40 rows ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────
#
# The seeded fleet has 18 hosts, 36 alerts and a handful of everything else. A box that is not capped shows its fault only when the data
# is long. `extend_route` is a Playwright route (`context.route('**/api/**', rendered_walk.extend_route)`): it answers every GET under
# /api/ with the same JSON in which each list of records, each map of records and each list of strings has been repeated up to 40 entries.
# The server and its stores are not touched, and the page's own renderers build the rows, so a wrapper that JavaScript adds only past
# 15 rows is exercised as well.
MANY_ROWS = 40
UNIQUE_KEYS = ('id', 'uuid', 'key', 'ticket_id', 'alert_id', 'name', 'title', 'label', 'event_id', 'cve', 'cve_id')
# answers that are the session or the page chrome, not a list a box shows
NOT_EXTENDED = ('/api/nav-counts', '/api/me', '/api/login', '/api/config', '/api/public-info', '/api/csp-report',
                 '/api/site-health', '/api/session')


def extend(value, depth=0):
    """The JSON `value` with every list of records, map of records and list of strings repeated up to MANY_ROWS."""
    import copy
    if isinstance(value, list):
        value = [extend(x, depth + 1) for x in value]
        if value and len(value) < MANY_ROWS and all(isinstance(x, dict) for x in value):
            base, i = list(value), 0
            while len(value) < MANY_ROWS:
                i += 1
                rec = copy.deepcopy(base[(i - 1) % len(base)])
                for k in UNIQUE_KEYS:
                    if isinstance(rec.get(k), str) and rec[k]:
                        rec[k] = '%s-%d' % (rec[k], i)
                value.append(rec)
        elif len(value) >= 2 and len(value) < MANY_ROWS and all(isinstance(x, str) for x in value):
            base, i = list(value), 0
            while len(value) < MANY_ROWS:
                i += 1
                value.append('%s-%d' % (base[(i - 1) % len(base)], i))
        return value
    if isinstance(value, dict):
        out = {k: extend(x, depth + 1) for k, x in value.items()}
        if 2 <= len(out) < MANY_ROWS and depth <= 3 and all(isinstance(x, dict) for x in out.values()):
            keys, i = list(out), 0
            while len(out) < MANY_ROWS:
                i += 1
                k = keys[(i - 1) % len(keys)]
                out['%s-x%d' % (k, i)] = copy.deepcopy(out[k])
        return out
    return value


def extend_route(route):
    """Playwright route: answer a GET under /api/ with the same JSON, every list extended to MANY_ROWS."""
    req = route.request
    try:
        if req.method != 'GET' or any(s in req.url for s in NOT_EXTENDED):
            return route.continue_()
        resp = route.fetch()
        body = resp.body()
        if 'json' not in resp.headers.get('content-type', '') or len(body) > 3_000_000:
            return route.fulfill(response=resp, body=body)
        try:
            data = json.loads(body)
        except ValueError:
            return route.fulfill(response=resp, body=body)
        headers = {k: v for k, v in resp.headers.items() if k.lower() not in ('content-length', 'content-encoding', 'etag')}
        return route.fulfill(status=resp.status, headers=headers, body=json.dumps(extend(data)))
    except Exception:                                   # a page that is closing: let the request go
        try:
            route.continue_()
        except Exception:
            pass


