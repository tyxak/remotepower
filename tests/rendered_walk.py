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


def blank_expressions(text):
    """`text` with every `${...}` of a JavaScript template literal blanked, innermost first: the same length and the same newlines, so a `>` inside an
    expression does not end a start tag early and a line number still counts."""
    for _ in range(4):
        text = re.sub(r'\$\{[^{}]*\}', lambda m: re.sub(r'[^\n]', 'X', m.group(0)), text)
    return text


def template_files():
    """index.html and every app*.js: the files that hold the markup the product draws."""
    return [_INDEX] + sorted((_INDEX.parent / 'static' / 'js').glob('app*.js'))


def control_signatures():
    """{(tag, type, classes): (how many tags, 'file:line' of the first)} for every <input>, <select> and <textarea> the templates can draw.

    `classes` is the sorted tuple of the class names the tag names outright (a name made by an expression is left out), `type` is the input's type
    (`text` when it has none, the tag name for a select and a textarea). A page walk reads the controls the demo seed draws; a control that
    only a rare state draws, or that sits outside the page (the sidebar search, the filter of a drawer section) has a signature here."""
    out = {}
    for f in template_files():
        text = f.read_text(encoding='utf-8')
        if f.suffix == '.js':
            text = blank_expressions(text)
        for m in re.finditer(r'<(input|select|textarea)\b([^>]*)>', text):
            tag, attrs = m.group(1), m.group(2)
            tm = re.search(r'\btype="([^"]*)"', attrs)
            typ = tm.group(1) if tm else ('text' if tag == 'input' else tag)
            cm = re.search(r'\bclass="([^"]*)"', attrs)
            classes = tuple(sorted(c for c in (cm.group(1).split() if cm else []) if re.fullmatch(r'[A-Za-z_][\w-]*', c) and not re.fullmatch(r'X+', c)))
            sig = (tag, typ, classes)
            n, where = out.get(sig, (0, '%s:%d' % (f.name, text[:m.start()].count('\n') + 1)))
            out[sig] = (n + 1, where)
    return out


def _names(attrs):
    cm = re.search(r'\bclass="([^"]*)"', attrs)
    return tuple(c for c in (cm.group(1).split() if cm else []) if re.fullmatch(r'[A-Za-z_][\w-]*', c) and not re.fullmatch(r'X+', c))


def button_cell_signatures():
    """{(td classes, ((tag, classes), ...), (glue, ...)): (how many runs, 'file:line' of the first)} for every run of two or more buttons side by side in a <td>.

    A `glue` is '' when nothing stands between two buttons and ' ' when only white space does (the template put a newline or a space there). A run ends at anything
    else (text, a badge, a menu): the rule is about two buttons next to each other. A cell whose buttons come from a variable (`<td>${buttons}</td>`) has no buttons in
    the template, and the rendered walk reads it when the demo draws it."""
    out = {}
    for f in template_files():
        text = f.read_text(encoding='utf-8')
        if f.suffix == '.js':
            text = blank_expressions(text)
        for m in re.finditer(r'<td\b([^>]*)>(.*?)</td>', text, flags=re.S):
            body, tds = m.group(2), _names(m.group(1))
            found = [b for b in re.finditer(r'<(button|a)\b([^>]*)>.*?</\1>', body, flags=re.S)
                     if b.group(1) == 'button' or any(c.startswith('btn') for c in _names(b.group(2)))]
            runs, run = [], []
            for i, b in enumerate(found):
                glue = None
                if run:
                    between = body[found[i - 1].end():b.start()]
                    glue = '' if between == '' else (' ' if between.strip() == '' else None)
                if run and glue is not None:
                    run.append((b, glue))
                else:
                    if len(run) >= 2:
                        runs.append(run)
                    run = [(b, None)]
            if len(run) >= 2:
                runs.append(run)
            for r in runs:
                key = (tds, tuple((b.group(1), _names(b.group(2))) for b, _ in r), tuple(g for _, g in r[1:]))
                n, where = out.get(key, (0, '%s:%d' % (f.name, text[:m.start()].count('\n') + 1)))
                out[key] = (n + 1, where)
    return out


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


