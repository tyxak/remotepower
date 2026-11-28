"""RemotePower DMARC posture monitor — Flavor 1 (DNS only).

Reads the published email-authentication TXT records for a domain and grades
them. NO mailbox / SMTP needed — pure DNS:

  - DMARC: ``_dmarc.<domain>``          → policy (none/quarantine/reject), pct, rua
  - SPF:   ``<domain>`` TXT ``v=spf1``   → the ``all`` qualifier (-all hard / ~all soft)
  - DKIM:  ``<selector>._domainkey.<domain>``  (only when a selector is configured)

Uses dnspython (already a dependency for the DANE/TLSA checker). The PARSE
functions are split from the DNS query so they unit-test on
synthetic record strings without touching the network.
"""

import re
import time

DNS_TIMEOUT = 5.0


def _txt_records(name):
    """TXT strings for ``name``. NXDOMAIN / NoAnswer → ``[]`` (a *missing* record
    is a finding, not an error). Real lookup failures (timeout / SERVFAIL) raise."""
    import dns.resolver
    r = dns.resolver.Resolver()
    r.lifetime = DNS_TIMEOUT
    r.timeout = DNS_TIMEOUT
    try:
        ans = r.resolve(name, 'TXT')
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    out = []
    for rdata in ans:
        try:
            s = b''.join(rdata.strings).decode('utf-8', 'replace')
        except Exception:
            s = str(rdata).strip('"')
        out.append(s)
    return out


def _parse_tags(s):
    """Split a ``k=v; k2=v2`` record into a lowercased-key dict."""
    out = {}
    for part in s.split(';'):
        if '=' in part:
            k, v = part.split('=', 1)
            out[k.strip().lower()] = v.strip()
    return out


def _int(v, default):
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def parse_dmarc(records):
    """Return the parsed v=DMARC1 record (or ``{}`` if none present)."""
    for s in records:
        if s.strip().lower().startswith('v=dmarc1'):
            tags = _parse_tags(s)
            return {
                'record':           s.strip()[:512],
                'policy':           str(tags.get('p') or '').lower(),
                'subdomain_policy': str(tags.get('sp') or '').lower(),
                'pct':              _int(tags.get('pct'), 100),
                'rua':              str(tags.get('rua', ''))[:512],
                'ruf':              str(tags.get('ruf', ''))[:512],
                'aspf':             (tags.get('aspf') or 'r').lower(),
                'adkim':            (tags.get('adkim') or 'r').lower(),
            }
    return {}


def parse_spf(records):
    """Return ``{record, all[, redirect]}`` for the v=spf1 record (``all`` is -/~/?/+/'').

    8.0.2: read term by term. The record was searched for the text `-all` anywhere in it, so `include:mail-all.example.net +all` read as a hard fail (the `-all` of a host name) and graded ok
    although `+all` lets anyone send, and `v=spf1 redirect=_spf.example.net`, which delegates the whole record, read as having no `all` and graded weak. The qualifier is that of the
    first `all` term (the terms after it are never reached), a bare `all` is `+all`, and a record that only redirects names the target and is not graded for `all`."""
    for s in records:
        if s.strip().lower().startswith('v=spf1'):
            qual, redirect = '', ''
            for term in s.strip().lower().split()[1:]:
                m = re.fullmatch(r'([~\-+?]?)all', term)
                if m:
                    qual = m.group(1) or '+'
                    break
                if term.startswith('redirect=') and not redirect:
                    redirect = term[len('redirect='):][:253]
            out = {'record': s.strip()[:512], 'all': qual}
            if redirect and not qual:
                out['redirect'] = redirect
            return out
    return {}


def parse_dkim(records):
    """Return ``{record, present}`` — present iff a public key (p=) is published."""
    for s in records:
        low = s.strip().lower()
        if low.startswith('v=dkim1') or 'p=' in low:
            tags = _parse_tags(s)
            return {'record': s.strip()[:256], 'present': bool(tags.get('p'))}
    return {}


def grade(dmarc, spf, dkim, dkim_checked, pct_min=100):
    """Grade the posture → (status, reasons).

    status:  'ok'   — enforcing (p=quarantine/reject), rua set, SPF -all/~all
             'weak' — enforcing but with gaps
             'fail' — not enforcing (no DMARC, or p=none) → domain is spoofable
    """
    reasons = []
    if not dmarc:
        reasons.append('no DMARC record')
    else:
        p = dmarc.get('policy')
        if p not in ('quarantine', 'reject'):
            reasons.append(f"DMARC policy '{p or 'none'}' — monitoring only, not enforcing")
        if dmarc.get('pct', 100) < pct_min:
            reasons.append(f"DMARC pct={dmarc['pct']} (not all mail enforced)")
        if not dmarc.get('rua'):
            reasons.append('no aggregate-report (rua) address')
    if not spf:
        reasons.append('no SPF record')
    elif spf.get('redirect') and not spf.get('all'):
        pass                                  # 8.0.2: the record hands the whole policy to another domain's; its `all` is not this record's to grade
    elif spf.get('all') not in ('-', '~'):
        reasons.append(f"SPF all-qualifier '{spf.get('all') or '?'}' (use -all or ~all)")
    if dkim_checked and not dkim.get('present'):
        reasons.append('DKIM selector has no key published')

    if not reasons:
        return 'ok', []
    if (not dmarc) or (dmarc.get('policy') not in ('quarantine', 'reject')):
        return 'fail', reasons
    return 'weak', reasons


def check_domain(domain, dkim_selector='', pct_min=100):
    """Full posture check for one domain. Never raises — DNS failures become
    per-record ``errors`` entries; missing records are graded, not errored."""
    out = {
        'domain': domain, 'dkim_selector': dkim_selector or '',
        'checked_at': int(time.time()),
        'dmarc': {}, 'spf': {}, 'dkim': {}, 'errors': {},
        'status': 'unknown', 'reasons': [],
    }
    try:
        out['dmarc'] = parse_dmarc(_txt_records('_dmarc.' + domain))
    except Exception as e:
        out['errors']['dmarc'] = str(e)[:120]
    try:
        out['spf'] = parse_spf(_txt_records(domain))
    except Exception as e:
        out['errors']['spf'] = str(e)[:120]
    dkim_checked = bool(dkim_selector)
    if dkim_checked:
        try:
            out['dkim'] = parse_dkim(_txt_records(f'{dkim_selector}._domainkey.{domain}'))
        except Exception as e:
            out['errors']['dkim'] = str(e)[:120]
    if out['errors']:
        # 8.0.2: a lookup that failed (a timeout, SERVFAIL) left the record empty, and `grade` read an empty record as a missing one: "no DMARC record", fail, and the compliance
        # controls then said the domain was spoofable because a resolver was slow. The record is not known, so the result says so and names the lookups that failed.
        out['status'] = 'unknown'
        out['reasons'] = [f'the {name.upper()} lookup failed: {msg}' for name, msg in sorted(out['errors'].items())]
        return out
    out['status'], out['reasons'] = grade(out['dmarc'], out['spf'], out['dkim'], dkim_checked, pct_min)
    return out


_DOMAIN_RE = re.compile(r'^(?=.{1,253}$)([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}$')
_SELECTOR_RE = re.compile(r'^[A-Za-z0-9._-]{1,128}$')


# ── DMARC aggregate (RUA) report ingestion ───────────────────────────────────
# Reports arrive as email attachments (.xml.gz / .zip / .xml). They are
# SEMI-UNTRUSTED — anyone can email the RUA address — so the XML parse is
# DOCTYPE/ENTITY-guarded (XXE / billion-laughs) and the decompression is capped.

# Decompression-bomb cap. 8.0.2: it was 50 MB, and the parse built the whole element tree of what it was given, so memory followed the unpacked size, not the size of the mail
# (8 MB of tiny elements, 7.9 KB gzipped, took 187 MB; the old cap allowed about six times that). A real aggregate report is well under 1 MB; the cap is 5 MB, and the parse below keeps
# no more of the tree than the record it is reading.
MAX_REPORT_XML_BYTES = 5 * 1024 * 1024
MAX_REPORT_RECORDS = 5000


def extract_report_xml(data, filename=''):
    """Decompress a DMARC report attachment → XML bytes. Handles .gz / .zip /
    plain .xml; caps the decompressed size. Returns b'' on anything unexpected."""
    import gzip as _gzip
    import io as _io
    import zipfile as _zipfile
    name = (filename or '').lower()
    try:
        if name.endswith('.gz') or data[:2] == b'\x1f\x8b':
            with _gzip.GzipFile(fileobj=_io.BytesIO(data)) as gz:
                return gz.read(MAX_REPORT_XML_BYTES + 1)[:MAX_REPORT_XML_BYTES]
        if name.endswith('.zip') or data[:2] == b'PK':
            with _zipfile.ZipFile(_io.BytesIO(data)) as zf:
                for zi in zf.infolist():
                    if zi.filename.lower().endswith('.xml'):
                        if zi.file_size > MAX_REPORT_XML_BYTES:   # declared size guard
                            return b''
                        with zf.open(zi) as f:
                            return f.read(MAX_REPORT_XML_BYTES + 1)[:MAX_REPORT_XML_BYTES]
                return b''
        if name.endswith('.xml') or data.lstrip()[:5] == b'<?xml' or b'<feedback' in data[:256]:
            return data[:MAX_REPORT_XML_BYTES]
    except Exception:
        return b''
    return b''


def parse_aggregate_report(xml_bytes):
    """Parse a DMARC aggregate (RUA) report → {meta, records, summary} or None.
    Refuses XML carrying a DOCTYPE/ENTITY (XXE / entity-expansion) before parsing,
    since the bytes came from an email attachment."""
    if not xml_bytes:
        return None
    import xml.etree.ElementTree as ET  # nosemgrep: use-defused-xml -- parses via safe_xml.fromstring (whole-buffer DTD/entity refusal)
    import safe_xml
    # v5.5.0 (M1): DMARC reports are deliverable by any unauthenticated sender
    # (RUA addresses are public), so a billion-laughs (internal entity expansion)
    # DoS is a real threat. safe_xml scans the WHOLE buffer for a DTD/entity and
    # refuses it before parsing — the shared guard (v6.1.2) that also fixed the
    # 4 KB-window bypass in cloud_import; the buffer is already size-capped at
    # ingestion.
    if safe_xml.has_dtd(xml_bytes):
        return None
    import io as _io

    def _t(el, tag, default=''):
        if el is None:
            return default
        f = el.find(tag)
        return (f.text or '').strip() if (f is not None and f.text) else default

    # 8.0.2: streamed. The tree of the whole document was built and the first 5000 records sliced out of it afterwards, so a crafted report cost memory in proportion to its
    # unpacked size. Each element that ends directly under the root is read when it ends and then dropped from the tree, and the parse stops at the 5000th record.
    meta_el = pol_el = None
    records = []
    total = passed = failed = 0
    root = None
    depth = 0
    try:
        for event, el in ET.iterparse(_io.BytesIO(xml_bytes), events=('start', 'end')):
            if event == 'start':
                depth += 1
                if root is None:
                    root = el
                    if root.tag.rsplit('}', 1)[-1] != 'feedback':
                        return None
                continue
            depth -= 1
            if depth != 1:
                continue                      # a child of a child: kept until its parent ends
            tag = el.tag.rsplit('}', 1)[-1]
            if tag == 'report_metadata':
                meta_el = el
                continue                      # read below, after the loop; kept (a few elements)
            if tag == 'policy_published':
                pol_el = el
                continue
            if tag == 'record':
                row = el.find('row')
                pe = row.find('policy_evaluated') if row is not None else None
                cnt = _int(_t(row, 'count'), 0)
                dkim = _t(pe, 'dkim').lower()
                spf = _t(pe, 'spf').lower()
                aligned = (dkim == 'pass' or spf == 'pass')   # DMARC passes if either aligns
                records.append({
                    'source_ip':   _t(row, 'source_ip')[:45],
                    'count':       cnt,
                    'disposition': _t(pe, 'disposition').lower(),
                    'dkim':        dkim,
                    'spf':         spf,
                    'header_from': _t(el.find('identifiers'), 'header_from')[:253],
                    'pass':        aligned,
                })
                total += cnt
                if aligned:
                    passed += cnt
                else:
                    failed += cnt
                if len(records) >= MAX_REPORT_RECORDS:
                    break
            el.clear()                        # records and everything else that is not the metadata: dropped as soon as it was read
            root.remove(el)
    except (ET.ParseError, ValueError):
        return None
    if root is None or root.tag.rsplit('}', 1)[-1] != 'feedback':
        return None
    dr = meta_el.find('date_range') if meta_el is not None else None
    meta = {
        'org_name':   _t(meta_el, 'org_name')[:128],
        'report_id':  _t(meta_el, 'report_id')[:128],
        'domain':     _t(pol_el, 'domain')[:253],
        'policy':     _t(pol_el, 'p').lower(),
        'date_begin': _int(_t(dr, 'begin'), 0),
        'date_end':   _int(_t(dr, 'end'), 0),
    }
    return {
        'meta': meta,
        'records': records,
        'summary': {'total': total, 'pass': passed, 'fail': failed, 'sources': len(records)},
    }


def parse_target(body):
    """Validate an add request → ``{domain, dkim_selector, label}`` or ``None``."""
    if not isinstance(body, dict):
        return None
    domain = str(body.get('domain', '')).strip().lower().rstrip('.')
    if not _DOMAIN_RE.match(domain):
        return None
    selector = str(body.get('dkim_selector', '')).strip()
    if selector and not _SELECTOR_RE.match(selector):
        return None
    label = str(body.get('label', ''))[:80]
    return {'domain': domain, 'dkim_selector': selector, 'label': label}
