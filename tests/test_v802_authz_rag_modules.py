#!/usr/bin/env python3
"""8.0.2: the assistant's index holds nothing of a module that is switched off.

`_kb_enabled()` and `_billing_enabled()` were `return True` since 6.0.0, when the pages' own opt-in toggles went. The module switches (`_MODULES`: Settings -> Advanced, both off by default) came after
and were never asked here. The corpus builder reads `sources.get('kb') and _kb_enabled()`, so the knowledge base's articles and the billing summary (invoices, quotes, unbilled time) went into the
index whatever the module said, and from the index into the prompt of every AI answer for a caller whom nothing limits, and to the provider when it is off the box. The SSH gateway's session records
did the same through the `firewall` source (the module is off by default too). Detections already asked its switch. The compliance posture and the SCAP results (the compliance module owns
`/api/compliance` and `/api/scap`, and it is on by default) and the open alerts that the host chunks carry (the alerts module) were read without asking theirs either; the posture, the SCAP
summary and the open alerts leave the index with their module as well.

Both helpers read the module switch now, the SSH gateway's sessions ask it, and the two sources watch the configuration file, which holds the switch: turning a module off changes the file the index
is built from, so the next rebuild no longer holds its chunks.

What this holds, JSON and SQLite:

* with a module off, `_rag_build_corpus` returns no chunk of its source, and with the module on it returns them (the control: the instrument sees the marker);
* an index that was built while the module was on drops its chunks at the next rebuild after the module is turned off (the switch is what triggers the rebuild);
* the two helpers are the module switch and nothing else;
* the ratchet: every source of the corpus builder whose data a switchable module owns asks that module's switch (the ratio is printed), or is listed with the reason.
"""
import ast
import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp())

_ROOT = Path(__file__).parent.parent
_CGI = _ROOT / 'server' / 'cgi-bin'
sys.path.insert(0, str(_CGI))

_spec = importlib.util.spec_from_file_location('api_v802_rag_modules', _CGI / 'api.py')
api = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(api)

MARK_KB = 'kb-marker-sop-zebra'
MARK_BILL = 'Overdue invoices'
MARK_GW = 'SSH gateway sessions (who reached this host'
MARK_COMPLIANCE = 'PCI DSS v4.0 compliance'
MARK_SCAP = 'SCAP-RULE-marker'
MARK_ALERT = 'ALERT-MARKER-zebra'
ALL_MARKS = (MARK_KB, MARK_BILL, MARK_GW, MARK_COMPLIANCE, MARK_SCAP, MARK_ALERT)


class TestAModuleThatIsOffContributesNoChunk(unittest.TestCase):
    def setUp(self):
        self._saved = {k: getattr(api, k) for k in ('KB_FILE', 'INVOICES_FILE', 'QUOTES_FILE', 'TIME_ENTRIES_FILE', 'SSHGW_SESSIONS_FILE', 'CONFIG_FILE', 'RAG_INDEX_FILE', 'DEVICES_FILE',
                                                    'SCAP_FILE', 'ALERTS_FILE')}
        self.tmp = Path(tempfile.mkdtemp(prefix='rp-ragmods-'))
        for k in self._saved:
            # the storage key is the file's own name: a made-up name is not the store under SQLite
            setattr(api, k, self.tmp / self._saved[k].name)
        api._invalidate_load_cache = getattr(api, '_invalidate_load_cache')
        api.save(api.KB_FILE, {'articles': [{'id': 'a1', 'title': 'Rotate the zebra', 'body': MARK_KB + ' step one', 'updated_at': 1}]})
        api.save(api.INVOICES_FILE, {'invoices': [{'id': 'i1', 'status': 'sent', 'due_ts': 5, 'number': 7, 'amount': 100}]})
        api.save(api.QUOTES_FILE, {'quotes': [{'id': 'q1', 'status': 'draft'}]})
        api.save(api.TIME_ENTRIES_FILE, {'entries': [{'id': 't1'}]})
        api.save(api.SSHGW_SESSIONS_FILE, {'sessions': [{'id': 's1', 'user': MARK_GW, 'device_id': 'web1', 'started': 1}]})
        api.save(api.DEVICES_FILE, {'web1': {'name': 'web-one', 'group': 'prod', 'os': 'Debian 12', 'last_seen': 1, 'monitored': True}})
        api.save(api.SCAP_FILE, {'web1': {'available': True, 'profile': 'standard', 'score': 71, 'pass': 10, 'fail': 4, 'failed_rules': [MARK_SCAP]}})
        api.save(api.ALERTS_FILE, {'alerts': [{'id': 'al1', 'event': 'device_offline', 'device_id': 'web1', 'severity': 'high', 'title': MARK_ALERT + ' is down', 'ts': 5}]})
        self.cfg = {'enabled': True, 'rag': {'enabled': True, 'reindex_min_interval_sec': 0,
                                             'sources': {'kb': True, 'billing': True, 'firewall': True, 'docs': False, 'live_state': True, 'compliance': True, 'scap': True}}}

    def tearDown(self):
        for k, v in self._saved.items():
            setattr(api, k, v)

    def _modules(self, **on):
        cfg = api.load(api.CONFIG_FILE) or {}
        cfg.update({'kb_enabled': False, 'billing_enabled': False, 'sshgw_enabled': False, 'compliance_enabled': False, 'alerts_enabled': False})
        cfg.update({k + '_enabled': v for k, v in on.items()})
        api.save(api.CONFIG_FILE, cfg)
        api._invalidate_load_cache(api.CONFIG_FILE)

    def _text(self, docs):
        return '\n'.join(str(d.get('text', '')) for d in docs)

    def test_with_the_modules_on_the_index_has_their_chunks(self):
        """Control: the instrument sees each marker when the module is on."""
        self._modules(kb=True, billing=True, sshgw=True, compliance=True, alerts=True)
        text = self._text(api._rag_build_corpus(self.cfg))
        for mark in ALL_MARKS:
            self.assertIn(mark, text)

    def test_with_the_modules_off_it_has_none(self):
        self._modules()
        text = self._text(api._rag_build_corpus(self.cfg))
        for mark in ALL_MARKS:
            self.assertNotIn(mark, text, 'a module that is off reached the assistant\'s index')

    def test_each_module_is_its_own_switch(self):
        for module, mark in (('kb', MARK_KB), ('billing', MARK_BILL), ('sshgw', MARK_GW), ('compliance', MARK_COMPLIANCE), ('alerts', MARK_ALERT)):
            self._modules(**{module: True})
            text = self._text(api._rag_build_corpus(self.cfg))
            self.assertIn(mark, text, module)
            for other in ALL_MARKS:
                if other != mark and not (module == 'compliance' and other == MARK_SCAP):
                    self.assertNotIn(other, text, (module, 'another module\'s chunk is in the index'))
        self._modules(compliance=True)
        self.assertIn(MARK_SCAP, self._text(api._rag_build_corpus(self.cfg)), '/api/scap is a prefix of the compliance module')

    def test_the_helpers_are_the_module_switch(self):
        self._modules(kb=True)
        self.assertTrue(api._kb_enabled())
        self.assertFalse(api._billing_enabled())
        self._modules(billing=True)
        self.assertFalse(api._kb_enabled())
        self.assertTrue(api._billing_enabled())

    def test_an_index_built_with_the_module_on_drops_its_chunks_when_the_module_goes_off(self):
        self._modules(kb=True, billing=True, compliance=True, alerts=True)
        idx = api._rag_get_index(self.cfg)
        self.assertTrue(any(MARK_KB in str(c.get('text', '')) for c in idx.docs.values()) if hasattr(idx, 'docs') and isinstance(idx.docs, dict)
                        else MARK_KB in str(idx.to_dict()))
        # the stored index is older than the change that follows
        idx.built_at -= 30
        api.save(api.RAG_INDEX_FILE, idx.to_dict())
        self._modules()                                     # the switch is turned off: the configuration file changes
        idx2 = api._rag_get_index(self.cfg)
        blob = str(idx2.to_dict())
        self.assertNotIn(MARK_KB, blob, 'the knowledge base stayed in the index after its module was turned off')
        self.assertNotIn(MARK_BILL, blob)
        self.assertNotIn(MARK_COMPLIANCE, blob)
        self.assertNotIn(MARK_SCAP, blob)
        self.assertNotIn(MARK_ALERT, blob)


# ── the ratchet ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

# a source of the corpus builder whose data a module of `_MODULES` owns, and the module
OWNED = {'tickets': 'tickets', 'kb': 'kb', 'billing': 'billing', 'provisioning': None}
LISTED = {
    'provisioning': 'its own switch (`_provisioning_enabled`), not a row of `_MODULES`',
}
STORE_MODULE = {'SSHGW_SESSIONS_FILE': 'sshgw', 'DETECTIONS_FILE': 'detections', 'KB_FILE': 'kb', 'INVOICES_FILE': 'billing', 'QUOTES_FILE': 'billing', 'TIME_ENTRIES_FILE': 'billing',
                'SCAP_FILE': 'compliance', '_compliance_facts': 'compliance', 'ALERTS_FILE': 'alerts'}


class TestEveryModuleOwnedStoreInTheCorpusAsksItsSwitch(unittest.TestCase):
    def test_every_store_a_module_owns_is_read_under_its_switch(self):
        tree = ast.parse((_CGI / 'api.py').read_text(encoding='utf-8'))
        fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == '_rag_build_corpus')
        parents = {}
        for node in ast.walk(fn):
            for child in ast.iter_child_nodes(node):
                parents[child] = node
        asked, bare = [], []
        for node in ast.walk(fn):
            if isinstance(node, ast.Name) and node.id in STORE_MODULE:
                cur, guarded = node, False
                while cur in parents:
                    cur = parents[cur]
                    test = getattr(cur, 'test', None)
                    if isinstance(cur, (ast.If, ast.IfExp)) and test is not None:
                        names = {n.id for n in ast.walk(test) if isinstance(n, ast.Name)} | {n.value for n in ast.walk(test) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
                        if names & {'_module_on', '_kb_enabled', '_billing_enabled'}:
                            guarded = True
                            break
                (asked if guarded else bare).append(node.id)
        print('\nmodule-owned stores read by the corpus builder: %d, %d under their module switch' % (len(asked) + len(bare), len(asked)), file=sys.stderr)
        self.assertEqual(sorted(set(bare)), [], 'a store that a switchable module owns is read for the assistant\'s index without asking the module\'s switch')
        self.assertTrue({'SSHGW_SESSIONS_FILE', 'DETECTIONS_FILE', 'KB_FILE', 'INVOICES_FILE', 'SCAP_FILE', '_compliance_facts', 'ALERTS_FILE'} <= set(asked))

    def test_the_two_helpers_read_the_module_switch_and_nothing_else(self):
        tree = ast.parse((_CGI / 'api.py').read_text(encoding='utf-8'))
        for name, module in (('_kb_enabled', 'kb'), ('_billing_enabled', 'billing')):
            fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == name)
            returns = [n for n in ast.walk(fn) if isinstance(n, ast.Return)]
            self.assertEqual(len(returns), 1, name)
            self.assertEqual(ast.unparse(returns[0].value), f"_module_on('{module}')", name)

    def test_the_two_sources_watch_the_configuration_file(self):
        tree = ast.parse((_CGI / 'api.py').read_text(encoding='utf-8'))
        fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == '_rag_source_files')
        text = ast.unparse(fn)
        for source in ('kb', 'billing', 'compliance', 'scap', 'live_state'):
            block = text[text.index("sources.get('%s')" % source):]
            block = block[:block.index('sources.get(', 10) if 'sources.get(' in block[10:] else len(block)]
            self.assertIn('CONFIG_FILE', block, source)


if __name__ == '__main__':
    unittest.main()
