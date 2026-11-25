#!/usr/bin/env python3
"""The autonomy action catalog has to agree with four things it does not own.

The catalog is three tables in two files — `ACTION_CLASSES` in autonomy.py,
`_EVENT_ACTIONS` and `_ACTION_COMMANDS` in autonomy_ops_handlers.py — and every
one of them refers to something defined somewhere else entirely: event names
live in api.py's `EVENT_REGISTRY`, the payload keys a template can read are
fixed by `_record_alert`'s whitelist, and which command verbs a platform's
agent actually implements is `_VERB_OS_SUPPORT`. Nothing links them, so each
pairing is a place the tables can quietly stop being true.

They already had. The first version of `_EVENT_ACTIONS` had six rows and FOUR
of the event names did not exist — `unit_failed`, `container_down`, `disk_low`,
`inode_low` are not in the registry, so those rows could never match an alert.
The loop looked six-wide and was two-wide, and no test noticed, because a map
whose keys are never looked up produces no error at all. That is the same
invented-name class CLAUDE.md records for the chart annotations, reached again
by the same route: writing a plausible name instead of reading one.

What each check here buys, and the failure it prevents:

* **Event names are real.** Otherwise a mapping is decoration.
* **Actions are known and reachable.** An action class no event maps to is a
  checkbox in the allow-list that can never do anything — the mirror image of
  the above, and it looks like a feature.
* **Every parameter can actually arrive.** `_record_alert` stores a whitelisted
  subset of the payload, so a template reading `{pool}` when no whitelisted
  alias carries a pool would refuse on every alert forever. The refusal is
  correct and the action is still dead.
* **Templates match the platform column.** `svc:` is Linux and Windows; `ps:`
  is Windows only. An action declaring `darwin` while its command is `svc:`
  would send macOS a verb its agent ignores — which returns success, so the
  receipt would say it acted.
"""
import importlib.util
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-acat-'))

_ROOT = Path(__file__).resolve().parent.parent
_CGI = _ROOT / 'server' / 'cgi-bin'
sys.path.insert(0, str(_CGI))

_spec = importlib.util.spec_from_file_location('api_acat', _CGI / 'api.py')
api = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(api)

import autonomy  # noqa: E402

_OPS = _CGI / 'autonomy_ops_handlers.py'
_ops_src = _OPS.read_text(encoding='utf-8')
_ops_spec = importlib.util.spec_from_file_location('autonomy_ops_acat', _OPS)
ops = importlib.util.module_from_spec(_ops_spec)
_ops_spec.loader.exec_module(ops)
# The module reaches api globals through the `A.` proxy, which is None until
# bound. Without this every helper below raises AttributeError on None, which
# reads as a broken helper rather than an unbound module.
ops.bind(vars(api))

_FAMILIES = ('linux', 'windows', 'darwin')


def _all_ladders():
    """(event, ladder) for BOTH mapping tables.

    v7.0.2 added `_EVENT_ACTIONS_BY`, where an event maps through a payload
    field — `metric_critical` is one alert for seven different resources and the
    remedy for a full filesystem is not the remedy for CPU saturation. Every
    check in this file has to see it, or the gate's population silently excludes
    a whole class of mappings, which is the failure this file exists to prevent
    one level up.
    """
    out = [(ev, tuple(ladder)) for ev, ladder in ops._EVENT_ACTIONS.items()]
    for ev, (_field, table) in ops._EVENT_ACTIONS_BY.items():
        for ladder in table.values():
            out.append((ev, tuple(ladder)))
    return out


def _alert_payload_whitelist():
    """The keys `_record_alert` copies onto a stored alert.

    Read out of the source because it is a literal tuple inside the function —
    there is no runtime accessor, and hand-copying it here is how it would go
    stale the first time somebody whitelists a new field.

    Paren-matched rather than regex-bounded: the tuple runs to ~60 lines with
    explanatory comments in it, several containing a `)`, so a non-greedy
    `\\((.*?)\\):` stops two thirds of the way through and silently returns a
    SHORTER whitelist — which would make the alias check below pass for keys
    that are on it and fail for keys that are, too.
    """
    import inspect
    src = inspect.getsource(api._record_alert)
    i = src.index('for key in (')
    j = i + len('for key in (') - 1
    depth = 0
    for k in range(j, len(src)):
        if src[k] == '(':
            depth += 1
        elif src[k] == ')':
            depth -= 1
            if depth == 0:
                return set(re.findall(r"'([a-z_0-9]+)'", src[j:k]))
    raise AssertionError('the _record_alert whitelist tuple did not close')


def _templates_for(action):
    """(family, template) for every family this action declares."""
    out = []
    for fam in autonomy.ACTION_CLASSES[action].get('platforms') or ():
        out.append((fam, ops._command_for(action, fam)))
    return out


def _verb_of(tmpl):
    """The command verb a template will send, in _VERB_OS_SUPPORT's terms."""
    s = tmpl[5:] if tmpl.startswith('exec:') else tmpl
    if tmpl.startswith('exec:'):
        return 'exec:'
    verb = next((k for k in api._VERB_OS_SUPPORT
                 if k.endswith(':') and s.startswith(k)), None)
    if verb:
        return verb
    base = s.split(':', 1)[0]
    return base if base in api._VERB_OS_SUPPORT else base


class TestTheInstrumentsWork(unittest.TestCase):
    """Every assertion below is "this set is empty". A parse that returns
    nothing produces the same result and means the opposite."""

    def test_the_registry_loaded(self):
        self.assertGreater(len(api.EVENT_REGISTRY), 100)

    def test_the_tables_loaded(self):
        self.assertGreater(len(autonomy.ACTION_CLASSES), 15)
        self.assertGreater(len(ops._EVENT_ACTIONS), 15)
        self.assertGreater(len(ops._ACTION_COMMANDS), 15)
        self.assertTrue(ops._EVENT_ACTIONS_BY)

    def test_the_ladder_enumeration_sees_both_tables(self):
        """Control: every check below asserts a set is empty, and an
        enumeration that misses a table produces the same empty set."""
        events = {ev for ev, _l in _all_ladders()}
        self.assertGreaterEqual(events, set(ops._EVENT_ACTIONS))
        self.assertGreaterEqual(events, set(ops._EVENT_ACTIONS_BY))
        acts = {a for _e, ladder in _all_ladders() for a in ladder}
        self.assertIn('create_zfs_snapshot', acts,
                      'an action reachable only through the discriminated table '
                      'is invisible to this enumeration')

    def test_the_payload_whitelist_parsed(self):
        wl = _alert_payload_whitelist()
        self.assertGreater(len(wl), 40, f'whitelist parse returned {len(wl)}')
        for known in ('unit', 'container', 'name', 'path'):
            self.assertIn(known, wl)

    def test_the_verb_table_is_there(self):
        self.assertIn('svc:', api._VERB_OS_SUPPORT)
        self.assertEqual(_verb_of('svc:restart:{unit}'), 'svc:')
        self.assertEqual(_verb_of('exec:journalctl --vacuum-time=3d'), 'exec:')
        self.assertEqual(_verb_of('reboot'), 'reboot')


class TestEveryEventNameIsReal(unittest.TestCase):

    def test_no_invented_events(self):
        bad = sorted({e for e, _l in _all_ladders() if e not in api.EVENT_REGISTRY})
        self.assertEqual(
            bad, [],
            'these are not EVENT_REGISTRY names, so no alert will ever carry '
            'them and the mapping is decoration:\n'
            + '\n'.join('  ' + b for b in bad))

    def test_the_mapped_events_can_reach_the_alert_inbox(self):
        """An event with no `severity` in the registry never becomes an alert
        row, and the loop only reads open alerts — so mapping it is the same
        dead end one layer down."""
        unreachable = sorted(
            {e for e, _l in _all_ladders()
             if 'severity' not in (api.EVENT_REGISTRY.get(e) or {})})
        self.assertEqual(
            unreachable, [],
            'these events never land in the alerts store, so the autonomy '
            'sweep cannot see them:\n' + '\n'.join('  ' + u for u in unreachable))


class TestEveryActionIsKnownAndReachable(unittest.TestCase):

    def test_mapped_actions_exist(self):
        bad = sorted({a for _e, ladder in _all_ladders() for a in ladder
                      if a not in autonomy.ACTION_CLASSES})
        self.assertEqual(bad, [], f'unknown action classes: {bad}')

    def test_every_action_class_is_reachable_from_some_event(self):
        used = {a for _e, ladder in _all_ladders() for a in ladder}
        orphans = sorted(set(autonomy.ACTION_CLASSES) - used)
        self.assertEqual(
            orphans, [],
            'these action classes appear in the allow-list UI but no event '
            'maps to them, so ticking the box can never do anything:\n'
            + '\n'.join('  ' + o for o in orphans))

    def test_ladders_have_no_duplicates(self):
        for event, ladder in _all_ladders():
            self.assertEqual(len(set(ladder)), len(ladder), event)

    def test_every_class_declares_a_known_group(self):
        """The allow-list renders and filters by group; a class with an
        unknown one would land in no section and be invisible on the page."""
        known = {g for g, _label in autonomy.ACTION_GROUPS}
        bad = sorted(f"{n}: {s.get('group')!r}" for n, s in
                     autonomy.ACTION_CLASSES.items() if s.get('group') not in known)
        self.assertEqual(bad, [], '\n'.join(bad))

    def test_every_class_declares_its_platforms(self):
        for name, spec in autonomy.ACTION_CLASSES.items():
            plats = spec.get('platforms')
            self.assertTrue(plats, f'{name} declares no platforms')
            for p in plats:
                self.assertIn(p, _FAMILIES, f'{name}: unknown family {p}')

    def test_every_class_has_a_label(self):
        for name, spec in autonomy.ACTION_CLASSES.items():
            self.assertTrue((spec.get('label') or '').strip(),
                            f'{name} has no label for the allow-list')


class TestEveryTemplateCanBeFilled(unittest.TestCase):

    def test_each_parameter_has_an_alias_the_alert_can_carry(self):
        wl = _alert_payload_whitelist()
        bad = []
        for action in autonomy.ACTION_CLASSES:
            for _fam, tmpl in _templates_for(action):
                for field in re.findall(r'\{(\w+)\}', tmpl):
                    if field == 'runtime':
                        continue          # resolved from the containers store
                    aliases = ops._ACTION_PARAMS.get(field, (field,))
                    if not any(a in wl for a in aliases):
                        bad.append(f'{action}: {{{field}}} <- {aliases}')
        self.assertEqual(
            sorted(set(bad)), [],
            'no alias for these parameters survives _record_alert\'s payload '
            'whitelist, so the action refuses with missing_parameter on every '
            'alert, forever:\n' + '\n'.join('  ' + b for b in sorted(set(bad))))

    def test_the_only_template_less_action_is_the_documented_one(self):
        missing = sorted(a for a in autonomy.ACTION_CLASSES
                         if not ops._ACTION_COMMANDS.get(a))
        self.assertEqual(
            missing, ['rotate_credential'],
            'an action with no command template refuses with '
            'no_command_template on every alert. rotate_credential does so '
            'deliberately (rotation is a server-side vault operation, not a '
            'host command); anything else here is an oversight.')

    def test_the_upgrade_sentinel_resolves(self):
        """`patch` on Linux defers to api.py's vetted upgrade script rather
        than carrying its own copy. If the sentinel stopped resolving, the
        command would be the literal string '@upgrade'."""
        cmd = ops._command_for('patch', 'linux')
        self.assertTrue(cmd.startswith('exec:'), cmd[:40])
        self.assertNotIn('@upgrade', cmd)
        self.assertGreater(len(cmd), 60, 'the upgrade script did not resolve')


class TestTemplatesMatchTheDeclaredPlatforms(unittest.TestCase):

    def test_every_declared_platform_has_a_template(self):
        for action in autonomy.ACTION_CLASSES:
            if action == 'rotate_credential':
                continue
            for fam, tmpl in _templates_for(action):
                self.assertTrue(
                    tmpl, f'{action} claims to support {fam} but has no '
                          f'command template for it')

    def test_no_template_uses_a_verb_that_platform_lacks(self):
        bad = []
        for action in autonomy.ACTION_CLASSES:
            for fam, tmpl in _templates_for(action):
                if not tmpl:
                    continue
                verb = _verb_of(tmpl)
                sup = api._VERB_OS_SUPPORT.get(verb)
                if sup is not None and fam not in sup:
                    bad.append(f'{action} on {fam}: {verb} is {sup}')
        self.assertEqual(
            sorted(bad), [],
            'the agent on that platform does not implement the verb, and an '
            'unknown verb comes back as success having done nothing:\n'
            + '\n'.join('  ' + b for b in sorted(bad)))

    def test_no_template_is_a_bare_shell_line(self):
        """Everything must go through the command grammar. A raw shell string
        is what the first version shipped, and it bypasses both the platform
        table and _command_block_reason's maintenance/quarantine/audit gates."""
        known = tuple(sorted(api._VERB_OS_SUPPORT)) + ('exec:', 'reboot',
                                                       'shutdown', 'upgrade')
        for action in autonomy.ACTION_CLASSES:
            for fam, tmpl in _templates_for(action):
                if not tmpl:
                    continue
                self.assertTrue(
                    tmpl.startswith(known),
                    f'{action} on {fam} is a raw shell line, not a command '
                    f'verb: {tmpl[:60]!r}')


class TestTheRefusalsAreDeclared(unittest.TestCase):
    """decide() asserts its reason is in REASONS, so an undeclared one is an
    AssertionError at runtime rather than a bad receipt — but only on the path
    that hits it. Pin them here instead."""

    def test_the_new_reasons_exist(self):
        for r in ('unsupported_platform', 'missing_parameter',
                  'no_command_template'):
            self.assertIn(r, autonomy.REASONS)

    def test_an_unsupported_platform_refuses(self):
        pol = autonomy.normalize_policy({'mode': 'enabled',
                                         'allowed_actions': ['restart_timer'],
                                         'max_blast_radius': 99})
        d = autonomy.decide(action='restart_timer', policy=pol,
                            module_enabled=True, tenant_ok=True,
                            radius={'score': 0}, precedent_samples=9,
                            precedent_conf=1.0, os_family='darwin')
        self.assertEqual(d.verdict, autonomy.REFUSE)
        self.assertEqual(d['reason'], 'unsupported_platform')

    def test_a_supported_platform_does_not(self):
        """Control: without this, the assertion above would also pass if
        decide() refused everything."""
        pol = autonomy.normalize_policy({'mode': 'enabled',
                                         'allowed_actions': ['restart_timer'],
                                         'max_blast_radius': 99,
                                         'require_window': False})
        d = autonomy.decide(action='restart_timer', policy=pol,
                            module_enabled=True, tenant_ok=True,
                            radius={'score': 0}, precedent_samples=9,
                            precedent_conf=1.0, os_family='linux')
        self.assertEqual(d.verdict, autonomy.ACT)

    def test_a_plan_problem_refuses_with_its_own_reason(self):
        pol = autonomy.normalize_policy({'mode': 'enabled',
                                         'allowed_actions': ['restart_service'],
                                         'max_blast_radius': 99})
        d = autonomy.decide(action='restart_service', policy=pol,
                            module_enabled=True, tenant_ok=True,
                            radius={'score': 0}, precedent_samples=9,
                            precedent_conf=1.0, os_family='linux',
                            plan_problem='missing_parameter')
        self.assertEqual(d.verdict, autonomy.REFUSE)
        self.assertEqual(d['reason'], 'missing_parameter')


class TestParameterResolution(unittest.TestCase):

    def test_a_unit_comes_out_of_the_payload(self):
        cmd, prob = ops._resolve_params('svc:restart:{unit}',
                                        {'unit': 'nginx.service'}, 'd1')
        self.assertIsNone(prob)
        self.assertEqual(cmd, 'svc:restart:nginx.service')

    def test_the_device_name_is_not_a_fallback_for_a_resource(self):
        """`name` used to be an alias for {unit}, {container}, {process},
        {mount} and {pool}. Every payload in this codebase uses `name` for the
        DEVICE, so the fallback meant: when the alert does not say which unit,
        restart a unit named after the host. Two mappings shipped doing that.

        Refusing is the honest outcome — the receipt says missing_parameter
        instead of claiming an action against the wrong target.
        """
        for tmpl in ('svc:restart:{unit}', 'container:docker:restart:{container}',
                     'exec:pkill -TERM -x -- {process}',
                     'exec:mount -o remount,rw -- {mount}',
                     'exec:zpool scrub -- {pool}'):
            cmd, prob = ops._resolve_params(tmpl, {'name': 'web01'}, 'd1')
            self.assertEqual(prob, 'missing_parameter', tmpl)
            self.assertEqual(cmd, '', tmpl)

    def test_a_real_alias_still_works(self):
        """Control: the aliases that name the RESOURCE still resolve, or the
        assertions above would pass with parameter resolution simply broken."""
        cmd, prob = ops._resolve_params('exec:zpool scrub -- {pool}',
                                        {'pool': 'tank'}, 'd1')
        self.assertIsNone(prob)
        self.assertEqual(cmd, 'exec:zpool scrub -- tank')
        cmd, prob = ops._resolve_params('exec:mount -o remount,rw -- {mount}',
                                        {'paths': ['/srv']}, 'd1')
        self.assertIsNone(prob)
        self.assertEqual(cmd, 'exec:mount -o remount,rw -- /srv')

    def test_an_ambiguous_list_refuses(self):
        """`readonly_fs` can report several paths. Acting on the first would
        leave the rest broken while the receipt claimed a fix."""
        cmd, prob = ops._resolve_params('exec:mount -o remount,rw -- {mount}',
                                        {'paths': ['/srv', '/var']}, 'd1')
        self.assertEqual(prob, 'missing_parameter')
        self.assertEqual(cmd, '')

    def test_a_curated_default_fills_a_payload_that_names_nothing(self):
        """win_update_stopped never names the service because there is only one
        of it. The default is a constant in the module, never alert data."""
        self.assertEqual(ops._EVENT_PARAM_DEFAULTS['win_update_stopped']['unit'],
                         'wuauserv')
        plan = ops._build_plan({'event': 'win_update_stopped', 'payload': {}},
                               'start_service', {'os': 'Windows Server 2022'},
                               'd1', {'score': 0}, '')
        self.assertIsNone(plan['problem'], plan)
        self.assertEqual(plan['command'], 'svc:start:wuauserv')

    def test_a_missing_name_refuses_instead_of_emitting_a_stub(self):
        """The bug this replaces: an empty unit produced `svc:restart:` — a
        malformed command the agent rejects, reported as an action taken."""
        cmd, prob = ops._resolve_params('svc:restart:{unit}', {}, 'd1')
        self.assertEqual(prob, 'missing_parameter')
        self.assertEqual(cmd, '')

    def test_a_colon_in_a_name_refuses(self):
        """The wire format is colon-delimited, so a name containing one would
        re-split into a different action."""
        cmd, prob = ops._resolve_params('svc:restart:{unit}',
                                        {'unit': 'a:stop:b'}, 'd1')
        self.assertEqual(prob, 'missing_parameter')
        self.assertEqual(cmd, '')

    def test_no_template_says_so(self):
        cmd, prob = ops._resolve_params('', {'unit': 'x'}, 'd1')
        self.assertEqual(prob, 'no_command_template')
        self.assertEqual(cmd, '')

    def test_a_parameterless_template_passes_through(self):
        cmd, prob = ops._resolve_params('exec:fstrim -av', {}, 'd1')
        self.assertIsNone(prob)
        self.assertEqual(cmd, 'exec:fstrim -av')


class TestAParameterCannotBecomeAShellCommand(unittest.TestCase):
    """The one place remote data reaches a command line.

    Several templates are `exec:` verbs, which the agent runs through a SHELL.
    The parameter is filled from the ALERT PAYLOAD, which is agent-reported
    data. `_sanitize_str` — the helper the first version relied on — only trims
    and truncates; it removes no shell metacharacter, so `process` = `x; id`
    would have produced `exec:pkill -TERM -x -- x; id`.

    Nothing was exploitable, because this build never dispatches the command it
    plans. It was one wiring commit away from being an injection path from
    agent-reported data into a root shell, which is exactly the kind of thing
    that should be closed while it is still theoretical.

    The guard is an ALLOWLIST. A denylist of shell characters is a list somebody
    has to keep complete, and the set of legitimate values here is small and
    known: unit names, container names, process names, mount paths, pool names.
    """

    HOSTILE = [
        'x; id', 'x && id', 'x | id', 'x`id`', 'x$(id)', 'x\nid', 'x id',
        "x'y", 'x"y', 'x>out', 'x<in', 'x*', 'x?', 'x!', 'x\\y', 'x&', 'x;',
        '../../etc/passwd\x00', 'a:stop:sshd', '-rf', '--force',
    ]

    def test_every_hostile_value_is_refused(self):
        for bad in self.HOSTILE:
            cmd, prob = ops._resolve_params(
                'exec:pkill -TERM -x -- {process}', {'process': bad}, 'd1')
            self.assertEqual(prob, 'missing_parameter', f'{bad!r} was accepted')
            self.assertEqual(cmd, '', f'{bad!r} produced {cmd!r}')

    def test_the_typed_verbs_refuse_them_too(self):
        for bad in self.HOSTILE:
            cmd, prob = ops._resolve_params('svc:restart:{unit}',
                                            {'unit': bad}, 'd1')
            self.assertEqual(prob, 'missing_parameter', f'{bad!r} was accepted')

    def test_legitimate_values_still_pass(self):
        """Positive control. A guard that refuses everything would satisfy the
        assertions above and break every action."""
        cases = [
            ('svc:restart:{unit}', 'unit', 'nginx.service'),
            ('svc:restart:{unit}', 'unit', 'wg-quick@wg0.service'),
            ('svc:restart:{unit}', 'unit', 'systemd-resolved'),
            ('exec:pkill -TERM -x -- {process}', 'process', 'php-fpm8.3'),
            ('exec:mount -o remount,rw -- {mount}', 'path', '/srv/data'),
            ('exec:zpool scrub -- {pool}', 'disk', 'tank/backups'),
            ('exec:zpool scrub -- {pool}', 'disk', 'rpool'),
        ]
        for tmpl, key, val in cases:
            cmd, prob = ops._resolve_params(tmpl, {key: val}, 'd1')
            self.assertIsNone(prob, f'{val!r} was refused')
            self.assertIn(val, cmd)

    def test_every_parameterised_template_separates_options_from_operands(self):
        """`--` before the parameter, so a value can never be read as an option.

        The allowlist already refuses a leading hyphen, so this is the second
        half of the same guard rather than the only one — but a template without
        the separator would make the whole protection depend on that one regex,
        and this is the cheaper thing to keep true.
        """
        missing = []
        for action in autonomy.ACTION_CLASSES:
            for fam, tmpl in _templates_for(action):
                if not re.search(r'\{\w+\}', tmpl) or not tmpl.startswith('exec:'):     # a parameter, as _resolve_params reads one: the upgrade script has shell braces and no parameter
                    continue
                head = tmpl[:tmpl.index('{')]
                if ' -- ' not in head:
                    missing.append(f'{action} ({fam}): {tmpl[:60]}')
        self.assertEqual(
            sorted(missing), [],
            'these shell templates interpolate a parameter with no `--` before '
            'it, so a value could be parsed as an option:\n'
            + '\n'.join('  ' + m for m in sorted(missing)))

    def test_the_allowlist_excludes_every_shell_metacharacter(self):
        """Direct check on the pattern, so the intent survives someone widening
        it for a name that failed in the field."""
        for ch in ';|&$`()<>*?!\\"\' \t\n\r:':
            self.assertIsNone(ops._SAFE_PARAM.fullmatch('a' + ch + 'b'),
                              f'{ch!r} is accepted by the parameter allowlist')


class TestTheLadderRespectsTheAllowList(unittest.TestCase):

    def test_it_takes_the_first_permitted_rung(self):
        ladder = ('clear_journal', 'rotate_logs', 'trim_filesystem')
        pol = {'allowed_actions': ['trim_filesystem', 'rotate_logs']}
        self.assertEqual(ops._pick_action(ladder, pol), 'rotate_logs')

    def test_with_nothing_permitted_it_still_names_one(self):
        """So the receipt refuses against a concrete action rather than the
        candidate vanishing and the page reading as 'nothing to do'."""
        ladder = ('clear_journal', 'rotate_logs')
        self.assertEqual(ops._pick_action(ladder, {'allowed_actions': []}),
                         'clear_journal')


if __name__ == '__main__':
    unittest.main()
