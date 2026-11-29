"""The scanner behind tests/test_v802_fleet_joins_ratchet.py (8.0.2, the sixteenth read).

A function that reads the whole fleet, or a store that agents write, and then indexes or compares what it read by a field that a tenant writes (the address, the host name, the name, the
MAC, an alias) joins hosts of different organisations unless it asks which organisation a host belongs to. The readers of the fixes found one more such function every round: the
dependency sweep, the exporter maps of the syslog and flow receivers, the never-block set, the sign-in list, the name lookup of an alert token, the Threat Intel map of the Detections rule, the
"managed" mark of network discovery, the VPN reach, the guess of a host's id from its name. This lists the functions from the code, so that a new one is read before it ships.

What it looks at is the CODE of a function (identifiers, attributes, keyword names, short string constants such as `.get('tenant')`), never its docstring or its comments: a docstring that names
`_device_in_scope` hid `_device_id_for_record` from the first version of this scan, and the comments of this code base talk about tenants everywhere.

`scan_source(text)` is the scanner (the control cases of the test feed it snippets); `scan_tree()` runs it over the server's code.
"""
import ast
import re
from pathlib import Path

CGI = Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'

# a name that means "this function knows which organisation a host belongs to" (the helpers of the tenant and scope layers, and the tenant field itself)
KNOWS_ORGANISATIONS = re.compile(
    r'require_instance_admin_auth|_require_instance|_scope_filter_devices|_tenant_visible|_tenant_gate|_confined_host_ids|_caller_in_operator_org|_visible_devices|_scope_block_device|'
    r'_device_in_scope|_user_tenant_visible|_tenant_filter_devices|require_superadmin_auth|_require_platform_operator|_visible_scripts|_visible_windows|_rule_visible|_ignore_entry_visible|'
    r'_alert_tenant_visible|_filter_alerts_for_caller|_caller_reach|_mute_reachable|_enforce_device_scope|_resolve_targets|_caller_effective_tenant|_caller_tenant|_caller_scope|tenant|'
    r'_scope_check|_in_scope|_visible_ids|_owner_gate|_device_tenant|_filter_by_scope|_tenancy_enforced|_org_of|_confined|protected_for|exporter_hosts|_job_may_act_on_host|scope_gate|'
    r'_tenant_probe_address|_user_may_reach')

# the fields of a host that its agent or the administrator of its organisation writes, read as an identity of the host or of an address
WRITTEN_FIELD = re.compile(
    r"""\.get\(\s*['"](ip|hostname|host|name|fqdn|mac|macs|addresses|host_addresses|ssh_host|bmc_ip|pdu_ip|aliases|site|group|tags|labels|domain)['"]"""
    r"""|\[\s*['"](ip|hostname|name|fqdn|mac|ssh_host)['"]\s*\]""")

# the stores that hold a row for each host, or that agents and tenants write into
FED_STORES = ('DEVICES_FILE', 'PEER_CONNS_FILE', 'FLOW_FILE', 'TRAFFIC_FILE', 'IPINTEL_FILE', 'NETSCAN_FILE', 'DISCOVERY_FILE', 'SYSLOG_FILE', 'LOGS_FILE', 'METRICS_FILE', 'SERVICES_FILE',
              'INVENTORY_FILE', 'SBOM_FILE', 'CVE_FILE', 'TOPOLOGY_FILE', 'IPAM_FILE', 'RACK_FILE', 'THREAT_EVENTS_FILE', 'SNMP_FILE', 'PROMETHEUS_FILE', 'CMDB_FILE')
_IDENTIFIER_CONSTANT = re.compile(r'^[A-Za-z_][A-Za-z0-9_.:\-]{0,40}$')


def _code_names(fn):
    """The names that the code of `fn` uses; docstrings and comments are not code."""
    names = set()
    for node in ast.walk(fn):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
        elif isinstance(node, ast.keyword) and node.arg:
            names.add(node.arg)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and _IDENTIFIER_CONSTANT.match(node.value):
            names.add(node.value)
    return names


def _code_text(fn, lines):
    """The source of `fn` without its docstring and without whole-line comments or trailing ones."""
    first = fn.body[0] if fn.body else None
    doc = first if isinstance(first, ast.Expr) and isinstance(getattr(first, 'value', None), ast.Constant) and isinstance(first.value.value, str) else None
    out = []
    for i in range(fn.lineno - 1, fn.end_lineno):
        if doc is not None and doc.lineno - 1 <= i <= doc.end_lineno - 1:
            continue
        line = lines[i]
        if line.lstrip().startswith('#'):
            continue
        out.append(line.split('  # ')[0])
    return '\n'.join(out)


def _iterates(fn):
    for node in ast.walk(fn):
        if isinstance(node, (ast.For, ast.comprehension)):
            it = node.iter
            if isinstance(it, ast.Call) and isinstance(it.func, ast.Attribute) and it.func.attr in ('items', 'values', 'keys'):
                return True
            if isinstance(it, (ast.Name, ast.Attribute)):
                return True
    return False


def _keyed_by_written_field(fn):
    """An assignment, a comprehension or a set that is keyed by the expression that reads a field a tenant writes."""
    for node in ast.walk(fn):
        keys = []
        if isinstance(node, ast.Assign):
            keys += [t.slice for t in node.targets if isinstance(t, ast.Subscript)]
        elif isinstance(node, ast.DictComp):
            keys.append(node.key)
        elif isinstance(node, ast.SetComp):
            keys.append(node.elt)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ('add', 'setdefault', 'append', 'update') and node.args:
            keys.append(node.args[0])
        for key in keys:
            if WRITTEN_FIELD.search(ast.unparse(key)):       # (get_source_segment splits the whole file on each call: 18 seconds for api.py)
                return True
    return False


def scan_source(source, filename='snippet.py'):
    """The functions of `source` that read a fleet-wide store, iterate it, read a field that a tenant writes and name no helper of the tenant layer in their code: ['file:function', ...]."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    lines = source.splitlines()
    found = set()
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        names = _code_names(fn)
        if not names & set(FED_STORES):
            continue
        if KNOWS_ORGANISATIONS.search(' '.join(sorted(names))):
            continue
        if not _iterates(fn):
            continue
        if not (_keyed_by_written_field(fn) or WRITTEN_FIELD.search(_code_text(fn, lines))):
            continue
        found.add(f'{filename}:{fn.name}')
    return sorted(found)


def scan_tree(cgi=CGI):
    """Every such function of the server's code: ['file.py:function', ...]."""
    out = []
    for path in sorted(Path(cgi).glob('*.py')):
        out += scan_source(path.read_text(), path.name)
    return out
