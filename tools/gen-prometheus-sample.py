#!/usr/bin/env python3
"""Regenerate docs/prometheus-metrics-sample.txt from the LIVE exporter.

The sample had drifted from v1.8.0 to v6.4.0 without anyone noticing (19 of 30
metrics, wrong version string) because it was hand-maintained. This drives the
real generate_metrics() over a small seeded fleet — two devices (one online),
one HTTP monitor with history, one SLA/SLO object — so every data-dependent
gauge family fires.

Run from the repo root after adding/renaming a gauge:
    python3 tools/gen-prometheus-sample.py
A path as the argument writes there instead (the test does, so that a run leaves the tree as it was).
tests/test_prometheus_sample.py fails when the sample references a metric the
exporter no longer emits, or is missing a must-have family.
"""
import importlib.util
import os
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CGI = ROOT / 'server' / 'cgi-bin'
os.environ['RP_DATA_DIR'] = tempfile.mkdtemp(prefix='rp-promsample-')
sys.path.insert(0, str(CGI))

_spec = importlib.util.spec_from_file_location('api_promsample', CGI / 'api.py')
api = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(api)
import prometheus_export  # noqa: E402

HEADER = (
    "# Sample GET /api/metrics output (Prometheus text exposition), generated\n"
    "# by tools/gen-prometheus-sample.py from a two-device fleet with one HTTP\n"
    "# monitor attached to one SLA/SLO object. Regenerate after adding gauges:\n"
    "# the exporter is server/cgi-bin/prometheus_export.py.\n"
)


def main():
    now = int(time.time())
    api.save(api.DEVICES_FILE, {
        'abc123': {'name': 'web-1', 'ip': '10.0.0.11', 'group': 'prod', 'os': 'Debian GNU/Linux 12 (bookworm)',
                   'last_seen': now, 'token': 't',
                   'sysinfo': {'os': 'Debian 12', 'cpu_percent': 12,
                               'mem_percent': 43, 'disk_percent': 61,
                               # 8.0.2: what the newest agents report
                               'packages': {'manager': 'apt', 'upgradable': 7, 'security_updates': 3},
                               'restart_services': api.service_restarts_mod.clean({'services': ['nginx.service', 'ssh.service'], 'count': 2}),
                               'browser_extensions': api.browser_extensions_mod.clean({'items': [
                                   {'browser': 'chrome', 'user': 'alice', 'profile': 'Default', 'id': 'a' * 32, 'name': 'Proxy tool',
                                    'permissions': ['proxy', 'cookies'], 'hosts': ['<all_urls>']}]})},
                   # 7.4.9: a plugin-mode script and a pass-or-fail one, so the script families fire
                   'custom_script_results': {
                       'cs_plugin': {'ok': False, 'state': 'warning', 'mode': 'nagios', 'rc': 1, 'output': '',
                                     'status_text': 'DISK WARNING - 18% free',
                                     'perf': [{'label': '/', 'value': 17988.0, 'uom': 'MB', 'warn': '19000',
                                               'crit': '20000', 'min': 0.0, 'max': 22000.0}]},
                       'cs_plain': {'ok': True, 'state': 'ok', 'rc': 0, 'output': 'fine'}}},
        'ghi789': {'name': 'db-1', 'ip': '10.0.0.13', 'group': 'prod', 'os': 'Windows Server 2022',
                   'last_seen': now, 'token': 't',
                   'sysinfo': {'cpu_percent': 20, 'mem_percent': 55, 'disk_percent': 40,
                               'sql_server': api.sql_server_mod.clean({'instances': [
                                   {'name': 'MSSQLSERVER', 'edition': 'Standard', 'build': '12.0.2000.8'},
                                   {'name': 'REPORTING', 'edition': 'Express', 'build': '16.0.4125.3'}]})}},
        'def456': {'name': 'nas-1', 'ip': '10.0.0.12', 'group': 'lab',
                   'last_seen': now - 7200, 'token': 't',
                   'sysinfo': {'os': 'TrueNAS', 'cpu_percent': 3,
                               'mem_percent': 70, 'disk_percent': 82}},
    })
    api.save(api.CUSTOM_SCRIPTS_FILE, {
        'cs_plugin': {'id': 'cs_plugin', 'name': 'disk plugin', 'body': 'x', 'assigned_devices': ['abc123'],
                      'mode': 'nagios'},
        'cs_plain': {'id': 'cs_plain', 'name': 'ntp synced', 'body': 'x', 'assigned_devices': ['abc123']}})
    cfg = api.load(api.CONFIG_FILE) or {}
    cfg['monitors'] = [{'label': 'website', 'type': 'http',
                        'target': 'https://example.com/',
                        'slo_ids': ['slo-web']}]
    cfg['slo_objects'] = [{'id': 'slo-web', 'name': 'Public web',
                           'target_pct': 99.9, 'window_days': 30}]
    # v7.3.0: the edge feeds and the Cloudflare list, so the sample carries
    # their families too (they appear only when those features are on).
    cfg['ip_intel'] = {'edge_enabled': True, 'edgelist_enabled': True}
    api.save(api.CONFIG_FILE, cfg)
    api.save(api.IPINTEL_FILE, {
        'edge': {'polled': now - 120,
                 'cf': {'state': 'ok', 'at': now - 120, 'rows': 38, 'kept': 16},
                 'trap': {'state': 'ok', 'at': now - 120, 'hits': 17, 'kept': 12}},
        'edgelist': {'last': {'mode': 'apply', 'at': now - 900, 'state': 'ok',
                              'list': {'name': 'remotepower_blocklist', 'items': 168}}},
        'edgeban': {'203.0.113.40': {'at': now - 3600, 'until': now + 82800, 'by': 'alice'}},
        'attackers': {'198.51.100.7': {'last_seen': now - 600, 'devices': {}}},
    })
    # 2000 checks, not 200: a 99.9% target leaves a 0.1 pp error budget, and a
    # window of N checks can only resolve 100/N pp. Under ~1000 samples the
    # budget is thinner than one check, the exporter suppresses the
    # budget/burn gauges as unmeasurable, and the sample would silently lose
    # the remotepower_*_slo_*budget* families that test_prometheus_sample pins.
    api.save(api.MON_HIST_FILE, {'website': [
        {'ts': now - i * 300, 'ok': i != 3, 'ms': 42} for i in range(2000)]})
    api._LOAD_CACHE.clear()
    txt = prometheus_export.generate_metrics(api._build_metrics_ctx())
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / 'docs' / 'prometheus-metrics-sample.txt'
    out.write_text(HEADER + txt)
    metrics = sum(1 for line in txt.splitlines() if line.startswith('# HELP'))
    print(f'wrote {out} ({metrics} metrics, {len(txt.splitlines())} lines)')


if __name__ == '__main__':
    main()
