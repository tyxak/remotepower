/* Standalone fleet posture report renderer.
 *
 * Loaded by report.html, which opens in its own tab. This page is served from
 * the web root under the normal nginx CSP (script-src 'self'; style-src 'self';
 * img-src 'self'), so EVERYTHING here must be external — no inline styles, no
 * inline handlers. It reuses the session token from localStorage/sessionStorage
 * (same origin as the app) to fetch the report JSON, renders a light document,
 * and offers Print / Save as PDF. Because it's a real same-origin page with its
 * own light stylesheet, the app's dark theme can't leak in — it prints
 * black-on-white. */
(function () {
  'use strict';

  function token() {
    try {
      return localStorage.getItem('rp_token') || sessionStorage.getItem('rp_token') || '';
    } catch (_) { return ''; }
  }

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (ch) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch];
    });
  }

  function el(id) { return document.getElementById(id); }

  async function getJSON(path) {
    const r = await fetch(path, { headers: { 'X-Token': token() } });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    return r.json();
  }

  function card(k, v, sub) {
    return '<div class="card"><div class="k">' + esc(k) + '</div>'
      + '<div class="v">' + esc(v) + '</div>'
      + '<div class="sub">' + esc(sub || '') + '</div></div>';
  }

  function render(rep, baseline) {
    const h = rep.health || {}, c = rep.cve || {}, p = rep.patches || {}, d = rep.devices || {};
    const fws = (rep.compliance && rep.compliance.frameworks) || {};
    const when = new Date((rep.generated_ts ? rep.generated_ts * 1000 : Date.now())).toLocaleString();

    // v6.4.2: white-label the printable report. An operator who set a brand name
    // still got "RemotePower" and the RemotePower logo on the artifact they hand
    // to a customer — the one surface where branding matters most. The server
    // now ships `brand` on both full and sectioned reports.
    const brand = (rep.brand && rep.brand.name) || '';
    const prod = brand || 'RemotePower';
    if (brand) {
      // Swap the wordmark for the operator's name rather than showing both.
      const logo = document.querySelector('.head img');
      if (logo) logo.classList.add('hidden');
      const h1 = document.querySelector('.head h1');
      if (h1) h1.textContent = brand + ' — Fleet posture report';
      const accent = (rep.brand && rep.brand.accent) || '';
      // A property assignment, not an inline style attribute — CSP-safe.
      if (accent) document.documentElement.style.setProperty('--pr-accent', accent);
    }

    el('pr-meta').textContent = 'Generated ' + when
      + (rep.server_version ? ' · ' + prod + ' ' + rep.server_version : '');

    el('pr-cards').innerHTML =
        card('Health', (h.score != null ? h.score : '—') + '/100', h.grade || '')
      + card('Hosts', (d.online || 0) + '/' + (d.total || 0), 'online')
      + card('Patches', p.total_pending || 0, (p.devices_with_patches || 0) + ' host(s)'
             + (p.security_pending ? ' · ' + p.security_pending + ' security' : ''))
      + card('CVEs', (c.critical || 0) + (c.high || 0),
             (c.critical || 0) + ' crit · ' + (c.high || 0) + ' high'
             + ((c.images && (c.images.critical || c.images.high))
                ? ' · ' + (c.images.critical || 0) + ' crit / ' + (c.images.high || 0) + ' high in images' : '')
             + (c.kev_count ? ' · ' + c.kev_count + ' known exploited' : ''));

    let html = '';

    // v6.4.2: the narrative, first, above every figure. The reader this
    // document is printed for is usually the one who never logs in — they got
    // "Fleet health score: 82/100 · Patches: 9 device(s) pending" and no way to
    // tell whether that was good or what they were being asked to approve.
    const sm = rep.summary || {};
    if (sm.text) {
      html += '<h2>Summary</h2><p class="pr-summary">'
        + esc(sm.text).replace(/\n{2,}/g, '</p><p class="pr-summary">')
                      .replace(/\n/g, '<br>')
        + '</p>';
    }
    // v6.4.2: what changed over the window, not just where things stand.
    const per = rep.period || null;
    if (per) {
      const dur = function (s) {
        s = parseInt(s, 10) || 0;
        if (!s) return '—';
        const hh = Math.floor(s / 3600), mm = Math.floor((s % 3600) / 60);
        return hh ? hh + 'h' + String(mm).padStart(2, '0') : mm + 'm';
      };
      // 'n/a' rather than 0 when there is no comparable sample yet — a 0 would
      // read as "no change" when the truth is "not enough history".
      const dl = per.delta || {};
      const sgn = function (v, suffix) {
        if (v == null) return 'n/a';
        return (v > 0 ? '+' : '') + v + (suffix || '');
      };
      html += '<h2>Last ' + esc(String(per.days || 30)) + ' days</h2>'
        + '<table data-rows="print"><tbody>'
        + '<tr><td>Alerts opened</td><td>' + (per.alerts_opened || 0) + '</td></tr>'
        + '<tr><td>Alerts resolved</td><td>' + (per.alerts_resolved || 0) + '</td></tr>'
        + '<tr><td>Median time to resolve</td><td>' + esc(dur(per.mttr_median)) + '</td></tr>'
        + '<tr><td>Mean time to acknowledge</td><td>' + esc(dur(per.mtta_mean)) + '</td></tr>'
        + '<tr><td>Update runs</td><td>' + (per.patches_applied_runs || 0) + '</td></tr>'
        + '<tr><td>Health score change</td><td>' + esc(sgn(dl.health_score)) + '</td></tr>'
        + '<tr><td>Compliance change</td><td>' + esc(sgn(dl.compliance_pct, ' pp')) + '</td></tr>'
        + '</tbody></table>';
    }
    // v7.0.3: SLA and Needs-attention. Both are selectable sections in the
    // Custom reports builder, both are computed by the server and shipped in
    // the JSON, and neither appeared in this document — an operator ticked
    // "SLA / uptime", the server measured 30 days of fleet uptime, and the
    // printed report said nothing. For an MSP report that figure is often the
    // reason the document exists. The CSV renderer emits both; only this one
    // dropped them.
    const sla = rep.sla || null;
    if (sla && sla.fleet_uptime_pct != null) {
      html += '<h2>Fleet uptime</h2><table data-rows="print"><tbody>'
        + '<tr><td>Measured over</td><td>' + esc(String(sla.days || 30))
        + ' days</td></tr>'
        + '<tr><td>Fleet uptime</td><td>' + esc(String(sla.fleet_uptime_pct))
        + '%</td></tr>'
        + '</tbody></table>';
    }
    // Absent is not zero: a fleet with no monitored history has no percentage,
    // and printing 0% would read as a total outage.
    const att = rep.attention || null;
    if (att && (att.critical != null || att.warning != null || att.info != null)) {
      html += '<h2>Needs attention</h2><table data-rows="print"><tbody>'
        + '<tr><td>Critical</td><td class="' + ((att.critical || 0) ? 'bad' : 'ok')
        + '">' + (att.critical || 0) + '</td></tr>'
        + '<tr><td>Warning</td><td>' + (att.warning || 0) + '</td></tr>'
        + '<tr><td>Informational</td><td>' + (att.info || 0) + '</td></tr>'
        + '</tbody></table>';
    }
    // v6.4.2: host security posture — firewall, sshd hardening, encryption,
    // auto-update, each with its own reporting denominator so an absent signal
    // is never shown as a pass.
    // v7.5.0: the same table for the hardware findings, so one builder draws both.
    // A row whose denominator is zero is left out: no host sent the signal.
    function findingsTable(heading, rows) {
      rows = rows.filter(function (r) { return (r[3] || 0) > 0; });
      if (!rows.length) return '';
      return '<h2>' + esc(heading) + '</h2><table data-rows="print"><thead><tr><th>Finding</th>'
        + '<th>Affected / reporting</th><th>For example</th></tr></thead><tbody>'
        + rows.map(function (r) {
            const n = r[2] || 0, rep_n = r[3] || 0;
            const ex = Array.isArray(r[1]) ? r[1].slice(0, 5).map(esc).join(', ') : '';
            return '<tr><td>' + esc(r[0]) + '</td>'
              + '<td class="' + (n ? 'bad' : 'ok') + '">' + n + ' / ' + rep_n + '</td>'
              + '<td>' + ex + '</td></tr>';
          }).join('')
        + '</tbody></table>';
    }
    const pos = rep.posture || {};
    html += findingsTable('Host security posture', [
      ['Host firewall inactive', pos.firewall_off, pos.firewall_off_count, pos.firewall_reporting],
      ['Weak SSH configuration', pos.ssh_weak, pos.ssh_weak_count, pos.ssh_reporting],
      ['Automatic updates off', pos.autoupdate_off, pos.autoupdate_off_count, pos.autoupdate_reporting],
      ['Disk encryption off', pos.encryption_off, pos.encryption_off_count, pos.encryption_reporting],
      ['Operating system past its end of life', pos.os_eol, pos.os_eol_count, pos.os_eol_reporting],
      ['SQL Server on a release that is no longer patched', pos.sql_eol, pos.sql_eol_count, pos.sql_reporting],
      ['Browser extensions that deserve a look', pos.ext_risky, pos.ext_risky_count, pos.ext_reporting],
    ]);
    const hw = rep.hardware || {};
    html += findingsTable('Hardware health', [
      ['SMART-failed disk', hw.smart_failed, hw.smart_failed_count, hw.reporting],
      ['Over temperature', hw.temp_high, hw.temp_high_count, hw.reporting],
      ['UPS on battery', hw.ups_on_battery, hw.ups_on_battery_count, hw.reporting],
      ['Storage pool or array degraded', hw.storage_degraded, hw.storage_degraded_count, hw.storage_reporting],
    ]);
    // v7.5.0: sockets reachable from the world, minus the ones muted on the
    // Exposure page. A count of zero still prints: "nothing is exposed" is a finding.
    const exp = rep.exposure || null;
    if (exp && (exp.reporting || 0) > 0) {
      const nh = exp.world_hosts_count || 0;
      html += '<h2>Network exposure</h2><table data-rows="print"><tbody>'
        + '<tr><td>Hosts with a world-reachable port</td><td class="' + (nh ? 'bad' : 'ok') + '">'
        + nh + ' / ' + exp.reporting + '</td></tr>'
        + '<tr><td>World-reachable sockets</td><td>' + (exp.world_sockets || 0) + '</td></tr>'
        + '</tbody></table>';
      if (Array.isArray(exp.top) && exp.top.length) {
        html += '<table data-rows="print"><thead><tr><th>Host</th><th>Sockets</th>'
          + '<th>Reachable ports</th></tr></thead><tbody>'
          + exp.top.map(function (t) {
              return '<tr><td>' + esc(t.device) + '</td><td class="bad">' + esc(String(t.count || 0))
                + '</td><td>' + (Array.isArray(t.ports) ? t.ports.map(esc).join(', ') : '') + '</td></tr>';
            }).join('')
          + '</tbody></table>';
      }
    }
    // v7.1.0: attacks and remote access. A row whose count is zero still
    // prints — "nothing attacked us" is a finding a reviewer wants to read.
    const th = rep.threats || null;
    if (th) {
      const thRows = [
        ['Hosts under brute force now', th.bf_hosts, th.bf_hosts],
        ['Brute-force sources now', th.bf_sources, 0],
        ['Attacking sources (last 7 days)', th.attackers, 0],
        ['Known-abusive sources (last 7 days)', th.known_bad, 0],
        ['Known-abusive, not blocked', th.known_bad_unblocked, th.known_bad_unblocked],
        ['Blocks active', th.blocks_active, 0],
        ['Addresses reported (last ' + (th.days || 30) + ' days)', th.reported, 0],
        ['SSH gateway sessions (last ' + (th.days || 30) + ' days)', th.gw_sessions, 0],
        ['Distinct gateway users', th.gw_users, 0],
        ['Distinct hosts reached', th.gw_hosts, 0],
      ];
      // 8.0.0: what the Detections rules found, when the module is on
      if (th.detections && typeof th.detections === 'object') {
        thRows.push(['Hosts with a detection finding', th.detections.hosts, th.detections.hosts],
          ['Detection findings (critical / high / medium)', [th.detections.critical || 0, th.detections.high || 0, th.detections.medium || 0].join(' / '), (th.detections.critical || 0) + (th.detections.high || 0)]);
      }
      // The edge is the instance's, so these rows exist only when the server
      // sent them: a per-site or scoped report has none.
      if (th.edge && typeof th.edge === 'object') {
        thRows.splice(7, 0,
          ['Addresses seen at the edge (last ' + (th.days || 30) + ' days)', th.edge.seen, 0],
          ['Of those, reported', th.edge.reported, 0],
          ['In the Cloudflare IP list now', th.edge.in_list, 0],
          ['Edge bans active', th.edge.bans, 0]);
      }
      html += '<h2>Threats and remote access</h2><table data-rows="print"><tbody>'
        + thRows.map(function (r) {
            return '<tr><td>' + esc(r[0]) + '</td><td class="' + ((r[2] || 0) ? 'bad' : '')
              + '">' + esc(String(r[1] || 0)) + '</td></tr>';
          }).join('')
        + '</tbody></table>';
      if (Array.isArray(th.top_hosts) && th.top_hosts.length) {
        html += '<table data-rows="print"><thead><tr><th>Most attacked host</th><th>Sources</th>'
          + '<th>Known-abusive</th></tr></thead><tbody>'
          + th.top_hosts.map(function (t) {
              return '<tr><td>' + esc(t.device) + '</td><td>' + esc(String(t.attackers || 0))
                + '</td><td class="' + ((t.known_bad || 0) ? 'bad' : '') + '">'
                + esc(String(t.known_bad || 0)) + '</td></tr>';
            }).join('')
          + '</tbody></table>';
      }
    }
    const fwKeys = Object.keys(fws);
    if (fwKeys.length) {
      html += '<h2>Compliance frameworks</h2><table data-rows="print"><thead><tr><th>Framework</th>'
        + '<th>Score</th></tr></thead><tbody>'
        + fwKeys.map(function (fw) {
            const s = fws[fw].score;
            return '<tr><td>' + esc(fw.toUpperCase()) + '</td><td>'
              + (s != null ? s + '%' : 'N/A') + '</td></tr>';
          }).join('')
        + '</tbody></table>';
    }
    if (baseline && Array.isArray(baseline.checks)) {
      html += '<h2>Configuration baseline'
        + (baseline.score != null ? ' — ' + baseline.score + '%' : '') + '</h2>'
        + '<table data-rows="print"><thead><tr><th>Check</th><th>Severity</th><th>Pass</th><th>Fail</th>'
        + '<th>N/A</th></tr></thead><tbody>'
        + baseline.checks.map(function (ch) {
            const pa = ch.pass || 0, fa = ch.fail || 0;
            return '<tr><td>' + esc(ch.title) + '</td><td>' + esc(ch.severity) + '</td>'
              + '<td class="' + (pa ? 'ok' : '') + '">' + pa + '</td>'
              + '<td class="' + (fa ? 'bad' : '') + '">' + fa + '</td>'
              + '<td>' + (ch.na || 0) + '</td></tr>';
          }).join('')
        + '</tbody></table>';
    }
    el('pr-sections').innerHTML = html;
    el('pr-foot').textContent =
      prod + ' fleet posture report — generated on demand. '
      + 'Figures reflect the latest data ' + prod + ' has collected.';
    document.title = (brand || rep.server_name || 'RemotePower') + ' — Fleet posture report';
  }

  async function init() {
    el('pr-print').addEventListener('click', function () { window.print(); });
    if (!token()) {
      el('pr-status').textContent =
        'Not signed in. Open this report from the RemotePower dashboard.';
      return;
    }
    try {
      const rep = await getJSON('/api/report/fleet');
      let baseline = null;
      try { baseline = await getJSON('/api/compliance/baseline'); } catch (_) { /* optional */ }
      el('pr-status').classList.add('hidden');
      el('pr-doc').classList.remove('hidden');
      render(rep, baseline);
    } catch (e) {
      el('pr-status').textContent = 'Failed to load the report (' + e.message + ').';
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
