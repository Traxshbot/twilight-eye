/**
 * Twilight Eye · Vault, Inspector, Command Palette and New Scan workflow
 * ----------------------------------------------------------------------------
 * Owns the Obsidian-style asset hierarchy, the context dossier inspector, the
 * Ctrl+K command palette and the + New Scan modal with live pipeline progress.
 * Pure DOM/ES modules; every render path uses the shared workspace store.
 */

import {
  SCAN_STAGES,
  copyText,
  debounce,
  escapeHtml,
  formatDate,
  formatDateShort,
  formatNumber,
  formatPercent,
  normalizeSeverity,
  riskBreakdown,
  severityClass,
  severityLabel,
  stageProgress,
  summarizeRisk
} from './state.js';
import { t } from './i18n.js';

const ENTITY_ICONS = {
  domain: 'globe-2',
  subdomain: 'server',
  ip: 'network',
  service: 'plug',
  technology: 'cpu',
  cve: 'shield-alert'
};

const ENTITY_LABELS = {
  domain: 'DOMAIN',
  subdomain: 'SUBDOMAIN',
  ip: 'IP ADDRESS',
  service: 'SERVICE',
  technology: 'CPE / TECHNOLOGY',
  cve: 'CVE'
};

function icon(name) {
  return `<i data-lucide="${escapeHtml(name)}" aria-hidden="true"></i>`;
}

function hydrateIcons() {
  window.lucide?.createIcons?.({ attrs: { 'stroke-width': 1.75 } });
}

function $(selector, root = document) {
  return root.querySelector(selector);
}

function $$(selector, root = document) {
  return Array.from(root.querySelectorAll(selector));
}

function severityRank(value) {
  const severity = normalizeSeverity(value);
  if (severity === 'critical') return 4;
  if (severity === 'high') return 3;
  if (severity === 'medium') return 2;
  if (severity === 'low') return 1;
  return 0;
}

function rankClass(rank) {
  if (rank >= 4) return 'is-critical';
  if (rank >= 3) return 'is-high';
  if (rank >= 2) return 'is-medium';
  if (rank >= 1) return 'is-low';
  return 'is-none';
}

function cveRank(item) {
  return severityRank(item?.severity || item?.tri_severity);
}

function maxRank(...values) {
  return values.reduce((max, value) => Math.max(max, Number(value) || 0), 0);
}

function statNumber(value) {
  const number = Number(value);
  return Number.isFinite(number) ? number : 0;
}

function sanitizeExternal(value) {
  const text = String(value || '');
  return /^https?:\/\//i.test(text) ? text : '';
}

function kvRows(rows) {
  return `<div class="kv-list">${rows
    .filter(Boolean)
    .map(
      (row) => `<div class="kv-row"><span class="kv-key">${escapeHtml(row.key)}</span><span class="kv-value ${row.mono ? 'is-mono' : ''}">${row.html ?? escapeHtml(row.value ?? '—')}</span></div>`
    )
    .join('')}</div>`;
}

function section(title, body, iconName = 'file-text') {
  return `<section class="dossier-section"><div class="dossier-section-title">${icon(iconName)} ${escapeHtml(title)}</div>${body}</section>`;
}

function inspectorSection(title, body, iconName = 'file-text') {
  return `<section class="inspector-section"><div class="inspector-section-head"><span>${escapeHtml(title)}</span>${icon(iconName)}</div><div class="inspector-section-body">${body}</div></section>`;
}

function externalLink(url) {
  const safe = sanitizeExternal(url);
  if (!safe) return escapeHtml(url || '—');
  return `<a href="${escapeHtml(safe)}" target="_blank" rel="noreferrer noopener">${escapeHtml(safe)}</a>`;
}

function modelNodeId(prefix, key) {
  return `${prefix}:${String(key)}`;
}

export function buildVaultModel(assets, vulnerabilities, scan = null) {
  const items = Array.isArray(vulnerabilities) ? vulnerabilities : [];
  const subdomains = assets?.subdomains || [];
  const ipOsint = new Map(
    (assets?.ips || [])
      .filter((entry) => entry && entry.address)
      .map((entry) => [String(entry.address), entry.osint || {}])
  );
  const cvesByTech = new Map();
  const cves = new Map();
  for (const item of items) {
    cves.set(item.cve_id, item);
    for (const affected of item.affected || []) {
      const techId = Number(affected.technology_id);
      if (!Number.isFinite(techId)) continue;
      if (!cvesByTech.has(techId)) cvesByTech.set(techId, []);
      cvesByTech.get(techId).push(item);
    }
  }

  const byEntity = new Map();
  const root = {
    id: 'domain:root',
    kind: 'domain',
    key: scan?.target || assets?.scan?.target || 'domain',
    label: scan?.target || assets?.scan?.target || 'NO TARGET',
    meta: scan ? String(scan.status || '').toUpperCase() : '',
    tag: 'DOMAIN',
    severity: 0,
    cveCount: 0,
    children: [],
    item: {
      kind: 'domain',
      key: scan?.target || '',
      label: scan?.target || '',
      scan,
      counts: assets?.counts || {},
      osint: assets?.osint || {}
    }
  };
  byEntity.set(`domain:${root.key}`, root);
  let serviceCount = 0;
  let technologyCount = 0;

  function addChild(parent, child) {
    parent.children.push(child);
    parent.severity = maxRank(parent.severity, child.severity);
    parent.cveCount += child.cveCount || 0;
    const entityKey = `${child.kind}:${child.key}`;
    if (!byEntity.has(entityKey)) byEntity.set(entityKey, child);
  }

  for (const subdomain of subdomains) {
    const subdomainCves = items.filter((item) =>
      (item.affected || []).some((affected) => affected.subdomain === subdomain.name)
    );
    const subdomainNode = {
      id: modelNodeId('subdomain', subdomain.name),
      kind: 'subdomain',
      key: subdomain.name,
      label: subdomain.name,
      meta: subdomain.resolved ? 'RESOLVED' : subdomain.wildcard ? 'WILDCARD' : 'UNRESOLVED',
      tag: subdomain.resolved ? 'HOST' : 'DNS',
      severity: subdomainCves.reduce((max, item) => Math.max(max, cveRank(item)), 0),
      cveCount: new Set(subdomainCves.map((item) => item.cve_id)).size,
      children: [],
      item: {
        kind: 'subdomain',
        key: subdomain.name,
        label: subdomain.name,
        ...subdomain,
        cves: subdomainCves
      }
    };
    addChild(root, subdomainNode);

    const services = subdomain.services || [];
    const byAddress = new Map();
    for (const service of services) {
      const address = service.ip || 'NO A/AAAA';
      if (!byAddress.has(address)) byAddress.set(address, []);
      byAddress.get(address).push(service);
    }
    const dnsAddresses = new Set([
      ...(subdomain.dns?.A || []).filter((value) => typeof value === 'string'),
      ...(subdomain.dns?.AAAA || []).filter((value) => typeof value === 'string')
    ]);
    for (const address of dnsAddresses) {
      if (!byAddress.has(address)) byAddress.set(address, []);
    }
    if (!byAddress.size && services.length) byAddress.set('NO A/AAAA', services);

    const sortedAddresses = [...byAddress.keys()].sort((left, right) => {
      if (left === 'NO A/AAAA') return 1;
      if (right === 'NO A/AAAA') return -1;
      return left.localeCompare(right);
    });

    for (const address of sortedAddresses) {
      const addressServices = byAddress.get(address) || [];
      const ipCves = items.filter((item) =>
        (item.affected || []).some(
          (affected) =>
            affected.subdomain === subdomain.name &&
            (affected.port == null ||
              addressServices.some((service) => Number(service.port) === Number(affected.port)))
        )
      );
      const ipNode = {
        id: modelNodeId('ip', `${subdomain.name}:${address}`),
        kind: 'ip',
        key: address,
        label: address,
        meta: addressServices.length ? `${addressServices.length} PORTS` : 'DNS',
        tag: address === 'NO A/AAAA' ? 'UNRESOLVED' : 'IP',
        severity: ipCves.reduce((max, item) => Math.max(max, cveRank(item)), 0),
        cveCount: new Set(ipCves.map((item) => item.cve_id)).size,
        children: [],
        item: {
          kind: 'ip',
          key: address,
          label: address,
          address,
          subdomain: subdomain.name,
          services: addressServices,
          cves: ipCves,
          osint: ipOsint.get(address) || {}
        }
      };
      addChild(subdomainNode, ipNode);

      for (const service of addressServices) {
        serviceCount += 1;
        const serviceCves = items.filter((item) =>
          (item.affected || []).some(
            (affected) =>
              affected.subdomain === subdomain.name &&
              Number(affected.port) === Number(service.port)
          )
        );
        const serviceKey = `${subdomain.name}:${service.port}`;
        const serviceNode = {
          id: modelNodeId('service', serviceKey),
          kind: 'service',
          key: serviceKey,
          label: `:${service.port} ${service.scheme || 'tcp'}`,
          meta: service.status_code ? String(service.status_code) : service.server || '',
          tag: String(service.port),
          severity: serviceCves.reduce((max, item) => Math.max(max, cveRank(item)), 0),
          cveCount: new Set(serviceCves.map((item) => item.cve_id)).size,
          children: [],
          item: {
            kind: 'service',
            key: serviceKey,
            label: `${subdomain.name}:${service.port}`,
            ...service,
            subdomain: subdomain.name,
            cves: serviceCves
          }
        };
        addChild(ipNode, serviceNode);

        for (const tech of service.technologies || []) {
          technologyCount += 1;
          const techCves = cvesByTech.get(Number(tech.id)) || [];
          const techKey = tech.cpe || String(tech.id);
          const techNode = {
            id: modelNodeId('technology', `${serviceKey}:${techKey}`),
            kind: 'technology',
            key: techKey,
            label: tech.name || tech.product || tech.cpe || 'CPE',
            meta: tech.version ? String(tech.version) : 'CPE',
            tag: tech.version ? 'CPE' : 'TECH',
            severity: techCves.reduce((max, item) => Math.max(max, cveRank(item)), 0),
            cveCount: new Set(techCves.map((item) => item.cve_id)).size,
            children: [],
            item: {
              kind: 'technology',
              key: techKey,
              label: tech.name || tech.product || tech.cpe || 'CPE',
              ...tech,
              service,
              subdomain: subdomain.name,
              cves: techCves
            }
          };
          addChild(serviceNode, techNode);
          for (const cve of [...techCves].sort((left, right) => Number(right.tri || 0) - Number(left.tri || 0))) {
            const cveNode = {
              id: modelNodeId('cve', `${serviceKey}:${techKey}:${cve.cve_id}`),
              kind: 'cve',
              key: cve.cve_id,
              label: cve.cve_id,
              meta: `TRI ${formatNumber(cve.tri, 1)}`,
              tag: 'CVE',
              severity: cveRank(cve),
              cveCount: 1,
              children: [],
              item: { kind: 'cve', key: cve.cve_id, label: cve.cve_id, ...cve }
            };
            addChild(techNode, cveNode);
          }
        }
      }
    }
  }

  return {
    root,
    byEntity,
    cves,
    counts: {
      subdomains: subdomains.length,
      services: serviceCount,
      technologies: technologyCount,
      cves: cves.size,
      ips: new Set(subdomains.flatMap((subdomain) => subdomain.dns?.A || [])).size
    }
  };
}

export function resolveEntity(snapshot, selection, model) {
  if (!selection) return null;
  const direct = model?.byEntity.get(`${selection.kind}:${selection.key}`);
  if (direct) {
    return { node: direct, item: direct.item, kind: direct.kind, key: direct.key };
  }
  if (selection.kind === 'cve' && model?.cves.has(selection.key)) {
    const item = model.cves.get(selection.key);
    return { node: null, item, kind: 'cve', key: selection.key };
  }
  if (selection.kind === 'technology' && model) {
    for (const node of model.byEntity.values()) {
      if (
        node.kind === 'technology' &&
        (node.key === selection.key ||
          node.item?.cpe === selection.key ||
          node.item?.name === selection.key ||
          node.item?.product === selection.key)
      ) {
        return { node, item: node.item, kind: 'technology', key: node.key };
      }
    }
  }
  return {
    node: null,
    item: selection.item,
    kind: selection.kind,
    key: selection.key
  };
}

function affectedRows(item) {
  const affected = item?.affected || [];
  if (!affected.length) return '<div class="match-item">No affected asset records.</div>';
  return affected
    .map((entry) => {
      if (entry.package || entry.ecosystem) {
        return `<div class="match-item">
          ${icon('package')} <b>${escapeHtml(entry.package || 'package')}</b>
          <span class="text-faint">${escapeHtml(entry.ecosystem || '')}</span>
          ${entry.vulnerable_range || entry.version ? `<span class="mono text-faint"> ${escapeHtml(entry.vulnerable_range || entry.version)}</span>` : ''}
          ${entry.patched_version ? `<span class="mono text-success"> → fixed ${escapeHtml(entry.patched_version)}</span>` : ''}
        </div>`;
      }
      const key = entry.cpe || entry.technology || '';
      return `<div class="match-item">
        ${key ? `<button class="backlink" type="button" data-select-kind="technology" data-select-key="${escapeHtml(key)}">${icon('cpu')} ${escapeHtml(entry.technology || entry.product || 'technology')} ${escapeHtml(entry.version || '')}</button>` : `${icon('cpu')} ${escapeHtml(entry.technology || entry.product || 'technology')} ${escapeHtml(entry.version || '')}`}
        ${entry.subdomain ? `<span class="mono text-faint"> · </span><button class="backlink" type="button" data-select-kind="subdomain" data-select-key="${escapeHtml(entry.subdomain)}">${escapeHtml(entry.subdomain)}</button>` : ''}
        <span class="mono text-faint"> ${entry.port ? `:${escapeHtml(String(entry.port))}` : ''}</span>
        ${entry.cpe ? `<div class="mono text-faint">${escapeHtml(entry.cpe)}</div>` : ''}
      </div>`;
    })
    .join('');
}

const TRIAGE_STATUS_OPTIONS = [
  ['open', 'OPEN'],
  ['confirmed', 'CONFIRMED'],
  ['false_positive', 'FALSE POSITIVE'],
  ['accepted_risk', 'ACCEPTED RISK'],
  ['patched', 'PATCHED']
];

function triageSelectMarkup(item, snapshot) {
  const current = String(item.triage_status || 'open').toLowerCase();
  const affected = item.affected?.[0] || {};
  const scope = item.triage_scope || affected.product || affected.cpe || '';
  const target = snapshot.currentScan?.target || '';
  return `<select class="select-control triage-status-select" data-triage-status data-cve-id="${escapeHtml(item.cve_id || '')}" data-triage-target="${escapeHtml(target)}" data-triage-scope="${escapeHtml(scope)}" data-previous-status="${escapeHtml(current)}" aria-label="CVE triage status">${TRIAGE_STATUS_OPTIONS.map(([value, label]) => `<option value="${value}" ${value === current ? 'selected' : ''}>${label}</option>`).join('')}</select>`;
}

function entityPropertyRows(entity, snapshot) {
  const item = entity.item || {};
  switch (entity.kind) {
    case 'cve': {
      const breakdown = riskBreakdown(
        item.cvss_score,
        item.epss,
        item.kev,
        snapshot.currentScan?.exposure || 'external',
        Boolean(item.epss_spike)
      );
      return [
        { key: 'CVE', value: item.cve_id, mono: true },
        { key: 'Severity', html: `<span class="severity-badge ${severityClass(item.severity)}">${severityLabel(item.severity)}</span>` },
        { key: 'CVSS', value: `${formatNumber(item.cvss_score, 1)} / 10`, mono: true },
        { key: 'CVSS vector', value: item.cvss_vector || '—', mono: true },
        { key: 'EPSS', value: formatPercent(item.epss, 2), mono: true },
        { key: 'EPSS percentile', value: formatPercent(item.epss_percentile, 2), mono: true },
        { key: 'EPSS delta', value: item.epss_delta == null ? '-' : `${item.epss_delta >= 0 ? '+' : ''}${formatNumber(item.epss_delta, 3)}${item.epss_spike ? ' · SPIKE' : ''}`, mono: true },
        { key: 'Match confidence', value: String(item.match_confidence || 'confirmed').toUpperCase() },
        { key: 'Aliases', html: chips(item.aliases) },
        { key: 'Sources', html: chips(item.sources) },
        { key: 'Score conflict', value: (item.score_conflict || {}).has_conflict ? `NVD ${formatNumber(item.nvd_cvss, 1)} vs CNA ${formatNumber(item.cna_cvss, 1)} (Δ${formatNumber((item.score_conflict || {}).diff, 1)})` : 'NONE' },
        { key: 'VEX', value: [item.vex_status, item.vex_justification].filter(Boolean).join(' · ') || 'NOT PROVIDED' },
        { key: 'ATT&CK / CAPEC', html: chips([...(item.mitre_attack || []).map((entry) => entry.id || entry), ...(item.capec || []).map((entry) => entry.id || entry)]) },
        { key: 'Exploit refs', html: chips((item.exploit_refs || []).map((entry) => entry.id || entry.url || entry)) },
        { key: 'Regional refs', html: chips((item.regional_refs || []).map((entry) => entry.advisory_id || entry.id || entry.source)) },
        { key: 'CISA KEV', html: item.kev ? '<span class="kev-badge">YES</span>' : 'NO' },
        { key: 'KEV due', value: item.kev_due_date || '—', mono: true },
        { key: 'Triage status', html: triageSelectMarkup(item, snapshot) },
        { key: 'Triage note', value: item.triage_note || '—' },
        { key: 'TRI', value: `${formatNumber(item.tri, 2)} / 10`, mono: true },
        { key: 'TRI decomposition', value: `CVSSn ${formatNumber(breakdown.cvssN, 2)} · EPSSn ${formatNumber(breakdown.epssN, 2)} · KEV ${breakdown.kevWeight}`, mono: true },
        { key: 'Published', value: formatDate(item.published) },
        { key: 'Modified', value: formatDate(item.modified) }
      ];
    }
    case 'technology':
      return [
        { key: 'Name', value: item.name || item.product || '—' },
        { key: 'Vendor', value: item.vendor || '—', mono: true },
        { key: 'Product', value: item.product || '—', mono: true },
        { key: 'Version', value: item.version || '—', mono: true },
        { key: 'CPE 2.3', value: item.cpe || '—', mono: true },
        { key: 'Confidence', value: formatPercent(item.confidence, 0), mono: true },
        { key: 'Evidence', value: (item.evidence || []).join(' · ') || '—' },
        { key: 'Service', value: item.service ? `${item.subdomain}:${item.service.port}` : '—', mono: true }
      ];
    case 'service':
      return [
        { key: 'URL', html: externalLink(item.url) },
        { key: 'Host', value: item.subdomain || '—', mono: true },
        { key: 'Port', value: String(item.port ?? '—'), mono: true },
        { key: 'Scheme', value: item.scheme || '—', mono: true },
        { key: 'Status', value: item.status_code ? String(item.status_code) : '—', mono: true },
        { key: 'Title', value: item.title || '—' },
        { key: 'Server', value: item.server || '—', mono: true },
        { key: 'IP', value: item.ip || '—', mono: true },
        { key: 'TLS', value: item.tls?.enabled ? `${item.tls.version || 'TLS'} · ${item.tls.certificate?.issuer || 'issuer unknown'}` : 'not enabled' },
        { key: 'TLS days', value: item.tls?.certificate?.days_remaining != null ? String(item.tls.certificate.days_remaining) : '—', mono: true }
      ];
    case 'subdomain': {
      const dns = item.dns || {};
      return [
        { key: 'Host', value: item.name || item.label || '—', mono: true },
        { key: 'Resolved', value: item.resolved ? 'YES' : 'NO' },
        { key: 'Wildcard', value: item.wildcard ? 'YES' : 'NO' },
        { key: 'Sources', value: (item.sources || []).join(', ') || '—' },
        { key: 'A', value: (dns.A || []).join(', ') || '—', mono: true },
        { key: 'AAAA', value: (dns.AAAA || []).join(', ') || '—', mono: true },
        { key: 'CNAME', value: (dns.CNAME || []).join(', ') || '—', mono: true },
        { key: 'MX', value: (dns.MX || []).map((entry) => (typeof entry === 'string' ? entry : `${entry.preference} ${entry.exchange}`)).join(', ') || '—', mono: true },
        { key: 'Services', value: String((item.services || []).length), mono: true }
      ];
    }
    case 'ip':
      return [
        { key: 'Address', value: item.address || item.key || '—', mono: true },
        { key: 'Version', value: item.version || '—', mono: true },
        { key: 'Subdomain', value: item.subdomain || '—', mono: true },
        { key: 'Services', value: String((item.services || []).length), mono: true },
        { key: 'CVEs', value: String((item.cves || []).length), mono: true }
      ];
    case 'domain':
    default:
      return [
        { key: 'Target', value: snapshot.currentScan?.target || item.label || '—', mono: true },
        { key: 'Status', value: String(snapshot.currentScan?.status || '—').toUpperCase() },
        { key: 'Exposure', value: String(snapshot.currentScan?.exposure || '—').toUpperCase() },
        { key: 'Scan ID', value: snapshot.currentScan?.id || '—', mono: true },
        { key: 'Created', value: formatDate(snapshot.currentScan?.created_at) },
        { key: 'Subdomains', value: String(snapshot.assets?.subdomains?.length || 0), mono: true },
        { key: 'Services', value: String((snapshot.assets?.subdomains || []).reduce((sum, entry) => sum + (entry.services?.length || 0), 0)), mono: true },
        { key: 'CVEs', value: String(snapshot.vulnerabilities?.items?.length || 0), mono: true }
      ];
  }
}

function backlinksFor(entity, snapshot, model) {
  const links = [];
  const push = (kind, key, label, meta = '') => {
    if (!key) return;
    const id = `${kind}:${key}`;
    if (links.some((entry) => entry.id === id)) return;
    if (entity.node && entity.node.id === model?.byEntity.get(id)?.id) return;
    links.push({ id, kind, key, label, meta });
  };
  const item = entity.item || {};
  if (entity.kind === 'cve') {
    for (const affected of item.affected || []) {
      push('subdomain', affected.subdomain, affected.subdomain, 'HOST');
      push('technology', affected.cpe || affected.technology, affected.technology || affected.cpe, 'CPE');
    }
    push('domain', snapshot.currentScan?.target, snapshot.currentScan?.target, 'SCAN');
  } else if (entity.kind === 'technology') {
    if (item.subdomain) push('subdomain', item.subdomain, item.subdomain, 'HOST');
    if (item.service) {
      push(
        'service',
        `${item.subdomain}:${item.service.port}`,
        `${item.subdomain}:${item.service.port}`,
        'PORT'
      );
    }
    for (const cve of item.cves || []) push('cve', cve.cve_id, cve.cve_id, severityLabel(cve.severity));
  } else if (entity.kind === 'service') {
    if (item.subdomain) push('subdomain', item.subdomain, item.subdomain, 'HOST');
    if (item.ip) push('ip', item.ip, item.ip, 'IP');
    for (const cve of item.cves || []) push('cve', cve.cve_id, cve.cve_id, severityLabel(cve.severity));
  } else if (entity.kind === 'subdomain') {
    push('domain', snapshot.currentScan?.target, snapshot.currentScan?.target, 'DOMAIN');
    for (const address of [...(item.dns?.A || []), ...(item.dns?.AAAA || [])]) {
      push('ip', address, address, 'IP');
    }
    for (const service of item.services || []) {
      push(
        'service',
        `${item.name}:${service.port}`,
        `${item.name}:${service.port}`,
        'PORT'
      );
    }
    for (const cve of item.cves || []) push('cve', cve.cve_id, cve.cve_id, severityLabel(cve.severity));
  } else if (entity.kind === 'ip') {
    if (item.subdomain) push('subdomain', item.subdomain, item.subdomain, 'HOST');
    for (const service of item.services || []) {
      push(
        'service',
        `${item.subdomain}:${service.port}`,
        `${item.subdomain}:${service.port}`,
        'PORT'
      );
    }
  } else if (entity.kind === 'domain') {
    for (const subdomain of snapshot.assets?.subdomains || []) {
      push('subdomain', subdomain.name, subdomain.name, 'HOST');
    }
  }
  return links;
}

function aiMarkup(item, snapshot) {
  if (!item) {
    const ai = snapshot.ai || {};
    const report = ai.report;
    const status = String(ai.status || report?.status || 'never').toUpperCase();
    const summary = String(report?.executive_summary || '').trim();
    const badgeClass =
      status === 'COMPLETED'
        ? 'is-confirmed'
        : status === 'FAILED'
          ? 'is-false-positive'
          : 'is-review';
    return `<div class="ai-verdict-card">
      <div class="flex items-center justify-between gap-2"><span class="verdict-badge ${badgeClass}">${escapeHtml(status)}</span><span class="mono text-faint">${report?.model ? escapeHtml(report.model) : 'grounded triage'}</span></div>
      <p>${summary ? escapeHtml(summary.slice(0, 260)) : 'The AI Oracle receives only verified database facts and returns applicability, false-positive and remediation guidance.'}</p>
      ${report?.error ? `<p class="text-critical">${escapeHtml(report.error)}</p>` : ''}
      <button class="btn btn-ghost btn-sm" type="button" data-run-ai="${escapeHtml(snapshot.currentScanId || '')}">${icon('sparkles')} ${status === 'COMPLETED' ? 'RE-RUN ORACLE' : 'RUN ORACLE'}</button>
    </div>`;
  }
  const verdict = item.ai_verdict || (item.ai_applicable === true ? 'confirmed' : item.ai_applicable === false ? 'false_positive' : '');
  const badgeClass =
    verdict === 'confirmed' || verdict === 'true'
      ? 'is-confirmed'
      : verdict === 'false_positive'
        ? 'is-false-positive'
        : 'is-review';
  return `<div class="ai-verdict-card">
    <div class="flex items-center justify-between gap-2">
      <span class="verdict-badge ${badgeClass}">${escapeHtml(verdict ? verdict.toUpperCase().replaceAll('_', ' ') : 'NEEDS REVIEW')}</span>
      <span class="mono text-faint">${item.ai_confidence != null ? `confidence ${formatNumber(item.ai_confidence, 2)}` : 'no confidence'}</span>
    </div>
    ${item.ai_reasoning ? `<p>${escapeHtml(item.ai_reasoning)}</p>` : '<p>No grounded applicability verdict stored for this CVE.</p>'}
    ${item.ai_recommendation ? `<p class="ai-recommendation">${escapeHtml(item.ai_recommendation)}</p>` : ''}
    <button class="btn btn-ghost btn-sm" type="button" data-run-ai="${escapeHtml(snapshot.currentScanId || '')}">${icon('sparkles')} ${verdict ? 'RE-RUN TRIAGE' : 'RUN TRIAGE'}</button>
  </div>`;
}

function chatMarkup(snapshot) {
  const chat = snapshot.chat || { messages: [], loading: false, autoFilter: true };
  const messages = chat.messages || [];
  const scanId = snapshot.currentScanId || '0';
  const presets = [
    ['Топ критических с KEV', 'Top critical with KEV'],
    ['Только подтверждённые версии', 'Only confirmed versions'],
    ['Проблемы TLS / HSTS / DNS', 'TLS / HSTS / DNS issues'],
    ['Сбросить все фильтры', 'Reset all filters']
  ];
  const messageMarkup = messages
    .map((message) => {
      const role = message.role === 'user' ? 'user' : 'assistant';
      const action = message.ui_action || {};
      const counts = action.matched_counts || {};
      const apply = role === 'assistant' && action.type === 'apply_filter'
        ? `<button class="chat-apply" type="button" data-chat-apply="${escapeHtml(message.id ?? '')}">${icon('filter')} ${t('APPLY FILTER')} (${formatNumber(counts.matched_nodes, 0)})</button>`
        : '';
      return `<div class="chat-message is-${role}"><div class="chat-message-meta"><span>${role === 'user' ? t('YOU') : 'TWILIGHT AI'}</span><span>${escapeHtml(formatDate(message.created_at))}</span></div><div class="chat-message-body">${escapeHtml(message.content || '')}</div>${apply}</div>`;
    })
    .join('');
  return `<div class="chat-shell">
    <div class="chat-head"><span class="chat-title">${icon('message-square-text')} ${t('AI PERIMETER CHAT')}</span><span class="mono text-faint">${scanId === '0' ? t('GLOBAL CVE BASE') : t('ACTIVE SCAN')}</span></div>
    <div class="chat-messages">${messageMarkup || `<div class="chat-empty">${t('Ask about assets, technologies, KEV, CVE severity, TLS/HSTS/DNS posture or dependencies.')}</div>`}</div>
    ${chat.loading ? `<div class="chat-loading"><span class="spinner"></span>${t('AI IS FILTERING THE PERIMETER')}</div>` : ''}
    ${chat.error ? `<div class="chat-error text-critical">${escapeHtml(chat.error)}</div>` : ''}
    <div class="chat-presets">${presets.map(([ru, en]) => `<button type="button" class="chat-preset" data-chat-preset="${escapeHtml(en)}">${escapeHtml(t(en) || ru)}</button>`).join('')}</div>
    <label class="chat-auto"><input type="checkbox" data-chat-auto ${chat.autoFilter !== false ? 'checked' : ''}/> ${t('AUTO-FILTER')}</label>
    <div class="chat-compose"><textarea data-chat-input rows="3" maxlength="4000" placeholder="${t('Ask in natural language…')}"></textarea><button class="btn btn-accent btn-sm" type="button" data-chat-send ${chat.loading ? 'disabled' : ''}>${icon('send')} ${t('SEND')}</button></div>
    <div class="chat-actions"><button class="micro-button" type="button" data-chat-clear>${t('CLEAR HISTORY')}</button></div>
  </div>`;
}

function triBreakdownHtml(item, snapshot) {
  const breakdown = riskBreakdown(
    item.cvss_score,
    item.epss,
    item.kev,
    snapshot.currentScan?.exposure || 'external',
    Boolean(item.epss_spike)
  );
  return `<div class="formula-block">
    <code>TRI = 10 × (0.45·${formatNumber(breakdown.cvssN, 3)} + 0.25·${formatNumber(breakdown.epssN, 2)} + 0.30·${breakdown.kevWeight}) × ${breakdown.multiplier}</code><br />
    <code>= 10 × ${formatNumber(breakdown.weighted, 3)} × ${breakdown.multiplier} = ${formatNumber(breakdown.tri - breakdown.epssSpikeBonus, 2)}</code>
    ${breakdown.kevFloor ? '<br /><code>CISA KEV floor applied → ≥ 8.00</code>' : ''}
    ${breakdown.epssSpike ? `<br /><code>EPSS spike bonus +0.50 applied → ${formatNumber(breakdown.tri, 2)}</code>` : ''}
  </div>`;
}

function chips(values, limit = 12) {
  const items = (values || []).filter(Boolean).slice(0, limit);
  if (!items.length) return '<span class="mono text-faint">—</span>';
  return `<div class="backlink-list">${items
    .map((value) => `<span class="backlink">${escapeHtml(String(value))}</span>`)
    .join('')}</div>`;
}

function osintSections(entity, snapshot, compact = false) {
  const sections = [];
  const item = entity.item || {};
  const scanOsint = snapshot.osint || {};
  const ownOsint = item.osint || {};
  const isDomain = entity.kind === 'domain';
  const isIp = entity.kind === 'ip';
  const isSubdomain = entity.kind === 'subdomain';
  if (!isDomain && !isIp && !isSubdomain) return sections;

  const rdap = isDomain ? scanOsint.rdap || ownOsint.rdap || {} : {};
  if (rdap && Object.keys(rdap).length) {
    const rows = [
      { key: 'Registrar', value: rdap.registrar || '—' },
      { key: 'Created', value: rdap.created || '—' },
      { key: 'Expires', value: rdap.expires || '—' },
      { key: 'Updated', value: rdap.updated || '—' },
      { key: 'Statuses', value: (rdap.statuses || []).join(', ') || '—' },
      { key: 'Nameservers', value: (rdap.nameservers || []).join(', ') || '—' }
    ];
    const body = compact
      ? `<dl class="inspector-kv">${rows.map((row) => `<dt>${escapeHtml(row.key)}</dt><dd>${escapeHtml(row.value)}</dd>`).join('')}</dl>`
      : kvRows(rows.map((row) => ({ ...row, mono: true })));
    sections.push(
      compact
        ? inspectorSection('RDAP / REGISTRATION', body, 'globe-2')
        : section('RDAP / REGISTRATION', body, 'globe-2')
    );
  }

  if (isIp) {
    const asn = ownOsint.asn || '';
    const org = ownOsint.asn_name || ownOsint.org || '';
    const networkRows = [
      { key: 'ASN', value: asn ? `AS${String(asn).replace(/^AS/i, '')}` : '—', mono: true },
      { key: 'Organisation', value: org || '—' },
      { key: 'Prefix', value: ownOsint.prefix || '—', mono: true },
      { key: 'InternetDB ports', value: (ownOsint.ports || []).join(', ') || '—', mono: true },
      { key: 'Tags', value: (ownOsint.tags || []).join(', ') || '—' },
      { key: 'Hostnames', value: (ownOsint.hostnames || []).join(', ') || '—' },
      { key: 'CPEs', value: (ownOsint.cpes || []).join(', ') || '—' },
      { key: 'Known CVEs', value: String((ownOsint.vulns || []).length) }
    ];
    const hasNetwork = asn || org || ownOsint.prefix;
    const hasInternetDb = ownOsint.internetdb && Object.keys(ownOsint.internetdb).length;
    if (hasNetwork || hasInternetDb) {
      const body = compact
        ? `<dl class="inspector-kv">${networkRows.map((row) => `<dt>${escapeHtml(row.key)}</dt><dd>${escapeHtml(row.value)}</dd>`).join('')}</dl>${(ownOsint.vulns || []).length ? `<div class="backlink-list">${(ownOsint.vulns || []).slice(0, 8).map((cve) => `<span class="backlink">${escapeHtml(cve)}</span>`).join('')}</div>` : ''}`
        : kvRows(networkRows) +
          ((ownOsint.vulns || []).length
            ? `<div class="backlink-list">${(ownOsint.vulns || []).slice(0, 12).map((cve) => `<span class="backlink">${escapeHtml(cve)}</span>`).join('')}</div>`
            : '');
      sections.push(
        compact
          ? inspectorSection('ASN / SHODAN INTERNETDB', body, 'network')
          : section('ASN / SHODAN INTERNETDB', body, 'network')
      );
    }
  }

  const saas =
    (isDomain ? scanOsint.saas : null) ||
    ownOsint.saas ||
    ownOsint.saas_providers ||
    [];
  if (saas.length) {
    const body = `<div class="backlink-list">${saas
      .slice(0, 16)
      .map(
        (provider) =>
          `<span class="backlink" title="${escapeHtml((provider.evidence || []).join(' · '))}">${escapeHtml(provider.name || provider.id || 'provider')} <span class="text-faint">${escapeHtml(provider.category || '')}</span></span>`
      )
      .join('')}</div>`;
    sections.push(
      compact
        ? inspectorSection('SAAS / CLOUD STACK', body, 'cloud')
        : section('SAAS / CLOUD STACK', body, 'cloud')
    );
  }

  const saasFromDns = Array.isArray(ownOsint.saas_providers)
    ? ownOsint.saas_providers
    : [];
  if (!saas.length && saasFromDns.length) {
    sections.push(
      compact
        ? inspectorSection('SAAS / CLOUD STACK', chips(saasFromDns.map((item) => item.name || item.id)), 'cloud')
        : section('SAAS / CLOUD STACK', chips(saasFromDns.map((item) => item.name || item.id)), 'cloud')
    );
  }

  const wayback = isDomain ? scanOsint.wayback_urls || [] : [];
  if (wayback.length) {
    const body = `<div class="match-list">${wayback
      .slice(0, compact ? 8 : 20)
      .map((entry) => {
        const url = typeof entry === 'string' ? entry : entry.url;
        return `<div class="match-item">${externalLink(url)}</div>`;
      })
      .join('')}</div>`;
    sections.push(
      compact
        ? inspectorSection('HISTORICAL URLS / WAYBACK', body, 'history')
        : section('HISTORICAL URLS / WAYBACK', body, 'history')
    );
  }

  const posture = isDomain ? scanOsint.posture || {} : ownOsint.posture || {};
  if (posture && Object.keys(posture).length) {
    const postureStats = posture.stats || {};
    const headerMissing = posture.headers?.missing || posture.headers_missing || [];
    const tls = posture.tls || {};
    const email = posture.email || {};
    const securityTxt = posture.web?.security_txt || {};
    const findings = posture.findings || [];
    const rows = [
      { key: 'Score', value: posture.score != null ? `${posture.score} / 100` : '—', mono: true },
      { key: 'Findings', value: String(postureStats.total ?? findings.length), mono: true },
      { key: 'Missing headers', value: headerMissing.join(', ') || 'none' },
      { key: 'DMARC', value: email.dmarc_policy || 'none', mono: true },
      { key: 'TLS expiring', value: String((tls.expiring_soon || []).length), mono: true },
      { key: 'Dangling CNAME', value: String((posture.dns?.dangling_cnames || []).length), mono: true },
      { key: 'security.txt', value: securityTxt.present ? 'present' : 'missing', mono: true }
    ];
    const findingLines = findings
      .slice(0, compact ? 3 : 10)
      .map(
        (finding) =>
          `<div class="match-item"><span class="severity-badge ${severityClass(finding.severity)}">${escapeHtml(String(finding.severity || 'none').toUpperCase())}</span> ${escapeHtml(finding.title || '')}</div>`
      )
      .join('');
    const body = compact
      ? `<dl class="inspector-kv">${rows.slice(0, 4).map((row) => `<dt>${escapeHtml(row.key)}</dt><dd>${escapeHtml(row.value)}</dd>`).join('')}</dl>${findingLines}`
      : kvRows(rows) + (findingLines ? `<div class="match-list">${findingLines}</div>` : '');
    sections.push(
      compact
        ? inspectorSection('POSTURE AUDIT', body, 'shield-check')
        : section('POSTURE AUDIT', body, 'shield-check')
    );
  }
  return sections;
}

function entitySections(entity, snapshot, model, compact = false) {
  const item = entity.item || {};
  const sections = [];
  const rows = entityPropertyRows(entity, snapshot);
  sections.push(section('PROPERTIES', kvRows(rows), 'file-text'));
  if (entity.kind === 'cve') {
    sections.push(section('TRI DECOMPOSITION', triBreakdownHtml(item, snapshot), 'gauge'));
    sections.push(section('AFFECTED ASSETS', `<div class="match-list">${affectedRows(item)}</div>`, 'crosshair'));
    if (entity.item.description) {
      sections.push(section('NVD DESCRIPTION', `<p class="dossier-description">${escapeHtml(entity.item.description)}</p>`, 'book-open'));
    }
    if ((item.cwe || []).length) {
      sections.push(section('WEAKNESSES', `<div class="backlink-list">${item.cwe.map((cwe) => `<span class="backlink">${escapeHtml(cwe)}</span>`).join('')}</div>`, 'braces'));
    }
    if ((item.references || []).length) {
      sections.push(section('REFERENCES', `<div class="match-list">${item.references.map((reference) => `<div class="match-item">${externalLink(reference)}</div>`).join('')}</div>`, 'link'));
    }
  } else if (entity.kind === 'technology') {
    sections.push(section('FINGERPRINT EVIDENCE', `<div class="match-list">${(item.evidence || []).map((entry) => `<div class="match-item">${escapeHtml(entry)}</div>`).join('') || '<div class="match-item">No evidence records.</div>'}</div>`, 'scan-search'));
    sections.push(section('RELATED CVEs', `<div class="match-list">${(item.cves || []).map((cve) => `<div class="match-item"><button class="backlink" type="button" data-select-kind="cve" data-select-key="${escapeHtml(cve.cve_id)}">${escapeHtml(cve.cve_id)}</button> <span class="text-faint">TRI ${formatNumber(cve.tri, 1)}</span></div>`).join('') || '<div class="match-item">No confirmed CVE for this CPE.</div>'}</div>`, 'shield-alert'));
  } else if (entity.kind === 'service') {
    const headers = item.headers && Object.keys(item.headers).length
      ? `<div class="mono-block">${Object.entries(item.headers).map(([key, value]) => `${escapeHtml(key)}: ${escapeHtml(value)}`).join('\n')}</div>`
      : '';
    sections.push(section('HTTP HEADERS', headers || '<div class="match-item">No response headers captured.</div>', 'file-code-2'));
    sections.push(section('RELATED CVEs', `<div class="match-list">${(item.cves || []).map((cve) => `<div class="match-item"><button class="backlink" type="button" data-select-kind="cve" data-select-key="${escapeHtml(cve.cve_id)}">${escapeHtml(cve.cve_id)}</button> <span class="text-faint">TRI ${formatNumber(cve.tri, 1)}</span></div>`).join('') || '<div class="match-item">No confirmed CVE on this service.</div>'}</div>`, 'shield-alert'));
  } else if (entity.kind === 'subdomain') {
    const services = (item.services || [])
      .map((service) => `<div class="match-item"><button class="backlink" type="button" data-select-kind="service" data-select-key="${escapeHtml(`${item.name}:${service.port}`)}">:${escapeHtml(String(service.port))} ${escapeHtml(service.scheme || '')}</button> <span class="text-faint">${escapeHtml(service.title || service.server || '')}</span></div>`)
      .join('');
    sections.push(section('SERVICES', services || '<div class="match-item">No open web services.</div>', 'plug'));
  } else if (entity.kind === 'ip') {
    const services = (item.services || [])
      .map((service) => `<div class="match-item">:${escapeHtml(String(service.port))} ${escapeHtml(service.scheme || '')} ${escapeHtml(service.title || '')}</div>`)
      .join('');
    sections.push(section('EXPOSED SERVICES', services || '<div class="match-item">No services recorded for this address.</div>', 'plug'));
  } else if (entity.kind === 'domain') {
    const summary = summarizeRisk(snapshot.vulnerabilities?.items || []);
    sections.push(section('RISK TOTALS', `<div class="metric-grid">
      <div class="metric-card"><div class="metric-label">CONFIRMED CVE</div><div class="metric-value">${summary.total}</div></div>
      <div class="metric-card"><div class="metric-label">CISA KEV</div><div class="metric-value">${summary.kev}</div></div>
      <div class="metric-card"><div class="metric-label">CRITICAL</div><div class="metric-value">${summary.critical}</div></div>
      <div class="metric-card"><div class="metric-label">MAX TRI</div><div class="metric-value">${formatNumber(summary.maxTri, 1)}</div></div>
    </div>`, 'gauge'));
  }
  sections.push(...osintSections(entity, snapshot, false));
  if (!compact) {
    const links = backlinksFor(entity, snapshot, model);
    sections.push(section('BACKLINKS', links.length ? `<div class="backlink-list">${links.map((link) => `<button class="backlink" type="button" data-select-kind="${escapeHtml(link.kind)}" data-select-key="${escapeHtml(link.key)}">[[${escapeHtml(link.kind)}:${escapeHtml(link.label)}]]</button>`).join('')}</div>` : '<div class="match-item">No backlinks in this scan.</div>', 'arrow-left-right'));
    sections.push(section('AI ORACLE', aiMarkup(entity.kind === 'cve' ? item : null, snapshot), 'sparkles'));
  }
  return sections;
}

export function renderEntityDossier(container, snapshot, selection, model) {
  if (!selection) {
    container.innerHTML = `<div class="view-shell"><div class="empty-state"><div class="empty-state-icon">${icon('mouse-pointer-2')}</div><h3>NO DOSSIER SELECTED</h3><p>Choose an asset, CPE or CVE in the vault, graph, piano-roll or timeline.</p></div></div>`;
    return;
  }
  const entity = resolveEntity(snapshot, selection, model);
  if (!entity) {
    container.innerHTML = `<div class="view-shell"><div class="empty-state"><h3>ENTITY NOT FOUND</h3><p>The selected entity is not present in the active scan.</p></div></div>`;
    return;
  }
  const item = entity.item || {};
  const title = entity.kind === 'cve' ? item.cve_id : item.label || item.name || item.key;
  const subtitle =
    entity.kind === 'cve'
      ? 'Verified CVE evidence from NVD, CISA KEV, FIRST EPSS and the local TRI model.'
      : `${ENTITY_LABELS[entity.kind] || entity.kind.toUpperCase()} · ${snapshot.currentScan?.target || ''}`;
  const severity =
    entity.kind === 'cve'
      ? `<span class="severity-badge ${severityClass(item.severity)}">${severityLabel(item.severity)}</span>`
      : `<span class="status-pill">${escapeHtml(entity.kind.toUpperCase())}</span>`;
  const sections = entitySections(entity, snapshot, model, false);
  const left = sections.slice(0, Math.ceil(sections.length / 2));
  const right = sections.slice(Math.ceil(sections.length / 2));
  container.innerHTML = `<div class="view-shell dossier-screen">
    <div class="view-heading dossier-hero">
      <div>
        <div class="view-kicker">${icon(ENTITY_ICONS[entity.kind] || 'file-text')} ${escapeHtml(ENTITY_LABELS[entity.kind] || 'ENTITY')} / DOSSIER</div>
        <h2 class="view-title">${escapeHtml(title)}</h2>
        <p class="view-subtitle">${escapeHtml(subtitle)}</p>
        <div class="dossier-meta">${severity}${item.tri != null ? `<span>TRI ${formatNumber(item.tri, 2)}</span>` : ''}${item.kev ? '<span class="kev-badge">CISA KEV</span>' : ''}${item.cvss_score != null ? `<span>CVSS ${formatNumber(item.cvss_score, 1)}</span>` : ''}</div>
      </div>
      <div class="view-actions">
        <button class="btn btn-ghost" type="button" data-copy-ref>${icon('copy')} COPY REF</button>
        <button class="btn btn-accent" type="button" data-run-ai="${escapeHtml(snapshot.currentScanId || '')}">${icon('sparkles')} RUN AI</button>
      </div>
    </div>
    <div class="dossier-grid">
      <div class="dossier-column">${left.join('')}</div>
      <div class="dossier-column">${right.join('')}</div>
    </div>
  </div>`;
  hydrateIcons();
}

export class VaultExplorer {
  constructor(root, { state, onSelectScan, onRefresh, onSelect, onOpen, toast }) {
    this.root = root;
    this.state = state;
    this.onSelectScan = onSelectScan;
    this.onRefresh = onRefresh;
    this.onSelect = onSelect;
    this.onOpen = onOpen;
    this.toast = toast;
    this.controller = new AbortController();
    this.expanded = new Set();
    this.revealed = new Set();
    this.lastScanId = null;
    this.lastModel = null;
    this.bind();
  }

  bind() {
    const signal = this.controller.signal;
    $('#scan-select', this.root)?.addEventListener(
      'change',
      (event) => this.onSelectScan?.(event.target.value),
      { signal }
    );
    $('#scan-refresh', this.root)?.addEventListener('click', () => this.onRefresh?.(), { signal });
    $('#vault-collapse', this.root)?.addEventListener('click', () => this.state.toggleVault(true), { signal });
    $('#vault-search', this.root)?.addEventListener(
      'input',
      debounce((event) => this.state.setVaultQuery(event.target.value), 150),
      { signal }
    );
    $('#vault-expand-all', this.root)?.addEventListener(
      'click',
      () => {
        if (this.lastModel) this.collectIds(this.lastModel.root).forEach((id) => this.expanded.add(id));
        this.render(this.state.state);
      },
      { signal }
    );
    $('#vault-collapse-all', this.root)?.addEventListener(
      'click',
      () => {
        this.expanded.clear();
        if (this.lastModel) this.expanded.add(this.lastModel.root.id);
        this.render(this.state.state);
      },
      { signal }
    );
    $('#asset-tree', this.root)?.addEventListener(
      'click',
      (event) => {
        const more = event.target.closest('[data-tree-more]');
        if (more) {
          event.stopPropagation();
          this.revealed.add(more.dataset.treeMore);
          this.render(this.state.state);
          return;
        }
        const caret = event.target.closest('[data-tree-toggle]');
        if (caret) {
          event.stopPropagation();
          const id = caret.dataset.treeToggle;
          if (this.expanded.has(id)) this.expanded.delete(id);
          else this.expanded.add(id);
          this.render(this.state.state);
          return;
        }
        const row = event.target.closest('[data-tree-id]');
        if (row) {
          this.selectNode(row.dataset.treeId);
        }
      },
      { signal }
    );
    $('#asset-tree', this.root)?.addEventListener(
      'dblclick',
      (event) => {
        const row = event.target.closest('[data-tree-id]');
        if (!row) return;
        const node = this.findNode(row.dataset.treeId);
        if (node) this.onOpen?.(node);
      },
      { signal }
    );
    $('#asset-tree', this.root)?.addEventListener(
      'keydown',
      (event) => {
        const row = event.target.closest('[data-tree-id]');
        if (!row) return;
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault();
          this.selectNode(row.dataset.treeId);
        } else if (event.key === 'ArrowRight') {
          event.preventDefault();
          const node = this.findNode(row.dataset.treeId);
          if (node?.children?.length) {
            this.expanded.add(node.id);
            this.render(this.state.state);
          }
        } else if (event.key === 'ArrowLeft') {
          event.preventDefault();
          const node = this.findNode(row.dataset.treeId);
          if (node) {
            this.expanded.delete(node.id);
            this.render(this.state.state);
          }
        }
      },
      { signal }
    );
  }

  collectIds(node) {
    const ids = [node.id];
    for (const child of node.children || []) ids.push(...this.collectIds(child));
    return ids;
  }

  findNode(id) {
    if (!this.lastModel) return null;
    const stack = [this.lastModel.root];
    while (stack.length) {
      const node = stack.pop();
      if (node.id === id) return node;
      stack.push(...(node.children || []));
    }
    return null;
  }

  selectNode(id) {
    const node = this.findNode(id);
    if (!node) return;
    this.onSelect?.(node.kind, node.key, node.item, { source: 'vault' });
  }

  syncExpanded(model, snapshot) {
    if (this.lastScanId !== snapshot.currentScanId) {
      this.lastScanId = snapshot.currentScanId;
      this.expanded.clear();
      this.expanded.add(model.root.id);
      for (const child of model.root.children) this.expanded.add(child.id);
      const selected = snapshot.selection;
      if (selected) this.revealPath(model, selected);
    }
    if (snapshot.selection) this.revealPath(model, snapshot.selection);
  }

  revealPath(model, selection) {
    const stack = [{ node: model.root, path: [] }];
    while (stack.length) {
      const { node, path } = stack.pop();
      if (node.kind === selection.kind && node.key === selection.key) {
        for (const id of path) this.expanded.add(id);
        return;
      }
      for (const child of node.children || []) {
        stack.push({ node: child, path: [...path, node.id] });
      }
    }
  }

  nodeMatches(node, query) {
    if (!query) return true;
    return [node.label, node.key, node.meta, node.tag, node.item?.cpe, node.item?.cve_id]
      .filter(Boolean)
      .some((value) => String(value).toLowerCase().includes(query));
  }

  subtreeMatches(node, query) {
    if (this.nodeMatches(node, query)) return true;
    return (node.children || []).some((child) => this.subtreeMatches(child, query));
  }

  renderRows(node, query, depth = 0) {
    const aiFilter = this.state.state.aiFilter;
    if (
      aiFilter?.active &&
      node.kind === 'subdomain' &&
      (aiFilter.subdomains || []).length &&
      !aiFilter.subdomains.includes(node.label)
    ) {
      return '';
    }
    if (query && !this.subtreeMatches(node, query)) return '';
    const selected = this.state.state.selection;
    const isSelected = selected && selected.kind === node.kind && selected.key === node.key;
    const open = query ? node.children.some((child) => this.subtreeMatches(child, query)) : this.expanded.has(node.id);
    const hasChildren = node.children.length > 0;
    const caret = hasChildren
      ? `<button class="tree-caret ${open ? 'is-expanded' : ''}" type="button" data-tree-toggle="${escapeHtml(node.id)}" aria-label="${open ? 'Collapse' : 'Expand'}">${icon('chevron-right')}</button>`
      : '<span class="tree-caret is-leaf"></span>';
    const row = `<div class="tree-row ${rankClass(node.severity)} ${isSelected ? 'is-selected' : ''}" style="--depth:${depth}" role="treeitem" tabindex="0" data-tree-id="${escapeHtml(node.id)}" aria-expanded="${open}">
      ${caret}
      <span class="tree-icon">${icon(ENTITY_ICONS[node.kind] || 'file')}</span>
      <span class="tree-label">${escapeHtml(node.label)}</span>
      <span class="tree-meta">${node.cveCount ? `<span class="tree-tag">${node.cveCount} CVE</span>` : ''}${node.meta ? `<span>${escapeHtml(node.meta)}</span>` : ''}<span class="tree-risk ${rankClass(node.severity)}"></span></span>
    </div>`;
    if (!open || !hasChildren) return row;
    const matching = node.children.filter((child) => !query || this.subtreeMatches(child, query));
    const visible = query || this.revealed.has(node.id)
      ? matching
      : matching.slice(0, 50);
    const children = visible
      .map((child) => this.renderRows(child, query, depth + 1))
      .join('');
    const more =
      matching.length > visible.length
        ? `<button class="tree-more" type="button" data-tree-more="${escapeHtml(node.id)}">${t('SHOW MORE')} (+${Math.min(50, matching.length - visible.length)})</button>`
        : '';
    return `${row}<div class="tree-children" role="group">${children}${more}</div>`;
  }

  render(snapshot = this.state.state) {
    const model = snapshot.assets
      ? buildVaultModel(snapshot.assets, snapshot.vulnerabilities?.items || [], snapshot.currentScan)
      : null;
    this.lastModel = model;
    const select = $('#scan-select', this.root);
    if (select) {
      const options = snapshot.scans
        .map(
          (scan) => `<option value="${escapeHtml(scan.id)}" ${scan.id === snapshot.currentScanId ? 'selected' : ''}>${escapeHtml(scan.target)} · ${escapeHtml(String(scan.status).toUpperCase())} · ${escapeHtml(formatDateShort(scan.created_at))} · ${escapeHtml(String(scan.stats?.vulnerabilities ?? 0))} CVE</option>`
        )
        .join('');
      select.innerHTML = options || '<option value="">NO SCANS</option>';
    }
    const scan = snapshot.currentScan;
    const target = $('#vault-current-target', this.root);
    if (target) target.textContent = scan?.target || 'NO SCAN SELECTED';
    const status = $('#vault-status', this.root);
    if (status) {
      status.textContent = scan ? String(scan.status || 'idle').toUpperCase() : 'IDLE';
      status.className = `status-pill is-${scan ? String(scan.status || 'idle') : 'idle'}`;
    }
    const meta = $('#vault-current-meta', this.root);
    if (meta) {
      meta.textContent = scan
        ? `#${String(scan.id).slice(0, 8)} · ${String(scan.exposure || 'external').toUpperCase()} · ${formatDate(scan.created_at)}`
        : 'Choose a scan or start a new passive perimeter run.';
    }
    const summary = summarizeRisk(snapshot.vulnerabilities?.items || []);
    const riskLine = $('#vault-risk-line', this.root);
    const riskText = $('#vault-risk-text', this.root);
    const riskDot = $('#vault-risk-dot', this.root);
    if (riskLine && riskText && riskDot) {
      riskLine.classList.toggle('is-hidden', !summary.total);
      const severity =
        summary.critical > 0 ? 'critical' : summary.high > 0 ? 'high' : summary.medium > 0 ? 'medium' : summary.low > 0 ? 'low' : 'none';
      riskDot.className = `risk-dot is-${severity}`;
      riskText.textContent = `${summary.total} CVE · ${summary.kev} KEV · MAX TRI ${formatNumber(summary.maxTri, 1)}`;
    }
    const progress = $('#scan-progress', this.root);
    const running = scan && ['running', 'queued', 'pending'].includes(scan.status);
    progress?.classList.toggle('is-hidden', !running);
    if (running) {
      const percent = stageProgress(scan);
      const label = $('#scan-stage-label', this.root);
      const pct = $('#scan-progress-pct', this.root);
      const bar = $('#scan-progress-bar', this.root);
      const stages = $('#scan-stage-list', this.root);
      if (label) label.textContent = String(scan.stats?.stage || 'recon').toUpperCase();
      if (pct) pct.textContent = `${Math.round(percent)}%`;
      if (bar) bar.style.width = `${percent}%`;
      if (stages) {
        stages.innerHTML = SCAN_STAGES.map((entry) => {
          const index = SCAN_STAGES.findIndex((item) => item.id === entry.id);
          const active = SCAN_STAGES.findIndex((item) => item.id === scan.stats?.stage);
          const state = index < active ? 'is-complete' : index === active ? 'is-active' : '';
          return `<span class="stage-dot ${state}" title="${entry.label}"></span>`;
        }).join('');
      }
    }
    const counts = $('#vault-counts', this.root);
    if (counts) {
      counts.innerHTML = `<span><b>${model?.counts.subdomains ?? 0}</b> HOSTS</span><span><b>${model?.counts.services ?? 0}</b> SERVICES</span><span><b>${model?.counts.cves ?? 0}</b> CVE</span>`;
    }
    const tree = $('#asset-tree', this.root);
    if (tree) {
      if (!model) {
        tree.innerHTML = `<div class="vault-empty"><div class="vault-empty-glyph"><span></span><span></span><span></span><span></span></div><p>NO ACTIVE VECTOR</p><span>Start a passive scan to construct the domain → IP → CPE → CVE matrix.</span></div>`;
      } else {
        this.syncExpanded(model, snapshot);
        const query = String(snapshot.vaultQuery || '').trim().toLowerCase();
        const rows = this.renderRows(model.root, query);
        tree.innerHTML = rows || `<div class="tree-empty">No asset matches “${escapeHtml(query)}”.</div>`;
      }
    }
    const search = $('#vault-search', this.root);
    if (search && search.value !== snapshot.vaultQuery) search.value = snapshot.vaultQuery || '';
    hydrateIcons();
  }

  destroy() {
    this.controller.abort();
  }
}

export class InspectorView {
  constructor(root, { state, onSelect, onOpenDossier, onRunAi, onToast }) {
    this.root = root;
    this.state = state;
    this.onSelect = onSelect;
    this.onOpenDossier = onOpenDossier;
    this.onRunAi = onRunAi;
    this.onToast = onToast;
    this.controller = new AbortController();
    this.bind();
  }

  bind() {
    const signal = this.controller.signal;
    $('#inspector-tabs', this.root)?.addEventListener(
      'click',
      (event) => {
        const tab = event.target.closest('[data-inspector-tab]');
        if (tab) this.state.setInspectorTab(tab.dataset.inspectorTab);
      },
      { signal }
    );
    $('#inspector-collapse', this.root)?.addEventListener('click', () => this.state.toggleInspector(true), { signal });
    $('#inspector-copy', this.root)?.addEventListener('click', () => this.copyReference(), { signal });
    $('#inspector-content', this.root)?.addEventListener(
      'click',
      (event) => {
        const link = event.target.closest('[data-select-kind]');
        if (link) {
          const kind = link.dataset.selectKind;
          const key = link.dataset.selectKey;
          const model = buildVaultModel(
            this.state.state.assets,
            this.state.state.vulnerabilities?.items || [],
            this.state.state.currentScan
          );
          const found = resolveEntity(this.state.state, { kind, key }, model);
          this.onSelect?.(kind, key, found?.item || { kind, key }, { source: 'inspector' });
          return;
        }
        const run = event.target.closest('[data-run-ai]');
        if (run) this.onRunAi?.(run.dataset.runAi || this.state.state.currentScanId);
        const open = event.target.closest('[data-open-dossier]');
        if (open) this.onOpenDossier?.();
      },
      { signal }
    );
  }

  async copyReference() {
    const selection = this.state.state.selection;
    if (!selection) return;
    const text = `[[${selection.kind}:${selection.key}]]`;
    const copied = await copyText(text);
    this.onToast?.(copied ? 'Reference copied' : 'Copy failed', copied ? 'success' : 'error');
  }

  render(snapshot = this.state.state) {
    const selection = snapshot.selection;
    const kind = $('#inspector-kind', this.root);
    const title = $('#inspector-title', this.root);
    const content = $('#inspector-content', this.root);
    const footer = $('#inspector-selection-type', this.root);
    const model = snapshot.assets
      ? buildVaultModel(snapshot.assets, snapshot.vulnerabilities?.items || [], snapshot.currentScan)
      : null;
    if (kind) kind.textContent = selection ? `${ENTITY_LABELS[selection.kind] || selection.kind.toUpperCase()}` : 'NOTHING SELECTED';
    if (title) {
      title.textContent = selection
        ? selection.kind === 'cve'
          ? selection.key
          : selection.item?.label || selection.item?.name || selection.key
        : 'SELECT AN ASSET, CVE OR GRAPH NODE';
    }
    if (footer) {
      footer.textContent = selection ? `${selection.kind}:${selection.key}` : 'NO SELECTION';
    }
    for (const tab of $$('.inspector-tab', this.root)) {
      const active = tab.dataset.inspectorTab === snapshot.inspectorTab;
      tab.classList.toggle('is-active', active);
      tab.setAttribute('aria-selected', String(active));
    }
    if (!content) return;
    if (snapshot.inspectorTab === 'chat') {
      content.innerHTML = chatMarkup(snapshot);
      hydrateIcons();
      return;
    }
    if (!selection) {
      content.innerHTML = `<div class="inspector-empty">
        <div class="inspector-empty-icon"><span class="reticle-corner is-tl"></span><span class="reticle-corner is-tr"></span><span class="reticle-corner is-bl"></span><span class="reticle-corner is-br"></span>${icon('mouse-pointer-2')}</div>
        <h3>CONTEXT FOLLOWS SELECTION</h3>
        <p>Click a graph node, a piano-roll block or a CVE row. Properties, DNS/TLS facts, TRI decomposition, backlinks and AI triage appear here.</p>
      </div>`;
      return;
    }
    if (selection.kind === 'forecast') {
      const path = selection.item || {};
      const factors = (path.dependency_factors || []).map((item) => `<div class="match-item">${icon('git-fork')} ${escapeHtml(item)}</div>`).join('');
      const steps = (path.mitigation_steps || []).map((item, index) => `<div class="remediation-step"><p>${index + 1}. ${escapeHtml(item)}</p></div>`).join('');
      const nodes = (path.node_ids || []).map((node) => `<span class="backlink">${escapeHtml(node)}</span>`).join('');
      content.innerHTML = `
        ${inspectorSection('AI FORECAST SCENARIO', `<div class="forecast-threat is-high_rising">${formatNumber(path.probability, 0)}% · IMPACT ${formatNumber(path.impact_score, 1)}/10</div><p class="dossier-description">${escapeHtml(path.title || selection.key)}</p><div class="backlink-list">${nodes}</div>`, 'route')}
        ${inspectorSection('DEPENDENCY FACTORS', factors || '<div class="match-item">No dependency factors.</div>', 'git-fork')}
        ${inspectorSection('MITIGATION STEPS', steps || '<div class="match-item">No mitigation steps.</div>', 'shield-check')}
      `;
      hydrateIcons();
      return;
    }
    const entity = resolveEntity(snapshot, selection, model);
    if (!entity) {
      content.innerHTML = '<div class="empty-state"><h3>ENTITY NOT FOUND</h3><p>The selected entity is no longer in the active scan.</p></div>';
      return;
    }
    if (snapshot.inspectorTab === 'backlinks') {
      const links = backlinksFor(entity, snapshot, model);
      content.innerHTML = links.length
        ? `<div class="inspector-backlinks">${links.map((link) => `<button class="backlink-row" type="button" data-select-kind="${escapeHtml(link.kind)}" data-select-key="${escapeHtml(link.key)}">${icon('arrow-up-right')}<span>[[${escapeHtml(link.kind)}:${escapeHtml(link.label)}]]</span><span class="backlink-kind">${escapeHtml(link.meta)}</span></button>`).join('')}</div>`
        : '<div class="match-item">No backlinks for this entity.</div>';
    } else if (snapshot.inspectorTab === 'ai') {
      content.innerHTML = inspectorSection(
        entity.kind === 'cve' ? 'CVE APPLICABILITY' : 'AI ORACLE',
        aiMarkup(entity.kind === 'cve' ? entity.item : null, snapshot),
        'sparkles'
      );
    } else {
      const rows = entityPropertyRows(entity, snapshot);
      const high = rows.slice(0, 10);
      const extra = rows.slice(10);
      let html = inspectorSection('PROPERTIES', `<dl class="inspector-kv">${high.map((row) => `<dt>${escapeHtml(row.key)}</dt><dd>${row.html ?? escapeHtml(row.value ?? '—')}</dd>`).join('')}</dl>`, 'file-text');
      if (extra.length) {
        html += inspectorSection('MORE', `<dl class="inspector-kv">${extra.map((row) => `<dt>${escapeHtml(row.key)}</dt><dd>${row.html ?? escapeHtml(row.value ?? '—')}</dd>`).join('')}</dl>`, 'list');
      }
      if (entity.kind === 'cve') {
        html += inspectorSection('AFFECTED ASSETS', `<div class="inspector-backlinks">${(entity.item.affected || []).map((affected) => `<button class="backlink-row" type="button" data-select-kind="subdomain" data-select-key="${escapeHtml(affected.subdomain)}">${icon('server')}<span>${escapeHtml(affected.subdomain)}:${escapeHtml(String(affected.port || ''))}</span><span class="backlink-kind">${escapeHtml(affected.technology || 'CPE')}</span></button>`).join('') || '<div class="match-item">No affected assets.</div>'}</div>`, 'crosshair');
      }
      if (entity.kind === 'technology' && (entity.item.cves || []).length) {
        html += inspectorSection('CVEs', `<div class="inspector-backlinks">${entity.item.cves.map((cve) => `<button class="backlink-row" type="button" data-select-kind="cve" data-select-key="${escapeHtml(cve.cve_id)}">${icon('shield-alert')}<span>${escapeHtml(cve.cve_id)}</span><span class="backlink-kind">TRI ${formatNumber(cve.tri, 1)}</span></button>`).join('')}</div>`, 'shield-alert');
      }
      html += osintSections(entity, snapshot, true).join('');
      html += `<button class="btn btn-ghost btn-block btn-sm" type="button" data-open-dossier>${icon('file-search')} OPEN FULL DOSSIER</button>`;
      content.innerHTML = html;
    }
    hydrateIcons();
  }

  destroy() {
    this.controller.abort();
  }
}

export class CommandPalette {
  constructor(root, { state, api, onAction, onSelectScan, onOpenAsset, onOpenCve, onToast }) {
    this.root = root;
    this.state = state;
    this.api = api;
    this.onAction = onAction;
    this.onSelectScan = onSelectScan;
    this.onOpenAsset = onOpenAsset;
    this.onOpenCve = onOpenCve;
    this.onToast = onToast;
    this.controller = new AbortController();
    this.input = $('#command-input', root);
    this.results = $('#command-results', root);
    this.items = [];
    this.selected = 0;
    this.scope = 'all';
    this.abortSearch = null;
    this.search = debounce((value) => this.runSearch(value), 180);
    this.bind();
  }

  bind() {
    const signal = this.controller.signal;
    $('#command-trigger')?.addEventListener('click', () => this.open(), { signal });
    $('#command-scope', this.root)?.addEventListener(
      'click',
      (event) => {
        const button = event.target.closest('[data-command-scope]');
        if (!button) return;
        this.scope = button.dataset.commandScope;
        for (const chip of $$('[data-command-scope]', this.root)) {
          chip.classList.toggle('is-active', chip.dataset.commandScope === this.scope);
        }
        this.state.setPaletteScope(this.scope);
        this.render();
      },
      { signal }
    );
    this.input?.addEventListener(
      'input',
      () => {
        this.state.setPaletteQuery(this.input.value);
        this.search(this.input.value);
        this.render();
      },
      { signal }
    );
    this.input?.addEventListener(
      'keydown',
      (event) => {
        if (event.key === 'ArrowDown') {
          event.preventDefault();
          this.move(1);
        } else if (event.key === 'ArrowUp') {
          event.preventDefault();
          this.move(-1);
        } else if (event.key === 'Enter') {
          event.preventDefault();
          this.activate(this.selected);
        } else if (event.key === 'Escape') {
          event.preventDefault();
          this.close();
        }
      },
      { signal }
    );
    this.results?.addEventListener(
      'click',
      (event) => {
        const item = event.target.closest('[data-command-index]');
        if (!item) return;
        this.activate(Number(item.dataset.commandIndex));
      },
      { signal }
    );
    this.results?.addEventListener(
      'pointermove',
      (event) => {
        const item = event.target.closest('[data-command-index]');
        if (!item) return;
        this.selected = Number(item.dataset.commandIndex);
        this.highlight();
      },
      { signal }
    );
    this.root?.addEventListener(
      'click',
      (event) => {
        if (event.target === this.root) this.close();
      },
      { signal }
    );
    document.addEventListener(
      'keydown',
      (event) => {
        if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
          event.preventDefault();
          this.toggle();
        } else if (event.key === 'Escape' && !this.root.classList.contains('is-hidden')) {
          this.close();
        }
      },
      { signal }
    );
  }

  quickActions() {
    return [
      { group: 'QUICK ACTIONS', icon: 'scan-line', title: 'START A NEW SCAN', subtitle: 'Certificate Transparency → DNS → HTTP/TLS → CVE intel', meta: 'ACTION', run: () => this.onAction?.('new-scan') },
      { group: 'QUICK ACTIONS', icon: 'audio-waveform', title: 'OPEN TELEMETRY DECK', subtitle: 'Pulse monitor, piano roll, TRI and threat timeline', meta: 'VIEW', run: () => this.onAction?.('view', 'telemetry') },
      { group: 'QUICK ACTIONS', icon: 'share-2', title: 'OPEN ASSET VECTOR', subtitle: 'Interactive Cytoscape graph', meta: 'VIEW', run: () => this.onAction?.('view', 'graph') },
      { group: 'QUICK ACTIONS', icon: 'shield-alert', title: 'OPEN CVE GLOBAL', subtitle: 'Catalogue filters across confirmed vulnerabilities', meta: 'VIEW', run: () => this.onAction?.('view', 'cve') },
      { group: 'QUICK ACTIONS', icon: 'archive', title: 'OPEN OSINT ARCHIVE', subtitle: 'Posture audit, DNS hygiene, SaaS and historical URLs', meta: 'VIEW', run: () => this.onAction?.('view', 'osint') },
      { group: 'QUICK ACTIONS', icon: 'git-compare', title: 'OPEN SCAN DIFF', subtitle: 'Added and removed assets between scans', meta: 'VIEW', run: () => this.onAction?.('view', 'diff') },
      { group: 'QUICK ACTIONS', icon: 'sparkles', title: 'OPEN AI ORACLE', subtitle: 'Applicability triage and remediation plan', meta: 'VIEW', run: () => this.onAction?.('view', 'ai') },
      { group: 'QUICK ACTIONS', icon: 'file-text', title: 'OPEN MARKDOWN REPORT', subtitle: 'Downloadable audit report for the active scan', meta: 'VIEW', run: () => this.onAction?.('report') },
      { group: 'QUICK ACTIONS', icon: 'refresh-cw', title: 'REFRESH WORKSPACE', subtitle: 'Reload scans and active resources', meta: 'ACTION', run: () => this.onAction?.('refresh') },
      { group: 'QUICK ACTIONS', icon: 'panel-right', title: 'TOGGLE INSPECTOR', subtitle: 'Show or hide the context dossier', meta: 'ACTION', run: () => this.onAction?.('toggle-inspector') }
    ];
  }

  async runSearch(value) {
    const query = String(value || '').trim();
    if (query.length < 2) {
      this.render();
      return;
    }
    this.abortSearch?.abort();
    this.abortSearch = new AbortController();
    this.state.setPaletteLoading(true);
    this.render();
    try {
      const results = await this.api.search(query, {
        limit: 12,
        signal: this.abortSearch.signal
      });
      this.state.setPaletteResults(results);
      this.render();
    } catch (error) {
      if (error.name !== 'AbortError' && !error.isAbort) {
        this.onToast?.(`Search failed: ${error.message || error}`, 'error');
      }
      this.state.setPaletteLoading(false);
    }
  }

  buildSearchItems() {
    const results = this.state.state.palette.results;
    if (!results) return [];
    const items = [];
    const wanted = this.scope;
    if ((wanted === 'all' || wanted === 'scans') && results.scans?.length) {
      for (const scan of results.scans) {
        items.push({
          group: 'SCANS',
          icon: 'radar',
          title: scan.target,
          subtitle: `${String(scan.status).toUpperCase()} · ${String(scan.stats?.vulnerabilities ?? 0)} CVE · ${formatDateShort(scan.created_at)}`,
          meta: 'SCAN',
          run: () => this.onSelectScan?.(scan.id)
        });
      }
    }
    if ((wanted === 'all' || wanted === 'assets') && results.assets?.length) {
      for (const asset of results.assets) {
        items.push({
          group: 'ASSETS',
          icon: asset.kind === 'ip' ? 'network' : 'server',
          title: asset.value,
          subtitle: `${asset.kind.toUpperCase()} · ${asset.target}`,
          meta: 'ASSET',
          run: () => this.onOpenAsset?.(asset)
        });
      }
    }
    if ((wanted === 'all' || wanted === 'cve') && results.cves?.length) {
      for (const cve of results.cves) {
        items.push({
          group: 'CVE',
          icon: 'shield-alert',
          title: cve.cve_id,
          subtitle: `${severityLabel(cve.severity)} · ${cve.kev ? 'CISA KEV · ' : ''}TRI ${formatNumber(cve.tri, 1)} · ${String(cve.description || '').slice(0, 72)}`,
          meta: 'CVE',
          run: () => this.onOpenCve?.(cve)
        });
      }
    }
    return items;
  }

  render() {
    const query = this.input?.value || '';
    const actions = this.quickActions();
    const searchItems = this.buildSearchItems();
    const items =
      query.trim().length >= 2
        ? this.scope === 'all'
          ? searchItems
          : searchItems
        : this.scope === 'all'
          ? actions
          : [];
    this.items = [...items];
    const loading = this.state.state.palette.loading;
    if (!this.items.length) {
      this.results.innerHTML = loading
        ? `<div class="command-empty"><span class="spinner"></span><p>SEARCHING THE WORKSPACE</p><span>Confirmed CVE, assets and scans.</span></div>`
        : `<div class="command-empty"><span class="command-empty-icon">${icon('terminal')}</span><p>${query ? 'NO MATCHES' : 'TYPE TO QUERY THE WORKSPACE'}</p><span>${query ? 'Try a CVE ID, hostname or change the scope.' : 'Try a CVE ID, hostname, product or a quick action.'}</span></div>`;
      this.selected = 0;
      return;
    }
    let index = 0;
    let group = '';
    const markup = this.items
      .map((item) => {
        const heading = item.group !== group ? `<div class="command-group-title">${escapeHtml(item.group)}</div>` : '';
        group = item.group;
        const html = `${heading}<button class="command-item ${index === this.selected ? 'is-selected' : ''}" type="button" data-command-index="${index}" role="option">
          <span class="command-item-icon">${icon(item.icon)}</span>
          <span class="command-item-copy"><span class="command-item-title">${escapeHtml(item.title)}</span><span class="command-item-subtitle">${escapeHtml(item.subtitle)}</span></span>
          <span class="command-item-meta">${escapeHtml(item.meta)}</span>
        </button>`;
        index += 1;
        return html;
      })
      .join('');
    this.results.innerHTML = loading
      ? `<div class="command-empty"><span class="spinner"></span><p>SEARCHING THE WORKSPACE</p><span>Confirmed CVE, assets and scans.</span></div>`
      : markup;
    hydrateIcons();
    this.highlight();
  }

  highlight() {
    for (const item of $$('[data-command-index]', this.root)) {
      item.classList.toggle('is-selected', Number(item.dataset.commandIndex) === this.selected);
    }
    const current = $(`[data-command-index="${this.selected}"]`, this.root);
    current?.scrollIntoView({ block: 'nearest' });
  }

  move(delta) {
    if (!this.items.length) return;
    this.selected = (this.selected + delta + this.items.length) % this.items.length;
    this.state.setPaletteSelectedIndex(this.selected);
    this.highlight();
  }

  activate(index) {
    const item = this.items[index];
    if (!item) return;
    this.close();
    item.run?.();
  }

  open(query = '') {
    this.state.openPalette(query);
    this.root.classList.remove('is-hidden');
    const label = $('#command-scan-label');
    if (label) label.textContent = this.state.currentTarget || 'NO ACTIVE SCAN';
    this.input.value = query;
    this.input.focus();
    this.input.select();
    this.scope = 'all';
    this.selected = 0;
    for (const chip of $$('[data-command-scope]', this.root)) {
      chip.classList.toggle('is-active', chip.dataset.commandScope === 'all');
    }
    this.render();
    if (query.trim().length >= 2) this.search(query);
  }

  close() {
    this.state.closePalette();
    this.root.classList.add('is-hidden');
    this.abortSearch?.abort();
  }

  toggle() {
    if (this.root.classList.contains('is-hidden')) this.open();
    else this.close();
  }

  destroy() {
    this.controller.abort();
    this.abortSearch?.abort();
  }
}

export class NewScanController {
  constructor({ state, api, onCreated, onRefreshScans, onToast }) {
    this.state = state;
    this.api = api;
    this.onCreated = onCreated;
    this.onRefreshScans = onRefreshScans;
    this.onToast = onToast;
    this.modal = $('#new-scan-modal');
    this.form = $('#new-scan-form');
    this.controller = new AbortController();
    this.pollController = null;
    this.stages = $('#modal-stage-track');
    this.bind();
  }

  bind() {
    const signal = this.controller.signal;
    for (const trigger of $$('[data-new-scan-open], #ribbon-new-scan, #vault-new-scan, #welcome-new-scan')) {
      trigger.addEventListener('click', () => this.open(), { signal });
    }
    for (const trigger of $$('[data-modal-close="new-scan-modal"], #new-scan-close, #new-scan-cancel')) {
      trigger.addEventListener('click', () => this.close(), { signal });
    }
    this.modal?.addEventListener(
      'click',
      (event) => {
        if (event.target === this.modal && !this.isRunning()) this.close();
      },
      { signal }
    );
    $('#scan-mode-segment')?.addEventListener(
      'click',
      (event) => {
        const button = event.target.closest('[data-scan-mode]');
        if (!button) return;
        const deep = button.dataset.scanMode === 'deep';
        const checkbox = $('#scan-deep');
        if (checkbox) checkbox.checked = deep;
        for (const item of $$('.segmented-item', $('#scan-mode-segment'))) {
          item.classList.toggle('is-active', item === button);
        }
      },
      { signal }
    );
    $('#scan-deep')?.addEventListener(
      'change',
      (event) => {
        for (const item of $$('.segmented-item', $('#scan-mode-segment'))) {
          item.classList.toggle('is-active', (item.dataset.scanMode === 'deep') === event.target.checked);
        }
      },
      { signal }
    );
    this.form?.addEventListener(
      'submit',
      (event) => {
        event.preventDefault();
        this.submit();
      },
      { signal }
    );
    document.addEventListener(
      'keydown',
      (event) => {
        if (event.key === 'Escape' && !this.modal.classList.contains('is-hidden') && !this.isRunning()) {
          this.close();
        }
      },
      { signal }
    );
  }

  isRunning() {
    return Boolean(this.pollController);
  }

  setStages() {
    if (!this.stages || this.stages.children.length) return;
    this.stages.innerHTML = SCAN_STAGES.map((stage) => `<span class="modal-stage-step" data-modal-stage="${stage.id}" title="${stage.label}"></span>`).join('');
  }

  open() {
    this.state.openNewScan();
    this.modal.classList.remove('is-hidden');
    this.form.reset();
    $('#scan-exposure').value = 'external';
    const maxSubs = $('#scan-max-subs');
    if (maxSubs) maxSubs.value = '120';
    const deep = $('#scan-deep');
    if (deep) deep.checked = false;
    for (const item of $$('.segmented-item', $('#scan-mode-segment'))) {
      item.classList.toggle('is-active', item.dataset.scanMode === 'standard');
    }
    $('#scan-error').classList.add('is-hidden');
    $('#scan-error').textContent = '';
    $('#scan-live-progress').classList.add('is-hidden');
    $('#new-scan-submit').disabled = false;
    $('#new-scan-submit').textContent = 'START SCAN';
    this.setStages();
    for (const item of $$('.modal-stage-step', this.stages)) item.className = 'modal-stage-step';
    window.setTimeout(() => $('#scan-target')?.focus(), 20);
  }

  close() {
    if (this.isRunning()) {
      this.pollController?.abort();
      this.pollController = null;
    }
    this.state.closeNewScan();
    this.modal.classList.add('is-hidden');
  }

  showError(message) {
    const error = $('#scan-error');
    if (!error) return;
    error.textContent = message;
    error.classList.remove('is-hidden');
  }

  updateProgress(scan) {
    this.state.setNewScanProgress({
      status: scan.status,
      stage: scan.stats?.stage || '',
      progress: stageProgress(scan),
      scanId: scan.id
    });
    const live = $('#scan-live-progress');
    live?.classList.remove('is-hidden');
    const stage = $('#modal-scan-stage');
    if (stage) stage.textContent = String(scan.stats?.stage || 'RECON').toUpperCase();
    const status = $('#modal-scan-status');
    if (status) {
      status.textContent = String(scan.status || 'RUNNING').toUpperCase();
      status.className = `status-pill is-${scan.status}`;
    }
    const bar = $('#modal-scan-progress-bar');
    if (bar) bar.style.width = `${stageProgress(scan)}%`;
    const message = $('#modal-scan-message');
    if (message) {
      message.textContent =
        scan.status === 'completed'
          ? 'Scan completed. Opening workspace…'
          : scan.status === 'failed'
            ? scan.error || 'Scan failed.'
            : `Pipeline stage: ${String(scan.stats?.stage || 'recon')} · passive discovery in progress.`;
    }
    const activeIndex = SCAN_STAGES.findIndex((entry) => entry.id === scan.stats?.stage);
    for (const step of $$('.modal-stage-step', this.stages)) {
      const index = SCAN_STAGES.findIndex((entry) => entry.id === step.dataset.modalStage);
      step.classList.toggle('is-complete', scan.status === 'completed' || index < activeIndex);
      step.classList.toggle('is-active', scan.status === 'running' && index === activeIndex);
    }
  }

  async submit() {
    const target = $('#scan-target')?.value.trim() || '';
    if (!target) {
      this.showError('Enter an owned domain, for example example.com.');
      return;
    }
    const exposure = $('#scan-exposure')?.value || 'external';
    const deep = Boolean($('#scan-deep')?.checked);
    const brute = Boolean($('#scan-brute')?.checked);
    const useAi = Boolean($('#scan-ai')?.checked);
    const maxSubdomains = Math.max(
      1,
      Math.min(10000, Number($('#scan-max-subs')?.value) || 120)
    );
    const submit = $('#new-scan-submit');
    if (submit) {
      submit.disabled = true;
      submit.textContent = 'STARTING…';
    }
    $('#scan-error')?.classList.add('is-hidden');
    this.state.patchNewScan({ target, exposure, deep, brute, useAi, maxSubdomains, status: 'submitting' });
    try {
      const response = await this.api.createScan({ target, exposure, deep, brute, use_ai: useAi, max_subdomains: maxSubdomains });
      const scan = response.scan;
      this.updateProgress(scan);
      this.pollController = new AbortController();
      const finalScan = await this.api.waitForScan(scan.id, {
        signal: this.pollController.signal,
        intervalMs: 2_000,
        onTick: (tick) => this.updateProgress(tick)
      });
      this.pollController = null;
      this.updateProgress(finalScan);
      await this.onRefreshScans?.();
      this.onCreated?.(finalScan);
      if (finalScan.status === 'failed') {
        this.showError(finalScan.error || 'Scan failed.');
        if (submit) {
          submit.disabled = false;
          submit.textContent = 'RETRY SCAN';
        }
        this.onToast?.('Scan failed. Review the pipeline error.', 'error', finalScan.target);
      } else {
        this.onToast?.(`Scan completed · ${finalScan.stats?.vulnerabilities ?? 0} CVE`, 'success', finalScan.target);
        window.setTimeout(() => this.close(), 750);
      }
    } catch (error) {
      if (error.name !== 'AbortError' && !error.isAbort) {
        this.showError(error.message || String(error));
        this.onToast?.(`Scan could not start: ${error.message || error}`, 'error');
      }
      this.pollController = null;
      if (submit) {
        submit.disabled = false;
        submit.textContent = 'START SCAN';
      }
    }
  }

  destroy() {
    this.controller.abort();
    this.pollController?.abort();
  }
}
