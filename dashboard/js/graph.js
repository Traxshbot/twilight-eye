/**
 * Twilight Eye · Asset Vector graph
 * ----------------------------------------------------------------------------
 * High-contrast modular patch-bay renderer for the light paper/magenta theme.
 * Modules carry their own labels, layers are muteable, and hovering a module
 * traces the full ancestor/descendant blast radius.
 */

import { downloadBlob, escapeHtml } from './state.js';
import { t } from './i18n.js';

const MAX_FIT_ZOOM = 1.35;
const FIT_PADDING = 48;
const FIT_TOP_INSET = 14;
const FIT_BOTTOM_INSET = 58;
const EDGE_LABEL_ZOOM = 1.15;
const NODE_SEP = 65;
const RANK_SEP = 95;
const SPACING_FACTOR = 1.35;
const MIN_NODE_GAP = 36;
const MIN_RANK_GAP = 22;
const GRAPH_LAYOUTS = new Set(['hierarchy', 'patchbay', 'orbit']);
const KIND_ORDER = {
  domain: 0,
  subdomain: 1,
  ip: 2,
  asn: 2,
  saas: 2,
  service: 3,
  technology: 4,
  cve: 5
};
const KIND_NAMES = {
  domain: 'DOMAIN',
  subdomain: 'SUBDOMAIN',
  ip: 'IP',
  asn: 'ASN',
  saas: 'SAAS',
  service: 'SERVICE',
  technology: 'CPE',
  cve: 'CVE'
};
const CORRELATION_EDGE_TYPES = new Set([
  'shared_ip',
  'shared_asn',
  'san_cert_link',
  'cname_chain',
  'saas_dependency',
  'ai_forecast_path'
]);

function $(selector, root) {
  return root.querySelector(selector);
}

function $$(selector, root) {
  return Array.from(root.querySelectorAll(selector));
}

function debounce(fn, wait = 120) {
  let timer = null;
  return (...args) => {
    if (timer) window.clearTimeout(timer);
    timer = window.setTimeout(() => {
      timer = null;
      fn(...args);
    }, wait);
  };
}

function icon(name) {
  return `<i data-lucide="${escapeHtml(name)}" aria-hidden="true"></i>`;
}

function hydrateIcons(root = document) {
  window.lucide?.createIcons?.({ attrs: { 'stroke-width': 1.75 } });
  void root;
}

function normalizeLayout(value) {
  const layout = String(value || '').toLowerCase();
  return GRAPH_LAYOUTS.has(layout) ? layout : 'hierarchy';
}

function formatNumber(value, digits = 1, fallback = '—') {
  const numeric = Number(value);
  if (!Number.isFinite(numeric)) return fallback;
  return numeric.toFixed(digits);
}

function formatPercent(value, digits = 1) {
  const numeric = Number(value);
  if (!Number.isFinite(numeric)) return '—';
  return `${(numeric * 100).toFixed(digits)}%`;
}

function asText(value, fallback = '') {
  if (value === null || value === undefined || value === '') return fallback;
  if (Array.isArray(value)) return value.filter(Boolean).join(' · ') || fallback;
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value);
}

function isTruthy(value) {
  return value === true || value === 1 || String(value).toLowerCase() === 'true';
}

function graphNodeIdForSelection(selection) {
  if (!selection) return null;
  const key = String(selection.key || '');
  switch (selection.kind) {
    case 'domain':
      return `domain:${key}`;
    case 'subdomain':
      return `subdomain:${key}`;
    case 'ip':
      return `ip:${key}`;
    case 'service':
      return `service:${key}`;
    case 'asn':
      return `asn:${key.replace(/^AS/i, '')}`;
    case 'technology': {
      const cpe = selection.item?.cpe;
      return cpe ? `technology:${cpe}` : null;
    }
    case 'cve':
      return `cve:${key}`;
    default:
      return null;
  }
}

function nodeDataForSelection(node) {
  const data = { ...node.data() };
  return {
    kind: data.kind,
    key:
      data.kind === 'domain'
        ? data.target || data.label
        : data.kind === 'subdomain'
          ? data.label
          : data.kind === 'ip'
            ? data.address || data.label
            : data.kind === 'asn'
              ? String(data.asn || '').replace(/^AS/i, '')
              : data.kind === 'service'
                ? `${data.host}:${data.port}`
                : data.kind === 'technology'
                  ? data.cpe || data.label
                  : data.label,
    data
  };
}

function displayLabel(data, nodesById, edges) {
  const kind = data.kind;
  if (kind === 'domain') {
    return asText(data.target || data.label, 'domain');
  }
  if (kind === 'subdomain') {
    return asText(data.label, 'subdomain');
  }
  if (kind === 'ip') {
    const asn = String(data.asn || '').replace(/^AS/i, '').trim();
    return asn
      ? `${asText(data.address || data.label, 'ip')} · AS${asn}`
      : asText(data.address || data.label, 'ip');
  }
  if (kind === 'asn') {
    const asn = String(data.asn || '').replace(/^AS/i, '').trim();
    return asn ? `AS${asn}` : 'ASN';
  }
  if (kind === 'saas') {
    return asText(data.label || data.provider || 'SaaS');
  }
  if (kind === 'service') {
    const port = data.port ? `:${data.port}` : '';
    const scheme = String(
      data.scheme || (String(data.port) === '443' ? 'HTTPS' : 'TCP')
    ).toUpperCase();
    const technologies = edges
      .filter((edge) => edge.data.source === data.id && edge.data.label === 'runs')
      .map((edge) => nodesById.get(edge.data.target)?.data)
      .filter(Boolean)
      .map((tech) => asText(tech.name || tech.product || tech.label))
      .filter(Boolean);
    return `${port} ${scheme}${technologies.length ? ` · ${technologies[0]}` : ''}`.trim();
  }
  if (kind === 'technology') {
    const product = asText(data.product || data.name || data.label);
    const version = asText(data.version, '');
    return version ? `${product} ${version}` : product;
  }
  if (kind === 'cve') {
    return `${asText(data.label, 'CVE')} · ${formatNumber(data.tri, 1, '0.0')}`;
  }
  return asText(data.label || data.id, 'node');
}

function baseNodeSize(kind) {
  return {
    domain: 28,
    subdomain: 14,
    ip: 12,
    asn: 16,
    saas: 18,
    service: 10,
    technology: 11,
    cve: 15
  }[kind] || 11;
}

export function mountGraphView(container, { state, api, onSelect, onOpen, toast }) {
  const controller = new AbortController();
  const { signal } = controller;
  let cy = null;
  let activeLayout = null;
  let resizeObserver = null;
  let lastGraph = null;
  let lastScanId = null;
  let lastSettingsKey = '';
  let settingsOpen = false;
  let searchQuery = '';
  let hoveredNodeId = null;
  let hoveredEdgeId = null;
  let pinnedPathId = null;
  let showAllOverride = false;
  let pulseTimer = null;
  let lastForecastFocus = null;
  let forecastPathId = null;
  let lastAiFilterKey = '';
  const hiddenKinds = new Set();

  container.innerHTML = `
    <div class="graph-screen">
      <div class="view-heading graph-heading">
        <div class="graph-heading-copy">
          <div class="view-kicker">${icon('share-2')} ASSET VECTOR / MODULAR TELEMETRY</div>
          <h2 class="view-title">Perimeter patch-bay</h2>
          <p class="view-subtitle">Domain → Subdomain → IP/ASN → Port → CPE → CVE · hover a module to trace its blast radius · click legend to mute a layer.</p>
        </div>
      </div>

      <div class="graph-toolbar">
        <div class="graph-toolbar-row graph-toolbar-primary">
          <div class="graph-toolbar-group graph-flow-group">
            <span class="graph-toolbar-label">FLOW</span>
            <div class="graph-layout-switch" role="group" aria-label="Graph layout">
              <button type="button" data-graph-layout="hierarchy">HIERARCHY ↓</button>
              <button type="button" data-graph-layout="patchbay">PATCH-BAY →</button>
              <button type="button" data-graph-layout="orbit">ORBIT ◉</button>
            </div>
          </div>
          <div class="graph-toolbar-group">
            <span class="graph-toolbar-label">MODE</span>
            <span class="graph-mode">
              <button type="button" data-graph-mode="global">GLOBAL</button>
              <button type="button" data-graph-mode="local">LOCAL</button>
            </span>
          </div>
          <div class="graph-toolbar-group">
            <label class="graph-depth">DEPTH <input type="range" min="1" max="4" step="1" value="2" data-graph-depth /></label>
            <span class="mono graph-depth-value" data-graph-depth-value>2</span>
          </div>
          <div class="graph-toolbar-spacer"></div>
          <div class="graph-action-group">
            <button class="graph-action graph-show-all" type="button" data-graph-action="show-all" title="Show all graph nodes">${icon('network')} ${t('SHOW ALL GRAPH')}</button>
            <button class="graph-action" type="button" data-graph-action="fit" title="Fit graph">${icon('maximize-2')} FIT</button>
            <button class="graph-action" type="button" data-graph-action="png" title="Export PNG">${icon('image-down')} PNG</button>
            <button class="graph-action" type="button" data-graph-action="json" title="Export Cytoscape JSON">${icon('braces')} JSON</button>
            <button class="graph-action" type="button" data-graph-action="graphml" title="Export GraphML">${icon('file-code-2')} GRAPHML</button>
            <button class="graph-action graph-action-icon" type="button" data-graph-action="settings" title="Graph settings" aria-label="Graph settings">${icon('sliders-horizontal')}</button>
          </div>
        </div>
        <div class="graph-toolbar-row graph-toolbar-secondary">
          <input class="text-control graph-search" type="search" placeholder="FIND MODULE…" data-graph-search aria-label="Find graph node" />
          <div class="graph-toolbar-group graph-layer-group">
            <span class="graph-toolbar-label">VIEW</span>
            <button class="graph-filter-chip" type="button" data-graph-layer="safe">SAFE NODES</button>
            <button class="graph-filter-chip" type="button" data-graph-layer="cve">CVE ONLY</button>
            <button class="graph-filter-chip graph-dependency-toggle" type="button" data-graph-dependencies>${icon('git-fork')} ${t('DEPENDENCIES AND AI FORECAST')}</button>
            <button class="graph-filter-chip graph-forecast-build" type="button" data-graph-forecast>${icon('brain-circuit')} ${t('BUILD AI FORECAST')}</button>
          </div>
          <span class="graph-toolbar-hint">${t('HOVER = BLAST RADIUS · CLICK LEGEND = MUTE LAYER')}</span>
        </div>
      </div>

      <div class="graph-canvas-wrap">
        <div class="graph-canvas" data-graph-canvas></div>
        <div class="graph-stats" data-graph-stats>NODES 0 / EDGES 0</div>
        <div class="graph-forecast-panel is-hidden" data-graph-forecast-panel></div>
        <div class="graph-legend" data-graph-legend-group aria-label="Graph layers">
          <button class="graph-legend-item" type="button" data-graph-legend="domain" aria-pressed="true"><i class="graph-legend-swatch is-domain"></i><span>DOMAIN</span></button>
          <button class="graph-legend-item" type="button" data-graph-legend="subdomain" aria-pressed="true"><i class="graph-legend-swatch is-subdomain"></i><span>SUBDOMAIN</span></button>
          <button class="graph-legend-item" type="button" data-graph-legend="ip" aria-pressed="true"><i class="graph-legend-swatch is-ip"></i><span>IP</span></button>
          <button class="graph-legend-item" type="button" data-graph-legend="asn" aria-pressed="true"><i class="graph-legend-swatch is-asn"></i><span>ASN</span></button>
          <button class="graph-legend-item" type="button" data-graph-legend="service" aria-pressed="true"><i class="graph-legend-swatch is-service"></i><span>SERVICE</span></button>
          <button class="graph-legend-item" type="button" data-graph-legend="technology" aria-pressed="true"><i class="graph-legend-swatch is-cpe"></i><span>CPE</span></button>
          <button class="graph-legend-item" type="button" data-graph-legend="cve" aria-pressed="true"><i class="graph-legend-swatch is-cve"></i><span>CVE</span></button>
          <button class="graph-legend-item graph-legend-reset" type="button" data-graph-legend="all">ALL</button>
        </div>
        <div class="graph-hover-card is-hidden" data-graph-hover aria-live="polite"></div>
        <div class="graph-settings is-hidden" data-graph-settings>
          <div class="dossier-section-title">${icon('sliders-horizontal')} ${t('GRAPH SETTINGS')}</div>
          <label class="graph-setting-row">${t('NODE SIZE')} <input type="range" min="0.6" max="1.8" step="0.05" data-graph-setting="nodeScale" /></label>
          <label class="graph-setting-row">${t('REPULSION')} <input type="range" min="4000" max="60000" step="1000" data-graph-setting="repulsion" /></label>
          <label class="graph-setting-row">${t('LABEL THRESHOLD')} <input type="range" min="0.3" max="1.4" step="0.05" data-graph-setting="labelZoom" /></label>
          <label class="graph-setting-row">${t('LINK DEPTH')} <input type="range" min="1" max="4" step="1" data-graph-setting="depth" /></label>
          <label class="graph-setting-row">${t('LINK LENGTH')} <input type="range" min="30" max="240" step="5" data-graph-setting="linkLength" /></label>
          <label class="graph-setting-row">${t('GRAVITY')} <input type="range" min="0.02" max="0.9" step="0.02" data-graph-setting="gravity" /></label>
          <label class="graph-setting-row"><span>${t('FREEZE LAYOUT')}</span><input type="checkbox" data-graph-setting="freeze" /></label>
          <label class="graph-setting-row"><span>${t('HIGHLIGHT NEIGHBOURS')}</span><input type="checkbox" data-graph-setting="highlight" /></label>
        </div>
        <div class="graph-empty is-hidden" data-graph-empty></div>
      </div>
    </div>`;

  const canvas = $('[data-graph-canvas]', container);
  const stats = $('[data-graph-stats]', container);
  const empty = $('[data-graph-empty]', container);
  const settingsPanel = $('[data-graph-settings]', container);
  const searchInput = $('[data-graph-search]', container);
  const depthInput = $('[data-graph-depth]', container);
  const depthValue = $('[data-graph-depth-value]', container);
  const hoverCard = $('[data-graph-hover]', container);
  const forecastPanel = $('[data-graph-forecast-panel]', container);

  function notify(message, kind = 'info', title = '') {
    if (typeof toast === 'function') toast(message, kind, title);
  }

  function stateValue() {
    return state.state;
  }

  function currentSettings() {
    const settings = stateValue().graphSettings || {};
    return { ...settings, layout: normalizeLayout(settings.layout) };
  }

  function graphKey(snapshot) {
    const graph = snapshot.graph;
    const settings = snapshot.graphSettings || {};
    return JSON.stringify({
      scan: snapshot.currentScanId,
      graph: graph ? graph.elements?.nodes?.length : 0,
      mode: settings.mode,
      depth: settings.depth,
      showIp: settings.showIp,
      showSafe: settings.showSafe,
      cveOnly: settings.cveOnly,
      dependencies: Boolean(settings.dependencies),
      forecast: snapshot.forecast?.forecast?.id || null
    });
  }

  function findVulnerability(cveId) {
    return (stateValue().vulnerabilities?.items || []).find((item) => item.cve_id === cveId) || null;
  }

  function fullGraph() {
    const graph = stateValue().graph;
    if (!graph) return { nodes: [], edges: [] };
    return {
      nodes: graph.elements?.nodes || [],
      edges: graph.elements?.edges || []
    };
  }

  function forecastRecord() {
    const payload = stateValue().forecast || {};
    return payload.forecast || null;
  }

  function forecastPaths() {
    return forecastRecord()?.attack_paths || [];
  }

  function currentForecastPath() {
    const pathId = forecastPathId || stateValue().forecastFocus;
    if (!pathId) return null;
    return forecastPaths().find((path) => String(path.id) === String(pathId)) || null;
  }

  function forecastNodeSet(path) {
    return new Set((path?.node_ids || []).map((node) => String(node)));
  }

  function renderForecastPanel() {
    if (!forecastPanel) return;
    const record = forecastRecord();
    const settings = currentSettings();
    if (!record || !settings.dependencies) {
      forecastPanel.classList.add('is-hidden');
      forecastPanel.innerHTML = '';
      return;
    }
    const overall = record.overall_forecast || {};
    const paths = forecastPaths();
    const active = currentForecastPath();
    forecastPanel.classList.remove('is-hidden');
    forecastPanel.innerHTML = `<div class="graph-forecast-head"><div><span class="graph-forecast-kicker">${t('AI FORECAST SCENARIOS')}</span><b class="graph-forecast-level is-${escapeHtml(String(overall.threat_level || 'moderate_stable'))}">${escapeHtml(String(overall.threat_level || 'moderate_stable').replaceAll('_', ' ').toUpperCase())}</b></div><button class="graph-forecast-close" type="button" data-graph-forecast-close aria-label="${t('CLOSE')}">${icon('x')}</button></div>
      <div class="graph-forecast-list">${paths
        .map(
          (path) => `<button class="graph-forecast-path ${active && String(active.id) === String(path.id) ? 'is-active' : ''}" type="button" data-graph-forecast-path="${escapeHtml(path.id)}"><span class="graph-forecast-path-top"><b>${escapeHtml(path.title || path.id)}</b><em>${formatNumber(path.probability, 0)}%</em></span><span class="mono">${escapeHtml((path.node_ids || []).map((node) => String(node).replace(/^[^:]+:/, '')).join(' → '))}</span><span class="graph-forecast-factors">${escapeHtml((path.dependency_factors || []).slice(0, 2).join(' · '))}</span></button>`
        )
        .join('') || `<div class="graph-forecast-empty">${t('No attack paths')}</div>`}</div>`;
    hydrateIcons?.(forecastPanel);
  }

  function focusForecastPath(pathId) {
    const path = forecastPaths().find((item) => String(item.id) === String(pathId));
    if (!path || !cy) return;
    forecastPathId = String(path.id);
    const nodes = new Set(path.node_ids || []);
    const collection = cy.nodes().filter((node) => nodes.has(node.id()));
    if (collection.empty()) return;
    refreshHighlights();
    fitGraph(collection, 90, { animate: true });
  }

  function focusAiFilter() {
    const filter = stateValue().aiFilter;
    if (!filter?.active || !cy) return;
    const ids = new Set(filter.nodeIds || []);
    if (!ids.size) return;
    const collection = cy.nodes().filter((node) => ids.has(node.id()));
    if (collection.empty()) return;
    refreshHighlights();
    fitGraph(collection, 100, { animate: true });
  }

  async function reloadDependencyGraph() {
    const scanId = stateValue().currentScanId;
    if (!scanId) return;
    try {
      const [graph, forecastPayload] = await Promise.all([
        api.getGraph(scanId, 'cytoscape', { includeForecast: true }),
        api.getForecast(scanId).catch(() => null)
      ]);
      if (forecastPayload && stateValue().currentScanId === scanId) {
        state.setForecast(
          { ...forecastPayload, scan_id: forecastPayload.scan_id || scanId },
          scanId
        );
      }
      state.setGraph(graph, scanId);
    } catch (error) {
      notify(`Dependency graph unavailable: ${error.message || error}`, 'error');
    }
  }

  async function buildForecastGraph() {
    const scanId = stateValue().currentScanId;
    if (!scanId) {
      notify('Select a completed scan first', 'warning');
      return;
    }
    state.setLoading('forecast', true);
    if (forecastPanel) {
      forecastPanel.classList.remove('is-hidden');
      forecastPanel.innerHTML = `<div class="graph-forecast-loading"><span class="spinner"></span>${t('BUILDING AI FORECAST')}</div>`;
    }
    try {
      const result = await api.runForecast(scanId);
      state.setForecast(
        {
          scan_id: scanId,
          status: result.status || 'completed',
          forecast: result,
          dependencies: result.dependencies || {}
        },
        scanId
      );
      state.patchGraphSettings({ dependencies: true });
      await reloadDependencyGraph();
      notify(
        result.fallback
          ? t('AI forecast built with deterministic fallback')
          : t('AI forecast built'),
        'success',
        stateValue().currentScan?.target || ''
      );
    } catch (error) {
      notify(`${t('AI forecast failed')}: ${error.message || error}`, 'error');
    } finally {
      state.setLoading('forecast', false);
      renderForecastPanel();
    }
  }

  function localNodeSet(allNodes, allEdges, settings) {
    if (settings.mode !== 'local') return null;
    const selection = stateValue().selection;
    const anchorId =
      graphNodeIdForSelection(selection) ||
      (stateValue().currentScan?.target ? `domain:${stateValue().currentScan.target}` : null);
    if (!anchorId || !allNodes.some((node) => node.data.id === anchorId)) return null;
    const adjacency = new Map();
    for (const edge of allEdges) {
      const source = edge.data.source;
      const target = edge.data.target;
      if (!adjacency.has(source)) adjacency.set(source, new Set());
      if (!adjacency.has(target)) adjacency.set(target, new Set());
      adjacency.get(source).add(target);
      adjacency.get(target).add(source);
    }
    const keep = new Set([anchorId]);
    let frontier = [anchorId];
    for (let depth = 0; depth < Number(settings.depth || 2); depth += 1) {
      const next = [];
      for (const id of frontier) {
        for (const neighbour of adjacency.get(id) || []) {
          if (!keep.has(neighbour)) {
            keep.add(neighbour);
            next.push(neighbour);
          }
        }
      }
      frontier = next;
    }
    return keep;
  }

  function cveAncestors(nodes, edges) {
    const byId = new Map(nodes.map((node) => [node.data.id, node]));
    const incoming = new Map();
    for (const edge of edges) {
      if (!incoming.has(edge.data.target)) incoming.set(edge.data.target, new Set());
      incoming.get(edge.data.target).add(edge.data.source);
    }
    const keep = new Set();
    const queue = nodes.filter((node) => node.data.kind === 'cve').map((node) => node.data.id);
    for (const id of queue) keep.add(id);
    while (queue.length) {
      const id = queue.shift();
      for (const parent of incoming.get(id) || []) {
        if (!keep.has(parent) && byId.has(parent)) {
          keep.add(parent);
          queue.push(parent);
        }
      }
    }
    return keep;
  }

  function isAutoLocal(snapshot) {
    const graph = snapshot.graph;
    const settings = snapshot.graphSettings || {};
    const total = graph?.elements?.nodes?.length || 0;
    return (
      settings.mode === 'local' ||
      (settings.mode !== 'local' && total > 60 && !showAllOverride)
    );
  }

  function filteredGraph(snapshot) {
    const graph = snapshot.graph;
    if (!graph) return { nodes: [], edges: [], totalNodes: 0, totalEdges: 0 };
    const settings = snapshot.graphSettings || {};
    const allNodes = graph.elements?.nodes || [];
    const allEdges = graph.elements?.edges || [];
    const byId = new Map(allNodes.map((node) => [node.data.id, node]));
    const effectiveSettings = isAutoLocal(snapshot)
      ? { ...settings, mode: 'local', depth: Number(settings.depth || 2) }
      : settings;
    const local = localNodeSet(allNodes, allEdges, effectiveSettings);
    let keep = new Set(allNodes.map((node) => node.data.id));
    if (local) keep = new Set([...keep].filter((id) => local.has(id)));
    if (hiddenKinds.size) {
      keep = new Set([...keep].filter((id) => !hiddenKinds.has(byId.get(id)?.data.kind)));
    }
    if (!settings.showIp) {
      keep = new Set([...keep].filter((id) => byId.get(id)?.data.kind !== 'ip'));
    }
    if (!settings.showSafe) {
      const ancestors = cveAncestors(allNodes, allEdges);
      keep = new Set([...keep].filter((id) => ancestors.has(id)));
    }
    if (settings.cveOnly) {
      const cves = new Set(
        allNodes.filter((node) => node.data.kind === 'cve').map((node) => node.data.id)
      );
      for (const edge of allEdges) {
        if (edge.data.label === 'vulnerable_to') cves.add(edge.data.source);
      }
      keep = new Set([...keep].filter((id) => cves.has(id)));
    }
    if (!settings.dependencies) {
      keep = new Set(
        [...keep].filter((id) => byId.get(id)?.data.kind !== 'saas')
      );
    }
    const nodes = allNodes.filter((node) => keep.has(node.data.id));
    let edges = allEdges.filter(
      (edge) => keep.has(edge.data.source) && keep.has(edge.data.target)
    );
    if (!settings.dependencies) {
      edges = edges.filter((edge) => {
        const data = edge.data || {};
        const types = String(data.edge_types || data.edge_type || '').split('; ');
        return (
          !data.ai_forecast_path &&
          types.every((type) => !CORRELATION_EDGE_TYPES.has(type))
        );
      });
    }
    return {
      nodes,
      edges,
      totalNodes: allNodes.length,
      totalEdges: allEdges.length
    };
  }

  function graphStyles() {
    return [
      {
        selector: 'node',
        style: {
          shape: 'ellipse',
          'background-color': '#FFFFFF',
          'background-opacity': 1,
          'border-color': '#141414',
          'border-width': 1.5,
          'border-style': 'solid',
          color: '#141414',
          label: 'data(displayLabel)',
          'font-family': 'JetBrains Mono, "IBM Plex Mono", monospace',
          'font-size': 9,
          'font-weight': 500,
          'text-valign': 'bottom',
          'text-halign': 'center',
          'text-margin-y': 5,
          'text-wrap': 'none',
          'text-max-width': '120px',
          'text-opacity': 0,
          'text-background-color': 'rgba(234,234,234,0.88)',
          'text-background-opacity': 0,
          'text-background-padding': '2px',
          'text-background-shape': 'roundrectangle',
          width: 'data(nodeSize)',
          height: 'data(nodeSize)',
          'min-zoomed-font-size': 0,
          'overlay-opacity': 0,
          'underlay-opacity': 0,
          'z-index': 10
        }
      },
      {
        selector: 'node[kind = "domain"]',
        style: {
          'background-color': '#141414',
          'border-color': '#141414',
          'border-width': 1.5,
          color: '#141414'
        }
      },
      {
        selector: 'node[kind = "subdomain"]',
        style: {
          'background-color': '#E91E63',
          'border-color': '#E91E63',
          'border-width': 1.5
        }
      },
      {
        selector: 'node[kind = "ip"]',
        style: {
          'background-color': '#FFFFFF',
          'border-color': '#141414',
          'border-width': 1.5
        }
      },
      {
        selector: 'node[kind = "asn"]',
        style: {
          'background-color': '#9CA3AF',
          'border-color': '#141414',
          'border-width': 1.5
        }
      },
      {
        selector: 'node[kind = "service"]',
        style: {
          'background-color': '#38BDF8',
          'border-color': '#141414',
          'border-width': 1.5
        }
      },
      {
        selector: 'node[kind = "technology"]',
        style: {
          'background-color': '#F8BBD0',
          'border-color': '#141414',
          'border-width': 1.5
        }
      },
      {
        selector: 'node[kind = "cve"]',
        style: {
          'background-color': '#FF2E93',
          'border-color': '#141414',
          'border-width': 1.5
        }
      },
      {
        selector: 'node[kind = "saas"]',
        style: {
          shape: 'hexagon',
          'background-color': '#FEF3C7',
          'border-color': '#B45309',
          'border-width': 2
        }
      },
      {
        selector: 'node.is-label-visible',
        style: {
          'text-opacity': 1,
          'text-background-opacity': 0.88
        }
      },
      {
        selector: 'node.is-selected',
        style: {
          'border-width': 2.5,
          'border-color': '#E91E63',
          'underlay-color': '#E91E63',
          'underlay-opacity': 0.16,
          'underlay-padding': 4,
          'overlay-opacity': 0
        }
      },
      {
        selector: 'node.is-match',
        style: {
          'border-width': 2.5,
          'border-color': '#141414',
          'underlay-color': '#141414',
          'underlay-opacity': 0.14,
          'underlay-padding': 4
        }
      },
      {
        selector: 'node.is-path',
        style: {
          'border-width': 2.5,
          'border-color': '#E91E63',
          'underlay-color': '#E91E63',
          'underlay-opacity': 0.2,
          'underlay-padding': 5,
          'overlay-opacity': 0
        }
      },
      {
        selector: 'node.is-forecast-path',
        style: {
          'border-width': 3,
          'border-color': '#E91E63',
          'underlay-color': '#E91E63',
          'underlay-opacity': 0.28,
          'underlay-padding': 7,
          'overlay-opacity': 0
        }
      },
      {
        selector: 'node.is-ai-match',
        style: {
          'border-width': 3,
          'border-color': '#E91E63',
          'underlay-color': '#E91E63',
          'underlay-opacity': 0.3,
          'underlay-padding': 7,
          opacity: 1,
          'overlay-opacity': 0
        }
      },
      {
        selector: 'node.is-kev-pulse',
        style: {
          'underlay-color': '#FF2E93',
          'underlay-opacity': 0.22,
          'underlay-padding': 4
        }
      },
      {
        selector: 'edge',
        style: {
          width: 0.8,
          'line-color': '#9CA3AF',
          'target-arrow-color': '#9CA3AF',
          'target-arrow-shape': 'none',
          'curve-style': 'bezier',
          'line-style': 'solid',
          opacity: 0.65,
          'z-index': 1
        }
      },
      {
        selector: 'edge[edge_type = "shared_ip"], edge[edge_type = "shared_asn"], edge[edge_type = "san_cert_link"], edge[edge_type = "cname_chain"], edge[edge_type = "saas_dependency"]',
        style: {
          width: 1.3,
          'line-color': '#6B7280',
          'line-style': 'dashed',
          'target-arrow-shape': 'none',
          'curve-style': 'bezier',
          opacity: 0.72,
          'z-index': 2
        }
      },
      {
        selector: 'edge[edge_type = "saas_dependency"]',
        style: {
          'line-color': '#B45309',
          opacity: 0.85
        }
      },
      {
        selector: 'edge[edge_type = "ai_forecast_path"], edge[?ai_forecast_path]',
        style: {
          width: 2.6,
          'line-color': '#E91E63',
          'target-arrow-color': '#E91E63',
          'target-arrow-shape': 'triangle',
          'arrow-scale': 1.1,
          'line-style': 'solid',
          'curve-style': 'bezier',
          opacity: 0.95,
          'z-index': 5
        }
      },
      {
        selector: 'edge.is-label-visible',
        style: {
          label: 'data(label)',
          'font-family': 'JetBrains Mono, "IBM Plex Mono", monospace',
          'font-size': 8.5,
          'font-weight': 600,
          color: '#4B5563',
          'text-rotation': 'none',
          'text-wrap': 'none',
          'text-max-width': '180px',
          'text-margin-y': -5,
          'text-background-color': '#FFFFFF',
          'text-background-opacity': 1,
          'text-background-padding': '3px',
          'text-background-shape': 'roundrectangle',
          'text-border-width': 1,
          'text-border-color': '#D4D4D8',
          'text-border-opacity': 1,
          'min-zoomed-font-size': 6,
          'z-index': 2
        }
      },
      {
        selector: 'edge.is-hovered-edge',
        style: {
          width: 2,
          'line-color': '#2B2B2B',
          'target-arrow-color': '#2B2B2B',
          opacity: 1
        }
      },
      {
        selector: 'edge.is-path-edge',
        style: {
          width: 2.5,
          'line-color': '#E91E63',
          'target-arrow-color': '#E91E63',
          opacity: 1
        }
      },
      {
        selector: '.is-dimmed',
        style: {
          opacity: 0.12
        }
      }
    ];
  }

  function orbitLayoutOptions(settings) {
    return {
      name: 'cose',
      animate: false,
      fit: false,
      padding: 60,
      nodeRepulsion: Math.max(Number(settings.repulsion) || 16_000, 45_000),
      idealEdgeLength: Math.max(Number(settings.linkLength) || 90, 110) * SPACING_FACTOR,
      gravity: Math.min(Number(settings.gravity) || 0.18, 0.35),
      numIter: 1_500,
      avoidOverlap: true,
      nodeOverlap: 30,
      componentSpacing: 110 * SPACING_FACTOR,
      nestingFactor: 1.2,
      randomize: true
    };
  }

  function fitView(collection = null, padding = FIT_PADDING) {
    if (!cy || cy.nodes().empty()) return null;
    if (cy.width() < 40 || cy.height() < 40) return null;
    const target = collection && collection.length ? collection : cy.elements();
    const box = target.boundingBox({ includeLabels: true, includeOverlays: false });
    if (!Number.isFinite(box.w) || !Number.isFinite(box.h)) return null;
    const availableWidth = Math.max(40, cy.width() - padding * 2);
    const availableHeight = Math.max(40, cy.height() - FIT_TOP_INSET - FIT_BOTTOM_INSET);
    const zoom = Math.max(
      0.2,
      Math.min(MAX_FIT_ZOOM, availableWidth / Math.max(box.w, 1), availableHeight / Math.max(box.h, 1))
    );
    const centerY = (FIT_TOP_INSET + (cy.height() - FIT_BOTTOM_INSET)) / 2;
    return {
      zoom,
      pan: {
        x: cy.width() / 2 - zoom * ((box.x1 + box.x2) / 2),
        y: centerY - zoom * ((box.y1 + box.y2) / 2)
      }
    };
  }

  function fitGraph(collection = null, padding = FIT_PADDING, { animate = false } = {}) {
    if (!cy) return;
    cy.resize();
    const view = fitView(collection, padding);
    if (!view) return;
    if (animate) {
      cy.animate(
        { zoom: view.zoom, pan: view.pan },
        { duration: 360, easing: 'ease-out' }
      );
    } else {
      cy.zoom(view.zoom);
      cy.pan(view.pan);
    }
  }

  function separateOrbitNodes(margin = 18, iterations = 32) {
    if (!cy) return;
    const nodes = cy.nodes();
    for (let pass = 0; pass < iterations; pass += 1) {
      let moved = false;
      for (let leftIndex = 0; leftIndex < nodes.length; leftIndex += 1) {
        for (let rightIndex = leftIndex + 1; rightIndex < nodes.length; rightIndex += 1) {
          const left = nodes[leftIndex];
          const right = nodes[rightIndex];
          const leftPosition = left.position();
          const rightPosition = right.position();
          let dx = rightPosition.x - leftPosition.x;
          let dy = rightPosition.y - leftPosition.y;
          const overlapX =
            (left.outerWidth() + right.outerWidth()) / 2 + margin - Math.abs(dx);
          const overlapY =
            (left.outerHeight() + right.outerHeight()) / 2 + margin - Math.abs(dy);
          if (overlapX <= 0 || overlapY <= 0) continue;
          if (Math.abs(dx) < 0.001 && Math.abs(dy) < 0.001) {
            dx = 1;
            dy = 0;
          }
          const length = Math.hypot(dx, dy) || 1;
          const push = Math.min(overlapX, overlapY) / 2;
          const unitX = dx / length;
          const unitY = dy / length;
          left.position({
            x: leftPosition.x - unitX * push,
            y: leftPosition.y - unitY * push
          });
          right.position({
            x: rightPosition.x + unitX * push,
            y: rightPosition.y + unitY * push
          });
          moved = true;
        }
      }
      if (!moved) break;
    }
  }

  function compactOrbit() {
    if (!cy) return;
    const nodes = cy.nodes();
    if (nodes.length < 2) return;
    separateOrbitNodes(18);
    const box = nodes.boundingBox({ includeLabels: true, includeOverlays: false });
    const centerX = (box.x1 + box.x2) / 2;
    const centerY = (box.y1 + box.y2) / 2;
    const availableWidth = Math.max(220, cy.width() - FIT_PADDING * 2);
    const availableHeight = Math.max(220, cy.height() - FIT_PADDING * 2);
    const targetScale = Math.max(
      0.35,
      Math.min(1, availableWidth / Math.max(box.w, 1), availableHeight / Math.max(box.h, 1))
    );
    nodes.forEach((node) => {
      const position = node.position();
      node.position({
        x: centerX + (position.x - centerX) * targetScale,
        y: centerY + (position.y - centerY) * targetScale
      });
    });
    separateOrbitNodes(18);
  }

  function depthByRank() {
    const nodes = cy.nodes();
    const depth = new Map(nodes.map((node) => [node.id(), 0]));
    for (let pass = 0; pass < nodes.length; pass += 1) {
      let changed = false;
      cy.edges().forEach((edge) => {
        const source = edge.source().id();
        const target = edge.target().id();
        const next = (depth.get(source) || 0) + 1;
        if ((depth.get(target) || 0) < next) {
          depth.set(target, next);
          changed = true;
        }
      });
      if (!changed) break;
    }
    // Keep ASN modules on the same rank as the IP they annotate.
    cy.nodes('[kind = "asn"]').forEach((node) => {
      const ip = node.incomers('node[kind = "ip"]').first();
      if (ip && !ip.empty()) depth.set(node.id(), depth.get(ip.id()) || 0);
    });
    return depth;
  }

  function packLayeredLayout(mode) {
    if (!cy) return;
    // NODE_SEP and RANK_SEP are the requested maxima. Gaps are compacted only
    // when the viewport is smaller than the ideal patch-bay, so labels stay
    // readable without ever letting two module boxes collide.
    const nodes = cy.nodes();
    if (nodes.empty()) return;
    const depth = depthByRank();
    const layers = new Map();
    nodes.forEach((node) => {
      const index = depth.get(node.id()) || 0;
      if (!layers.has(index)) layers.set(index, []);
      layers.get(index).push(node);
    });
    const ordered = [...layers.entries()]
      .sort(([left], [right]) => left - right)
      .map(([, layer]) =>
        layer.sort((left, right) => {
          const leftKind = KIND_ORDER[left.data('kind')] ?? 99;
          const rightKind = KIND_ORDER[right.data('kind')] ?? 99;
          if (leftKind !== rightKind) return leftKind - rightKind;
          return String(left.data('label') || '').localeCompare(String(right.data('label') || ''));
        })
      );
    const availableWidth = Math.max(240, cy.width() - FIT_PADDING * 2);
    const availableHeight = Math.max(
      200,
      cy.height() - FIT_TOP_INSET - FIT_BOTTOM_INSET
    );
    const clamp = (value, min, max) => Math.max(min, Math.min(max, value));

    if (mode === 'patchbay') {
      const widths = ordered.map((layer) =>
        layer.reduce((sum, node) => sum + node.outerWidth(), 0)
      );
      const maxWidths = ordered.map((layer) =>
        Math.max(...layer.map((node) => node.outerWidth()), 1)
      );
      const totalWidth = widths.reduce((sum, value) => sum + value, 0);
      const rankGap =
        ordered.length > 1
          ? clamp((availableWidth - totalWidth) / (ordered.length - 1), MIN_RANK_GAP, RANK_SEP)
          : 0;
      const contentWidth = totalWidth + rankGap * Math.max(0, ordered.length - 1);
      let cursorX = -contentWidth / 2;
      ordered.forEach((layer, index) => {
        const layerWidth = maxWidths[index];
        const totalHeight = layer.reduce((sum, node) => sum + node.outerHeight(), 0);
        const nodeGap =
          layer.length > 1
            ? clamp(
                (availableHeight - totalHeight) / (layer.length - 1),
                MIN_NODE_GAP,
                NODE_SEP
              )
            : 0;
        const contentHeight = totalHeight + nodeGap * Math.max(0, layer.length - 1);
        let cursorY = -contentHeight / 2;
        layer.forEach((node) => {
          const height = node.outerHeight();
          node.position({
            x: cursorX + layerWidth / 2,
            y: cursorY + height / 2
          });
          cursorY += height + nodeGap;
        });
        cursorX += layerWidth + rankGap;
      });
      return;
    }

    const heights = ordered.map((layer) =>
      Math.max(...layer.map((node) => node.outerHeight()), 1)
    );
    const totalHeight = heights.reduce((sum, value) => sum + value, 0);
    const rankGap =
      ordered.length > 1
        ? clamp(
            (availableHeight - totalHeight) / (ordered.length - 1),
            MIN_RANK_GAP,
            RANK_SEP
          )
        : 0;
    const contentHeight = totalHeight + rankGap * Math.max(0, ordered.length - 1);
    let cursorY = -contentHeight / 2;
    ordered.forEach((layer, index) => {
      const layerHeight = heights[index];
      const widthsInLayer = layer.reduce((sum, node) => sum + node.outerWidth(), 0);
      const nodeGap =
        layer.length > 1
          ? clamp(
              (availableWidth - widthsInLayer) / (layer.length - 1),
              MIN_NODE_GAP,
              NODE_SEP
            )
          : 0;
      const layerWidth = widthsInLayer + nodeGap * Math.max(0, layer.length - 1);
      let cursorX = -layerWidth / 2;
      layer.forEach((node) => {
        const width = node.outerWidth();
        node.position({
          x: cursorX + width / 2,
          y: cursorY + layerHeight / 2
        });
        cursorX += width + nodeGap;
      });
      cursorY += layerHeight + rankGap;
    });
  }

  function refreshEdgeLabels() {
    if (!cy) return;
    const settings = currentSettings();
    const labelZoom = Number(settings.labelZoom) || 0.85;
    const showNodeLabels = cy.zoom() >= labelZoom;
    const showEdgeLabels = cy.zoom() >= EDGE_LABEL_ZOOM;
    cy.nodes().forEach((node) => {
      node.toggleClass(
        'is-label-visible',
        showNodeLabels || node.id() === hoveredNodeId
      );
    });
    cy.edges().forEach((edge) => {
      edge.toggleClass(
        'is-label-visible',
        showEdgeLabels || edge.id() === hoveredEdgeId
      );
    });
  }

  function activePath(pathId) {
    if (!cy || !pathId) return null;
    const node = cy.getElementById(pathId);
    if (!node || node.empty()) return null;
    let nodes = node.predecessors().union(node).union(node.successors());
    let edges = cy.edges().filter((edge) => nodes.has(edge.source()) && nodes.has(edge.target()));
    const domain = cy.nodes('[kind = "domain"]').first();
    if (domain && !domain.empty() && domain.id() !== node.id()) {
      try {
        const path = cy
          .elements()
          .dijkstra({ root: node, directed: false })
          .pathTo(domain);
        if (path && path.length) {
          nodes = nodes.union(path.nodes());
          edges = edges.union(path.edges());
        }
      } catch {
        /* path highlight is best effort */
      }
    }
    return { node, nodes, edges };
  }

  function refreshHighlights() {
    if (!cy) return;
    cy.elements().removeClass('is-path is-path-edge is-dimmed is-match is-forecast-path is-ai-match');
    const selection = stateValue().selection;
    const selectedId = graphNodeIdForSelection(selection);
    const selectedNode = selectedId ? cy.getElementById(selectedId) : null;
    cy.nodes().removeClass('is-selected');
    if (selectedNode && !selectedNode.empty()) selectedNode.addClass('is-selected');

    const aiFilter = stateValue().aiFilter;
    if (aiFilter?.active && (aiFilter.nodeIds || []).length) {
      const ids = new Set(aiFilter.nodeIds || []);
      const matches = cy.nodes().filter((node) => ids.has(node.id()));
      if (!matches.empty()) {
        matches.addClass('is-ai-match');
        cy.elements().not(matches).addClass('is-dimmed');
        return;
      }
    }

    const forecastPath = currentForecastPath();
    if (forecastPath && currentSettings().dependencies) {
      const ids = forecastNodeSet(forecastPath);
      const nodes = cy.nodes().filter((node) => ids.has(node.id()));
      const edges = cy
        .edges()
        .filter((edge) => ids.has(edge.source().id()) && ids.has(edge.target().id()));
      nodes.addClass('is-forecast-path');
      edges.addClass('is-path-edge');
      cy.elements().not(nodes.union(edges)).addClass('is-dimmed');
      return;
    }

    const term = searchQuery.trim().toLowerCase();
    if (term) {
      const matches = cy.nodes().filter((node) => {
        const data = node.data();
        return [data.label, data.displayLabel, data.id, data.cpe, data.description, data.address, data.host]
          .filter(Boolean)
          .some((value) => String(value).toLowerCase().includes(term));
      });
      if (!matches.empty()) {
        matches.addClass('is-match');
        const keep = matches.union(matches.connectedEdges());
        cy.elements().not(keep).addClass('is-dimmed');
      }
      return;
    }

    const pathId = hoveredNodeId || pinnedPathId;
    const path = activePath(pathId);
    if (path) {
      path.nodes.addClass('is-path');
      path.edges.addClass('is-path-edge');
      cy.elements().not(path.nodes.union(path.edges)).addClass('is-dimmed');
      return;
    }

    if (selectedNode && !selectedNode.empty() && currentSettings().highlight) {
      const neighbourhood = selectedNode.closedNeighborhood();
      cy.elements().not(neighbourhood).addClass('is-dimmed');
    }
  }

  function hoverRows(data) {
    const kind = data.kind;
    const rows = [];
    if (kind === 'domain') {
      rows.push(['Role', 'Root asset module']);
    } else if (kind === 'subdomain') {
      rows.push(['Resolved', isTruthy(data.resolved) ? 'yes' : 'no']);
      rows.push(['Wildcard', isTruthy(data.wildcard) ? 'yes' : 'no']);
      rows.push(['Sources', asText(data.sources)]);
    } else if (kind === 'ip') {
      rows.push(['ASN', data.asn ? `AS${String(data.asn).replace(/^AS/i, '')}` : '']);
      rows.push(['Organisation', data.asn_org || data.org]);
      rows.push(['Prefix', data.prefix]);
      rows.push(['Tags', asText(data.shodan_tags)]);
    } else if (kind === 'asn') {
      rows.push(['ASN', data.asn ? `AS${String(data.asn).replace(/^AS/i, '')}` : '']);
      rows.push(['Organisation', data.org || data.asn_org]);
      rows.push(['Prefix', data.prefix]);
    } else if (kind === 'service') {
      rows.push(['Scheme', String(data.scheme || '').toUpperCase()]);
      rows.push(['HTTP status', data.status_code || '']);
      rows.push(['Title', data.title]);
      rows.push(['URL', data.url]);
    } else if (kind === 'technology') {
      rows.push(['CPE', data.cpe]);
      rows.push(['Vendor', data.vendor]);
      rows.push(['Product', data.product || data.name]);
      rows.push(['Version', data.version]);
      rows.push(['Confidence', data.confidence !== undefined ? formatNumber(data.confidence, 2) : '']);
    } else if (kind === 'cve') {
      rows.push(['Severity', String(data.severity || '').toUpperCase()]);
      rows.push(['CVSS', formatNumber(data.cvss, 1)]);
      rows.push(['EPSS', formatPercent(data.epss, 1)]);
      rows.push(['KEV', isTruthy(data.kev) ? 'yes — known exploited' : 'no']);
      rows.push(['TRI', formatNumber(data.tri, 2)]);
      rows.push(['AI verdict', String(data.ai_verdict || '').replaceAll('_', ' ')]);
    }
    return rows.filter(([, value]) => value !== null && value !== undefined && value !== '');
  }

  function showHoverCard(node) {
    if (!hoverCard || !node || node.empty()) return;
    const data = node.data();
    const kind = KIND_NAMES[data.kind] || String(data.kind || 'NODE').toUpperCase();
    const title =
      data.kind === 'service'
        ? `${data.host || ''}:${data.port || ''}`
        : data.kind === 'domain'
          ? data.target || data.label
          : data.kind === 'ip'
            ? data.address || data.label
            : data.label || data.id;
    const rows = hoverRows(data);
    const kevBadge = data.kind === 'cve' && isTruthy(data.kev) ? '<b class="graph-hover-kev">KEV</b>' : '';
    hoverCard.innerHTML = `
      <div class="graph-hover-head">
        <span class="graph-hover-kind">${escapeHtml(kind)}</span>
        ${kevBadge}
      </div>
      <div class="graph-hover-title">${escapeHtml(asText(title, 'module'))}</div>
      ${rows.length ? `<dl>${rows
        .map(
          ([label, value]) =>
            `<dt>${escapeHtml(label)}</dt><dd>${escapeHtml(asText(value))}</dd>`
        )
        .join('')}</dl>` : ''}`;
    hoverCard.classList.remove('is-hidden');
  }

  function hideHoverCard() {
    hoverCard?.classList.add('is-hidden');
  }

  function renderEmpty(hasGraph) {
    if (!empty) return;
    empty.classList.toggle('is-hidden', hasGraph);
    if (hasGraph) return;
    empty.innerHTML = `<div class="empty-state"><div class="empty-state-icon">${icon(
      'network'
    )}</div><h3>NO MODULES IN THIS VIEW</h3><p>Enable a muted layer in the legend or relax the SAFE NODES / CVE ONLY filters.</p></div>`;
  }

  function bindCyEvents() {
    cy.on('mouseover', 'node', (event) => {
      const node = event.target;
      hoveredNodeId = node.id();
      refreshHighlights();
      showHoverCard(node);
    });
    cy.on('mouseout', 'node', (event) => {
      if (hoveredNodeId === event.target.id()) {
        hoveredNodeId = null;
        refreshHighlights();
        hideHoverCard();
      }
    });
    cy.on('mouseover', 'edge', (event) => {
      hoveredEdgeId = event.target.id();
      event.target.addClass('is-hovered-edge');
      refreshEdgeLabels();
    });
    cy.on('mouseout', 'edge', (event) => {
      if (hoveredEdgeId === event.target.id()) {
        hoveredEdgeId = null;
        event.target.removeClass('is-hovered-edge');
        refreshEdgeLabels();
      }
    });
    cy.on('tap', 'node', (event) => {
      const node = event.target;
      pinnedPathId = node.id();
      refreshHighlights();
      const mapped = nodeDataForSelection(node);
      if (mapped.kind === 'cve') {
        const item = findVulnerability(mapped.key);
        onSelect?.('cve', mapped.key, item || mapped.data, { source: 'graph' });
      } else if (mapped.kind === 'asn') {
        const ip = node.incomers('node[kind = "ip"]').first();
        if (ip && !ip.empty()) {
          const ipMapped = nodeDataForSelection(ip);
          onSelect?.('ip', ipMapped.key, ipMapped.data, { source: 'graph' });
        }
      } else {
        onSelect?.(mapped.kind, mapped.key, mapped.data, { source: 'graph' });
      }
    });
    cy.on('dbltap', 'node', (event) => {
      const node = event.target;
      const mapped = nodeDataForSelection(node);
      if (mapped.kind === 'cve') {
        const item = findVulnerability(mapped.key);
        onOpen?.({ type: 'cve-detail', cve: item || mapped.data });
      } else if (mapped.kind !== 'asn') {
        onOpen?.({ type: 'asset', node: mapped });
      }
    });
    cy.on('tap', (event) => {
      if (event.target !== cy) return;
      pinnedPathId = null;
      hoveredNodeId = null;
      hideHoverCard();
      refreshHighlights();
    });
    cy.on('panstart', hideHoverCard);
    cy.on('zoom', debounce(refreshEdgeLabels, 50));
  }

  function buildCy(snapshot) {
    if (!window.cytoscape) {
      if (empty) {
        empty.classList.remove('is-hidden');
        empty.innerHTML = `<div class="empty-state"><div class="empty-state-icon">${icon(
          'triangle-alert'
        )}</div><h3>CYTOSCAPE NOT AVAILABLE</h3><p>The graph engine could not be loaded from the vendor fallback.</p></div>`;
      }
      return;
    }
    if (cy) {
      activeLayout?.stop();
      activeLayout = null;
      cy.stop();
      cy.removeAllListeners();
      cy.destroy();
      cy = null;
    }

    const full = fullGraph();
    const nodesById = new Map(full.nodes.map((node) => [node.data.id, node]));
    const filtered = filteredGraph(snapshot);
    const elements = [
      ...filtered.nodes.map((node) => ({
        data: {
          ...node.data,
          displayLabel: displayLabel(node.data, nodesById, full.edges),
          nodeSize:
            baseNodeSize(node.data.kind) *
            (Number(snapshot.graphSettings?.nodeScale) || 1)
        }
      })),
      ...filtered.edges.map((edge) => ({ data: { ...edge.data } }))
    ];
    if (stats) {
      stats.textContent = `NODES ${filtered.nodes.length} / ${filtered.totalNodes} · EDGES ${filtered.edges.length} / ${filtered.totalEdges}`;
    }
    renderEmpty(filtered.nodes.length > 0);
    if (!filtered.nodes.length) return;

    cy = window.cytoscape({
      container: canvas,
      elements,
      style: graphStyles(),
      layout: { name: 'preset', fit: false },
      wheelSensitivity: 0.18,
      boxSelectionEnabled: false,
      autounselectify: false,
      maxZoom: MAX_FIT_ZOOM,
      minZoom: 0.2
    });
    cy.maxZoom(MAX_FIT_ZOOM);
    cy.minZoom(0.2);
    bindCyEvents();
    if (pinnedPathId && cy.getElementById(pinnedPathId).empty()) pinnedPathId = null;
    if (hoveredNodeId && cy.getElementById(hoveredNodeId).empty()) hoveredNodeId = null;
    hoveredEdgeId = null;
    runLayout(currentSettings(), { fit: true, animateFit: false });
    refreshHighlights();
    refreshEdgeLabels();
    syncControls(snapshot);
  }

  function runLayout(settings = currentSettings(), { fit = true, animateFit = true } = {}) {
    if (!cy) return;
    const mode = normalizeLayout(settings.layout);
    activeLayout?.stop();
    activeLayout = null;
    cy.nodes().unlock();
    if (mode === 'orbit') {
      const layout = cy.layout(orbitLayoutOptions(settings));
      activeLayout = layout;
      layout.one('layoutstop', () => {
        if (!cy || activeLayout !== layout) return;
        compactOrbit();
        cy.edges().style('curve-style', 'bezier');
        if (settings.freeze) cy.nodes().lock();
        refreshEdgeLabels();
        if (fit) window.requestAnimationFrame(() => fitGraph(undefined, FIT_PADDING, { animate: animateFit }));
      });
      layout.run();
      return;
    }
    packLayeredLayout(mode);
    cy.edges().style('curve-style', 'taxi');
    if (settings.freeze) cy.nodes().lock();
    refreshEdgeLabels();
    if (fit) fitGraph(undefined, FIT_PADDING, { animate: animateFit });
  }

  function syncControls(snapshot = stateValue()) {
    const settings = { ...(snapshot.graphSettings || {}), layout: normalizeLayout(snapshot.graphSettings?.layout) };
    const effectiveLocal = isAutoLocal(snapshot);
    for (const button of $$('[data-graph-mode]', container)) {
      button.classList.toggle(
        'is-active',
        effectiveLocal
          ? button.dataset.graphMode === 'local'
          : button.dataset.graphMode === 'global'
      );
    }
    for (const button of $$('[data-graph-layout]', container)) {
      button.classList.toggle('is-active', button.dataset.graphLayout === settings.layout);
    }
    for (const button of $$('[data-graph-layer]', container)) {
      const layer = button.dataset.graphLayer;
      const active = layer === 'safe' ? settings.showSafe : settings.cveOnly;
      button.classList.toggle('is-active', active);
    }
    for (const button of $$('[data-graph-legend]', container)) {
      const kind = button.dataset.graphLegend;
      if (kind === 'all') {
        button.classList.toggle('is-idle', hiddenKinds.size === 0);
        continue;
      }
      const off = hiddenKinds.has(kind);
      button.classList.toggle('is-off', off);
      button.setAttribute('aria-pressed', String(!off));
      button.classList.toggle('is-present', fullGraph().nodes.some((node) => node.data.kind === kind));
    }
    const dependencyButton = $('[data-graph-dependencies]', container);
    if (dependencyButton) {
      dependencyButton.classList.toggle('is-active', Boolean(settings.dependencies));
      dependencyButton.setAttribute('aria-pressed', String(Boolean(settings.dependencies)));
    }
    const forecastButton = $('[data-graph-forecast]', container);
    if (forecastButton) {
      forecastButton.disabled = Boolean(stateValue().loading?.forecast);
    }
    if (depthInput) depthInput.value = String(settings.depth);
    if (depthValue) depthValue.textContent = String(settings.depth);
    for (const input of $$('[data-graph-setting]', container)) {
      if (input.type === 'checkbox') input.checked = Boolean(settings[input.dataset.graphSetting]);
      else input.value = String(settings[input.dataset.graphSetting]);
    }
    settingsPanel.classList.toggle('is-hidden', !settingsOpen);
    renderForecastPanel();
    if (cy) {
      refreshHighlights();
      refreshEdgeLabels();
    }
  }

  function update(snapshot = stateValue()) {
    if (snapshot.currentScanId !== lastScanId) showAllOverride = false;
    const key = graphKey(snapshot);
    const graphChanged =
      snapshot.graph !== lastGraph ||
      snapshot.currentScanId !== lastScanId ||
      key !== lastSettingsKey ||
      !cy;
    lastGraph = snapshot.graph;
    lastScanId = snapshot.currentScanId;
    lastSettingsKey = key;
    if (graphChanged) {
      buildCy(snapshot);
    } else {
      syncControls(snapshot);
    }
    const focus = snapshot.forecastFocus;
    if (focus && focus !== lastForecastFocus) {
      lastForecastFocus = focus;
      window.requestAnimationFrame(() => focusForecastPath(focus));
    } else if (!focus) {
      lastForecastFocus = null;
    }
    const aiFilterKey = JSON.stringify(
      (snapshot.aiFilter?.nodeIds || []).slice(0, 300)
    );
    if (snapshot.aiFilter?.active && aiFilterKey !== lastAiFilterKey) {
      lastAiFilterKey = aiFilterKey;
      window.requestAnimationFrame(() => focusAiFilter());
    } else if (!snapshot.aiFilter?.active) {
      lastAiFilterKey = '';
    }
    renderForecastPanel();
  }

  async function exportGraph(format) {
    if (!stateValue().currentScanId) {
      notify('Select a scan before exporting', 'warning');
      return;
    }
    try {
      if (format === 'png') {
        if (!cy) return;
        const blob = await cy.png({
          output: 'blob',
          full: true,
          scale: 2,
          bg: '#f3f3f3'
        });
        downloadBlob(blob, `twilight-${stateValue().currentScan?.target || 'graph'}-patchbay.png`);
      } else {
        await api.downloadGraph(
          stateValue().currentScanId,
          format === 'graphml' ? 'graphml' : 'cytoscape',
          stateValue().currentScan?.target || ''
        );
      }
      notify(`Graph exported (${format})`, 'success', 'ASSET VECTOR');
    } catch (error) {
      notify(`Graph export failed: ${error.message || error}`, 'error');
    }
  }

  const debouncedRelayout = debounce(() => {
    if (!currentSettings().freeze) runLayout(currentSettings());
  }, 220);

  const debouncedSearch = debounce(() => {
    refreshHighlights();
    const term = searchQuery.trim();
    if (!term) {
      fitGraph(undefined, FIT_PADDING, { animate: true });
      return;
    }
    if (!cy) return;
    const matches = cy.nodes().filter((node) => {
      const data = node.data();
      return [data.label, data.displayLabel, data.id, data.cpe, data.description, data.address, data.host]
        .filter(Boolean)
        .some((value) => String(value).toLowerCase().includes(term.toLowerCase()));
    });
    if (!matches.empty()) fitGraph(matches, 56, { animate: true });
  }, 220);

  const scheduleResizeFit = debounce(() => {
    if (!cy) return;
    cy.resize();
    fitGraph(undefined, FIT_PADDING, { animate: false });
    refreshEdgeLabels();
  }, 140);

  container.addEventListener(
    'click',
    async (event) => {
      const dependencyToggle = event.target.closest('[data-graph-dependencies]');
      if (dependencyToggle) {
        const next = !Boolean(currentSettings().dependencies);
        state.patchGraphSettings({ dependencies: next });
        if (next) {
          await reloadDependencyGraph();
        } else {
          update(stateValue());
        }
        return;
      }
      if (event.target.closest('[data-graph-forecast]')) {
        buildForecastGraph();
        return;
      }
      if (event.target.closest('[data-graph-forecast-close]')) {
        forecastPanel?.classList.add('is-hidden');
        return;
      }
      const forecastPath = event.target.closest('[data-graph-forecast-path]');
      if (forecastPath) {
        state.setForecastFocus(forecastPath.dataset.graphForecastPath);
        focusForecastPath(forecastPath.dataset.graphForecastPath);
        onSelect?.('forecast', forecastPath.dataset.graphForecastPath, currentForecastPath());
        return;
      }
      const action = event.target.closest('[data-graph-action]');
      if (action) {
        const name = action.dataset.graphAction;
        if (name === 'show-all') {
          showAllOverride = true;
          state.patchGraphSettings({ mode: 'global' });
          buildCy(stateValue());
          return;
        }
        if (name === 'fit' && cy) fitGraph(undefined, FIT_PADDING, { animate: true });
        else if (name === 'settings') {
          settingsOpen = !settingsOpen;
          settingsPanel.classList.toggle('is-hidden', !settingsOpen);
        } else if (['png', 'json', 'graphml'].includes(name)) {
          exportGraph(name);
        }
        return;
      }
      const layout = event.target.closest('[data-graph-layout]');
      if (layout) {
        const mode = normalizeLayout(layout.dataset.graphLayout);
        state.patchGraphSettings({ layout: mode });
        runLayout({ ...currentSettings(), layout: mode }, { fit: true });
        syncControls(stateValue());
        return;
      }
      const mode = event.target.closest('[data-graph-mode]');
      if (mode) {
        showAllOverride = mode.dataset.graphMode === 'global';
        state.patchGraphSettings({ mode: mode.dataset.graphMode });
        buildCy(stateValue());
        return;
      }
      const layer = event.target.closest('[data-graph-layer]');
      if (layer) {
        const keyName = layer.dataset.graphLayer;
        const current = currentSettings();
        if (keyName === 'safe') state.patchGraphSettings({ showSafe: !current.showSafe });
        else state.patchGraphSettings({ cveOnly: !current.cveOnly });
        update(stateValue());
        return;
      }
      const legend = event.target.closest('[data-graph-legend]');
      if (legend) {
        const kind = legend.dataset.graphLegend;
        if (kind === 'all') hiddenKinds.clear();
        else if (hiddenKinds.has(kind)) hiddenKinds.delete(kind);
        else hiddenKinds.add(kind);
        buildCy(stateValue());
        syncControls(stateValue());
      }
    },
    { signal }
  );

  depthInput?.addEventListener(
    'input',
    () => {
      const value = Number(depthInput.value);
      if (depthValue) depthValue.textContent = String(value);
      state.patchGraphSettings({ depth: value });
      update(stateValue());
    },
    { signal }
  );

  searchInput?.addEventListener(
    'input',
    () => {
      searchQuery = searchInput.value;
      debouncedSearch();
    },
    { signal }
  );

  for (const input of $$('[data-graph-setting]', container)) {
    input.addEventListener(
      'change',
      () => {
        const keyName = input.dataset.graphSetting;
        const value =
          input.type === 'checkbox'
            ? input.checked
            : input.type === 'range'
              ? Number(input.value)
              : input.value;
        state.patchGraphSettings({ [keyName]: value });
        if (keyName === 'freeze') {
          if (value) cy?.nodes().lock();
          else {
            cy?.nodes().unlock();
            runLayout(currentSettings(), { fit: true });
          }
        } else if (keyName === 'nodeScale') {
          cy?.nodes().forEach((node) => {
            node.data(
              'nodeSize',
              baseNodeSize(node.data('kind')) * Number(value || 1)
            );
          });
        } else if (keyName === 'labelZoom') {
          refreshEdgeLabels();
        } else if (keyName !== 'highlight') {
          debouncedRelayout();
        } else {
          refreshHighlights();
        }
        syncControls(stateValue());
      },
      { signal }
    );
    input.addEventListener(
      'input',
      () => {
        if (input.type !== 'range') return;
        const keyName = input.dataset.graphSetting;
        const value = Number(input.value);
        state.patchGraphSettings({ [keyName]: value });
        if (keyName === 'highlight') return;
        debouncedRelayout();
      },
      { signal }
    );
  }

  resizeObserver = new ResizeObserver(() => scheduleResizeFit());
  resizeObserver.observe(canvas);

  update(stateValue());

  return {
    update,
    focusForecastPath,
    focusAiFilter,
    updateSelection(snapshot = stateValue()) {
      if (cy) {
        refreshHighlights();
      }
      syncControls(snapshot);
    },
    destroy() {
      controller.abort();
      resizeObserver?.disconnect();
      activeLayout?.stop();
      activeLayout = null;
      if (cy) {
        cy.stop();
        cy.removeAllListeners();
        cy.destroy();
      }
      cy = null;
    }
  };
}
