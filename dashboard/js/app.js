/**
 * Twilight Eye · Application orchestrator
 * ----------------------------------------------------------------------------
 * Boots the light DAW workspace, loads scans/resources, renders the six main
 * views plus auxiliary dossiers/reports, and wires the vault, inspector,
 * command palette, New Scan modal, split view and keyboard shortcuts.
 */

import appState, {
  APP_VERSION,
  VIEW_META,
  copyText,
  debounce,
  escapeHtml,
  formatDate,
  formatNumber,
  formatPercent,
  isEditableTarget,
  severityClass,
  severityLabel,
  summarizeRisk
} from './state.js';
import api, { isAbortError } from './api.js';
import { initI18n, t } from './i18n.js';
import { mountTelemetryDeck } from './daw_widgets.js';
import { mountGraphView } from './graph.js';
import {
  CommandPalette,
  InspectorView,
  NewScanController,
  VaultExplorer,
  buildVaultModel,
  renderEntityDossier,
  resolveEntity
} from './vault_inspector.js';

const state = appState;
const CVE_PATTERN = /^CVE-\d{4}-\d{4,7}$/i;
const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

const paneControllers = { primary: null, split: null };
const paneTokens = { primary: 0, split: 0 };
const aiJobs = new Set();
const reportCache = new Map();
const graphState = { promise: null, scanId: null };
const diffState = { promise: null, scanId: null };
const aiState = { promise: null, scanId: null };
const forecastState = { promise: null, scanId: null };
const chatState = { promise: null, scanId: null };

let telemetryDeck = null;
let telemetryController = null;
let vault = null;
let inspector = null;
let palette = null;
let newScan = null;
let booted = false;
let scansRefreshing = false;
let lastScansSignature = '';
let bundleAbort = null;
let lastScanStatus = null;
let clockTimer = null;
let scanTimer = null;
let healthTimer = null;

function icon(name) {
  return `<i data-lucide="${escapeHtml(name)}" aria-hidden="true"></i>`;
}

function hydrateIcons(root = document) {
  window.lucide?.createIcons?.({ attrs: { 'stroke-width': 1.75 } });
  void root;
}

function toast(message, kind = 'info', title = '') {
  return state.addToast({ title, message, kind });
}

function setText(selector, value) {
  const element = $(selector);
  if (element) element.textContent = value;
}

function setStatusPill(element, status) {
  if (!element) return;
  const normalized = String(status || 'idle').toLowerCase();
  element.textContent = normalized.replaceAll('_', ' ').toUpperCase();
  element.className = `status-pill is-${normalized}`;
}

function shortId(value) {
  return String(value || '').slice(0, 8);
}

/* ── Chrome ──────────────────────────────────────────────────────────────── */

function renderHealth(snapshot = state.state) {
  const health = snapshot.health || {};
  const dot = $('#health-dot');
  const label = $('#health-text');
  const pill = $('#health-pill');
  if (!dot || !label) return;
  const status = String(health.status || 'pending').toLowerCase();
  dot.className = `health-dot ${status === 'ok' ? 'is-ok' : status === 'pending' ? 'is-pending' : 'is-error'}`;
  label.textContent =
    status === 'ok'
      ? 'API ONLINE'
      : status === 'degraded'
        ? 'API DEGRADED'
        : status === 'pending'
          ? 'CONNECTING'
          : 'API OFFLINE';
  if (pill) {
    pill.title = health.error
      ? `API: ${health.error}`
      : `API ${status} · DB ${health.database || 'unknown'} · ${health.latencyMs != null ? `${health.latencyMs}ms` : ''}`;
  }
}

function renderChrome(snapshot = state.state) {
  const scan = snapshot.currentScan;
  const target = scan?.target || 'NO SCAN';
  setText('#topbar-target', target);
  const targetElement = $('#topbar-target');
  if (targetElement) targetElement.title = target;
  setStatusPill($('#topbar-scan-status'), scan?.status || 'idle');
  setText('#command-scan-label', scan?.target || 'NO ACTIVE SCAN');
  setText('#status-context', scan ? target : 'NO SCAN');
  setText('#status-stage', scan ? String(scan.stats?.stage || scan.status || 'idle').toUpperCase() : 'IDLE');
  const vulns = snapshot.vulnerabilities?.items || [];
  const summary = summarizeRisk(vulns);
  setText('#status-findings', `${summary.total} CVE`);
  setText('#status-selection', snapshot.selection ? `${snapshot.selection.kind}:${snapshot.selection.key}` : 'NO SELECTION');
  setText('#app-version', `v${APP_VERSION}`);
  const live = $('#workspace-live');
  if (live) {
    const running = scan?.status === 'running';
    live.innerHTML = `<span class="live-dot"></span> ${running ? 'LIVE' : scan?.status === 'failed' ? 'FAILED' : scan ? 'STANDBY' : 'IDLE'}`;
    live.classList.toggle('is-live', running);
  }
  document.title = scan ? `Twilight Eye — ${scan.target}` : 'Twilight Eye — Telemetry Deck';
  renderHealth(snapshot);
}

function applyShell(snapshot = state.state) {
  const body = $('#app-body');
  if (!body) return;
  body.classList.toggle('is-vault-collapsed', snapshot.vaultCollapsed);
  body.classList.toggle('is-inspector-collapsed', snapshot.inspectorCollapsed);
}

function renderTabs(snapshot = state.state) {
  const tabs = $('#workspace-tabs');
  if (!tabs) return;
  tabs.innerHTML = snapshot.tabs
    .map((tab) => {
      const meta = VIEW_META[tab.type];
      const active = tab.id === snapshot.activeTabId;
      const split = tab.id === snapshot.splitTabId;
      const label = meta ? meta.title.replace(/^\d+_/, '') : tab.title;
      const index = meta ? meta.index : tab.index || 'AUX';
      const close = tab.closable
        ? `<button class="tab-close" type="button" data-tab-close="${escapeHtml(tab.id)}" title="Close tab" aria-label="Close tab">${icon('x')}</button>`
        : '';
      return `<div class="workspace-tab ${active ? 'is-active' : ''} ${split ? 'is-split' : ''}" role="tab" tabindex="0" data-tab-id="${escapeHtml(tab.id)}" aria-selected="${active}" title="${escapeHtml(tab.title)} · Ctrl+click opens split view">
        <span class="tab-index">${escapeHtml(index)}</span>${icon(meta?.icon || tab.icon || 'file')}<span class="tab-label">${escapeHtml(label)}</span>${close}
      </div>`;
    })
    .join('');
  hydrateIcons(tabs);
}

/* ── Toasts ─────────────────────────────────────────────────────────────── */

function renderToasts(snapshot = state.state) {
  const stack = $('#toast-stack');
  if (!stack) return;
  stack.innerHTML = snapshot.toasts
    .map(
      (item) => `<div class="toast is-${escapeHtml(item.kind)}" role="status">
        <span class="toast-bar"></span>
        <div class="toast-body"><div class="toast-title">${escapeHtml(item.title || item.kind.toUpperCase())}</div><div class="toast-message">${escapeHtml(item.message)}</div></div>
        <button class="toast-close" type="button" data-toast-close="${escapeHtml(item.id)}" aria-label="Dismiss">${icon('x')}</button>
      </div>`
    )
    .join('');
  hydrateIcons(stack);
}

function renderHealthAndChrome() {
  renderChrome();
  renderHealth();
}

/* ── Data loading ───────────────────────────────────────────────────────── */

async function refreshHealth() {
  const started = performance.now();
  try {
    const health = await api.health();
    state.setHealth(health, { latencyMs: Math.round(performance.now() - started) });
  } catch (error) {
    state.setHealthError(error.message || String(error));
  }
}

async function refreshScans({ quiet = false } = {}) {
  if (scansRefreshing) return state.state.scans;
  scansRefreshing = true;
  try {
    const payload = await api.listScans({ limit: 200 });
    const items = payload.items || [];
    const previousId = state.currentScanId;
    const previousStatus = state.currentScan?.status || null;
    const signature = items
      .map((scan) => `${scan.id}:${scan.status}:${JSON.stringify(scan.stats || {})}`)
      .join('|');
    if (signature !== lastScansSignature || !state.currentScanId) {
      state.setScans(items, payload.total ?? items.length);
      lastScansSignature = signature;
    }
    if (!state.currentScanId && items.length) {
      state.ensureScanSelection();
    }
    if (state.currentScanId && !items.some((scan) => scan.id === state.currentScanId)) {
      state.clearScanSelection();
    }
    const selected = state.currentScan;
    const changedSelection = state.currentScanId !== previousId;
    if (changedSelection && selected) {
      await handleScanSelection(selected);
    } else if (
      selected &&
      previousStatus &&
      previousStatus !== selected.status &&
      ['completed', 'failed'].includes(selected.status)
    ) {
      state.setGraph(null, selected.id);
      state.setDiff(null, selected.id);
      state.setAi(null, selected.id);
      reportCache.delete(selected.id);
      await loadScanBundle({ force: true });
      if (state.activeTab?.type === 'graph') {
        await ensureGraph(true);
        await renderPanes();
      } else if (state.activeTab?.type === 'diff') {
        await ensureDiff(true);
        await renderPanes();
      } else if (state.activeTab?.type === 'ai') {
        await ensureAi(true);
        updateAiPanes();
      }
      const summary = summarizeRisk(state.state.vulnerabilities?.items || []);
      if (selected.status === 'completed') {
        toast(
          `Scan completed · ${summary.total} CVE`,
          'success',
          selected.target
        );
      } else {
        toast(selected.error || 'Scan failed', 'error', selected.target);
      }
    }
    return state.state.scans;
  } catch (error) {
    if (!quiet) toast(`Scan list unavailable: ${error.message || error}`, 'error');
    return state.state.scans;
  } finally {
    scansRefreshing = false;
  }
}

async function selectScanById(scanId) {
  const scan = state.state.scans.find((entry) => entry.id === scanId);
  if (!scan) return;
  if (state.currentScanId === scan.id) {
    if (!state.state.assets || !state.state.vulnerabilities) {
      await loadScanBundle({ force: true });
    }
    activateView('telemetry');
    return;
  }
  state.selectScan(scan);
  await handleScanSelection(scan);
}

async function handleScanSelection(scan) {
  lastScanStatus = scan?.status || null;
  if (scan) {
    await loadScanBundle({ force: true });
    activateView('telemetry', { preserveScan: true });
  } else {
    renderAll();
  }
}

async function loadScanBundle({ force = false } = {}) {
  const scanId = state.currentScanId;
  if (!scanId) {
    renderAll();
    return;
  }
  if (bundleAbort) bundleAbort.abort();
  bundleAbort = new AbortController();
  const { signal } = bundleAbort;
  if (force) {
    state.setAssets(null, scanId);
    state.setVulnerabilities(null, scanId);
    state.setOsint(null, scanId);
  }
  if (state.state.assets && state.state.vulnerabilities && !force) {
    renderAll();
    return;
  }
  state.setLoading('assets', true);
  state.setLoading('vulnerabilities', true);
  let assets = null;
  let vulnerabilities = null;
  let failure = null;
  try {
    const [assetResult, vulnResult, osintResult] = await Promise.allSettled([
      api.getAssets(scanId, { signal }),
      api.getVulnerabilities(scanId, {}, { signal }),
      api.getScanOsint(scanId, { signal })
    ]);
    if (signal.aborted) return;
    if (assetResult.status === 'fulfilled') {
      assets = assetResult.value;
      state.setAssets(assets, scanId);
    } else if (!isAbortError(assetResult.reason)) {
      failure = assetResult.reason;
      state.setError('assets', assetResult.reason?.message || String(assetResult.reason));
    }
    if (vulnResult.status === 'fulfilled') {
      vulnerabilities = vulnResult.value;
      state.setVulnerabilities(vulnerabilities, scanId);
    } else if (!isAbortError(vulnResult.reason)) {
      failure = failure || vulnResult.reason;
      state.setError('vulnerabilities', vulnResult.reason?.message || String(vulnResult.reason));
    }
    if (osintResult.status === 'fulfilled') {
      state.setOsint(osintResult.value, scanId);
    } else if (!isAbortError(osintResult.reason)) {
      state.setError('osint', osintResult.reason?.message || String(osintResult.reason));
    }
    state.setLoading('assets', false);
    state.setLoading('vulnerabilities', false);
    if (signal.aborted) return;
    if (failure && !assets && !vulnerabilities) {
      toast(`Could not load scan: ${failure.message || failure}`, 'error');
    }
    if (state.currentScanId !== scanId) return;
    renderAll();
    if (state.activeTab?.type === 'graph' && !state.state.graph) {
      renderPanes();
    }
    if (state.activeTab?.type === 'diff' && !state.state.diff) {
      renderPanes();
    }
    if (state.activeTab?.type === 'ai' && !state.state.ai) {
      renderPanes();
    }
  } catch (error) {
    if (!isAbortError(error)) {
      toast(`Scan bundle failed: ${error.message || error}`, 'error');
    }
  } finally {
    state.setLoading('assets', false);
    state.setLoading('vulnerabilities', false);
  }
}

async function ensureGraph(force = false) {
  const scanId = state.currentScanId;
  if (!scanId) return null;
  if (!force && state.state.graph && graphState.scanId === scanId) return state.state.graph;
  if (graphState.promise && !force) return graphState.promise;
  graphState.scanId = scanId;
  state.setLoading('graph', true);
  graphState.promise = api
    .getGraph(scanId, 'cytoscape', {
      includeForecast: Boolean(state.state.graphSettings?.dependencies)
    })
    .then(async (data) => {
      if (state.currentScanId === scanId) state.setGraph(data, scanId);
      if (state.state.graphSettings?.dependencies) {
        await ensureForecast();
      }
      return data;
    })
    .catch((error) => {
      if (!isAbortError(error)) {
        state.setError('graph', error.message || String(error));
        toast(`Graph unavailable: ${error.message || error}`, 'error');
      }
      return null;
    })
    .finally(() => {
      state.setLoading('graph', false);
      graphState.promise = null;
    });
  return graphState.promise;
}

async function ensureDiff(force = false) {
  const scanId = state.currentScanId;
  if (!scanId) return null;
  if (
    !force &&
    state.state.diff &&
    (state.state.diff.scan_id === scanId || diffState.scanId === scanId)
  ) {
    return state.state.diff;
  }
  if (diffState.promise && !force) return diffState.promise;
  diffState.scanId = scanId;
  state.setLoading('diff', true);
  diffState.promise = api
    .getDiff(scanId)
    .then((data) => {
      if (state.currentScanId === scanId) state.setDiff(data, scanId);
      return data;
    })
    .catch((error) => {
      if (!isAbortError(error)) {
        state.setError('diff', error.message || String(error));
        toast(`Diff unavailable: ${error.message || error}`, 'error');
      }
      return null;
    })
    .finally(() => {
      state.setLoading('diff', false);
      diffState.promise = null;
    });
  return diffState.promise;
}

async function ensureAi(force = false) {
  const scanId = state.currentScanId;
  if (!scanId) return null;
  if (
    !force &&
    state.state.ai &&
    (state.state.ai.scan_id === scanId || aiState.scanId === scanId)
  ) {
    return state.state.ai;
  }
  if (aiState.promise && !force) return aiState.promise;
  aiState.scanId = scanId;
  state.setLoading('ai', true);
  aiState.promise = api
    .getAi(scanId)
    .then((data) => {
      if (state.currentScanId === scanId) state.setAi(data, scanId);
      return data;
    })
    .catch((error) => {
      if (!isAbortError(error)) {
        state.setError('ai', error.message || String(error));
      }
      return null;
    })
    .finally(() => {
      state.setLoading('ai', false);
      aiState.promise = null;
    });
  return aiState.promise;
}

async function ensureChat(force = false) {
  const scanId = state.currentScanId || '0';
  if (!force && state.state.chat?.scanId === String(scanId)) {
    return state.state.chat;
  }
  if (chatState.promise && !force) return chatState.promise;
  chatState.scanId = scanId;
  state.setChatLoading(true);
  chatState.promise = api
    .getChat(scanId)
    .then((data) => {
      state.setChat(data, scanId);
      return state.state.chat;
    })
    .catch((error) => {
      if (!isAbortError(error)) state.setChatError(error.message || String(error));
      return state.state.chat;
    })
    .finally(() => {
      state.setChatLoading(false);
      chatState.promise = null;
    });
  return chatState.promise;
}

function chatCurrentFilters() {
  const filters = state.state.cveFilters || {};
  return {
    domain_pattern: null,
    asn_or_provider: null,
    ports: [],
    technologies: [],
    cve_id: CVE_PATTERN && CVE_PATTERN.test(filters.query || '') ? filters.query : null,
    severities: filters.severities || [],
    kev_only: Boolean(filters.kev),
    confirmed_only: !filters.includeUnversioned,
    min_tri: filters.minTri || null,
    min_epss: filters.epss ? 0.1 : null,
    has_posture_issues: false,
    reset_all: false
  };
}

async function sendChatMessage(message, { preset = false } = {}) {
  const text = String(message || '').trim();
  if (!text || state.state.chat?.loading) return;
  const scanId = state.currentScanId || '0';
  state.setChatLoading(true);
  state.setChatError(null);
  try {
    const response = await api.sendChat(scanId, text, {
      autoFilter: state.state.chat?.autoFilter !== false,
      currentFilters: chatCurrentFilters()
    });
    await ensureChat(true);
    if (
      state.state.chat?.autoFilter !== false &&
      response?.ui_action?.type === 'apply_filter'
    ) {
      applyChatAction(response.ui_action);
    }
    if (preset) {
      const input = $('[data-chat-input]');
      if (input) input.value = '';
    }
    return response;
  } catch (error) {
    if (!isAbortError(error)) {
      state.setChatError(error.message || String(error));
      toast(`AI-чат: ${error.message || error}`, 'error');
    }
    return null;
  } finally {
    state.setChatLoading(false);
    inspector?.render();
  }
}

function applyChatAction(action) {
  if (!action || action.type !== 'apply_filter') return;
  const criteria = action.filter_criteria || {};
  if (action.reset || criteria.reset_all) {
    state.applyCveFilters({}, { reset: true });
    state.clearAiFilter();
    state.setVaultQuery('');
    toast(t('AI filters cleared'), 'success');
    renderAiFilterBanner();
    return;
  }
  const query =
    criteria.cve_id ||
    (criteria.technologies || [])[0] ||
    criteria.domain_pattern ||
    criteria.asn_or_provider ||
    '';
  state.applyCveFilters({
    query,
    severities: criteria.severities || [],
    kev: Boolean(criteria.kev_only),
    epss: Number(criteria.min_epss || 0) >= 0.1,
    includeUnversioned: !criteria.confirmed_only,
    minTri: Number(criteria.min_tri || 0),
    mode: 'local',
    view: 'catalog'
  });
  state.setAiFilter({
    active: true,
    nodeIds: action.matched_node_ids || [],
    subdomains: action.matched_subdomains || [],
    counts: action.matched_counts || {},
    criteria,
    targetView: action.target_view || 'keep',
    filterId: action.filter_id || null
  });
  const targetView = action.target_view;
  if (targetView && targetView !== 'keep' && ['graph', 'cve', 'osint'].includes(targetView)) {
    activateView(targetView);
  }
  if (state.activeTab?.type === 'cve') paneControllers.primary?.load?.();
  renderAiFilterBanner();
}

function renderAiFilterBanner() {
  const banner = $('#ai-filter-banner');
  const copy = $('#ai-filter-banner-copy');
  if (!banner || !copy) return;
  const filter = state.state.aiFilter;
  if (!filter?.active) {
    banner.classList.add('is-hidden');
    return;
  }
  const counts = filter.counts || {};
  const nodes = Number(counts.matched_nodes || (filter.nodeIds || []).length);
  const cves = Number(counts.matched_cves || 0);
  copy.textContent = `${t('AI FILTER ACTIVE')}: ${t('FOUND')} ${nodes} ${t('NODES')} / ${cves} CVE`;
  banner.classList.remove('is-hidden');
}

function openChat() {
  state.toggleInspector(false);
  state.setInspectorTab('chat');
  ensureChat().then(() => inspector?.render());
  window.setTimeout(() => $('[data-chat-input]')?.focus(), 120);
}

window.resetAiFilter = () => {
  state.applyCveFilters({}, { reset: true });
  state.clearAiFilter();
  renderAiFilterBanner();
};

async function ensureForecast(force = false) {
  const scanId = state.currentScanId;
  if (!scanId) return null;
  if (!force && state.state.forecast?.scan_id === scanId) {
    return state.state.forecast;
  }
  if (forecastState.promise && !force) return forecastState.promise;
  forecastState.scanId = scanId;
  state.setLoading('forecast', true);
  forecastState.promise = api
    .getForecast(scanId)
    .then((data) => {
      const payload = { ...data, scan_id: data.scan_id || scanId };
      if (state.currentScanId === scanId) state.setForecast(payload, scanId);
      return payload;
    })
    .catch((error) => {
      if (!isAbortError(error)) state.setError('forecast', error.message || String(error));
      return null;
    })
    .finally(() => {
      state.setLoading('forecast', false);
      forecastState.promise = null;
    });
  return forecastState.promise;
}

async function runForecast(scanId = state.currentScanId) {
  if (!scanId) {
    toast('Выберите завершённый скан для AI-прогноза', 'warning');
    return null;
  }
  const scan = state.state.scans.find((entry) => entry.id === scanId) || state.currentScan;
  if (scan?.status !== 'completed') {
    toast('AI-прогноз требует завершённого скана', 'warning');
    return null;
  }
  state.setLoading('forecast', true);
  state.setError('forecast', null);
  toast('Строим карту зависимостей и AI-прогноз…', 'info', scan?.target || '');
  try {
    const result = await api.runForecast(scanId);
    const payload = {
      scan_id: scanId,
      status: result.status || 'completed',
      forecast: result,
      dependencies: result.dependencies || {}
    };
    if (state.currentScanId === scanId) state.setForecast(payload, scanId);
    state.patchGraphSettings({ dependencies: true });
    await ensureGraph(true);
    if (state.activeTab?.type === 'ai') await renderPanes();
    paneControllers.primary?.update?.(state.state);
    paneControllers.split?.update?.(state.state);
    toast(
      result.fallback ? 'AI-прогноз построен (детерминированный fallback)' : 'AI-прогноз построен',
      'success',
      scan?.target || ''
    );
    return payload;
  } catch (error) {
    if (!isAbortError(error)) {
      state.setError('forecast', error.message || String(error));
      toast(`AI-прогноз недоступен: ${error.message || error}`, 'error');
    }
    return null;
  } finally {
    state.setLoading('forecast', false);
  }
}

async function showForecastOnGraph(pathId) {
  if (!state.currentScanId) return;
  state.patchGraphSettings({ dependencies: true });
  state.setForecastFocus(pathId);
  const path = (state.state.forecast?.forecast?.attack_paths || []).find(
    (entry) => String(entry.id) === String(pathId)
  );
  if (path) state.select('forecast', pathId, path, { source: 'forecast' });
  activateView('graph');
  await ensureGraph(true);
  await renderPanes();
  window.setTimeout(() => {
    paneControllers.primary?.focusForecastPath?.(pathId);
    paneControllers.split?.focusForecastPath?.(pathId);
  }, 260);
}

async function loadReport(scanId, force = false) {
  if (!scanId) return null;
  if (!force && reportCache.has(scanId)) return reportCache.get(scanId);
  state.setLoading('report', true);
  try {
    const markdown = await api.getReportMarkdown(scanId);
    reportCache.set(scanId, markdown);
    if (state.currentScanId === scanId) state.setReport(markdown, scanId);
    return markdown;
  } catch (error) {
    if (!isAbortError(error)) {
      state.setError('report', error.message || String(error));
      toast(`Report unavailable: ${error.message || error}`, 'error');
    }
    return null;
  } finally {
    state.setLoading('report', false);
  }
}

/* ── Tabs and panes ─────────────────────────────────────────────────────── */

function activateView(type, { preserveScan = false } = {}) {
  const meta = VIEW_META[type];
  if (!meta) return;
  if (type === 'telemetry' && state.splitTab?.type === 'telemetry') {
    state.closeSplit();
  }
  state.ensureMainTabs();
  state.activateTab(type);
  if (!preserveScan) {
    if (type === 'graph') ensureGraph().then(() => renderPanes());
    if (type === 'diff') ensureDiff().then(() => renderPanes());
    if (type === 'ai') {
      Promise.all([ensureAi(), ensureForecast()]).then(() => renderPanes());
    }
    if (type === 'cve' && state.currentScanId) {
      /* The CVE view owns its own catalogue request. */
    }
  }
}

function openAuxTab(type, key, title, payload) {
  return state.openTab({ type, key, title, payload });
}

function guardTelemetrySplit() {
  if (state.activeTab?.type === 'telemetry' && state.splitTab?.type === 'telemetry') {
    state.closeSplit();
  }
}

async function renderPanes() {
  guardTelemetrySplit();
  const primaryTab = state.activeTab;
  const splitTab = state.splitTab;
  const workspaceBody = $('#workspace-body');
  const splitPane = $('#split-pane');
  if (!primaryTab) {
    state.activateTab('telemetry');
    return;
  }
  if (splitTab) {
    workspaceBody?.classList.add('has-split');
    splitPane?.classList.remove('is-hidden');
    setText('#split-pane-title', splitTab.title);
  } else {
    workspaceBody?.classList.remove('has-split');
    splitPane?.classList.add('is-hidden');
  }
  await renderPane('primary', primaryTab);
  if (splitTab) await renderPane('split', splitTab);
  else {
    paneTokens.split += 1;
    destroyPane('split');
  }
}

function destroyPane(pane) {
  const controller = paneControllers[pane];
  if (controller?.destroy) {
    try {
      controller.destroy();
    } catch (error) {
      console.error('pane destroy failed', error);
    }
  }
  paneControllers[pane] = null;
  const container = pane === 'primary' ? $('#primary-content') : $('#split-content');
  if (!container) return;
  if (telemetryDeck && container.contains(telemetryDeck)) telemetryDeck.remove();
  container.replaceChildren();
}

function paneLoader(text) {
  return `<div class="view-loader"><span class="spinner"></span><span>${escapeHtml(text)}</span></div>`;
}

function paneError(text) {
  return `<div class="view-shell"><div class="empty-state"><div class="empty-state-icon">${icon('triangle-alert')}</div><h3>SIGNAL UNAVAILABLE</h3><p>${escapeHtml(text)}</p></div></div>`;
}

function archiveKv(rows) {
  return `<dl class="inspector-kv">${rows
    .filter(([, value]) => value !== undefined && value !== null && value !== '')
    .map(([key, value]) => `<dt>${escapeHtml(key)}</dt><dd>${escapeHtml(String(value))}</dd>`)
    .join('')}</dl>`;
}

function osintArchiveMarkup(snapshot) {
  const osint = snapshot.osint || {};
  const assets = snapshot.assets || {};
  const posture = osint.posture || assets.osint?.posture || {};
  const stats = posture.stats || {};
  const headers = posture.headers || {};
  const tls = posture.tls || {};
  const email = posture.email || {};
  const web = posture.web || {};
  const securityTxt = web.security_txt || {};
  const dangling = (posture.dns || {}).dangling_cnames || [];
  const saas = osint.saas || assets.osint?.saas || [];
  const rdap = osint.rdap || assets.osint?.rdap || {};
  const ips = osint.ips || assets.ips || [];
  const wayback = osint.wayback_urls || assets.osint?.wayback_urls || [];
  const passive = osint.passive_sources || assets.osint?.passive_sources || {};
  const findings = posture.findings || [];
  const hostRows = (headers.hosts || [])
    .map(
      (host) =>
        `<div class="match-item"><b>${escapeHtml(host.url || host.subdomain || '')}</b><div class="mono text-faint">missing: ${escapeHtml((host.missing || []).join(', ') || 'none')}</div></div>`
    )
    .join('');
  const findingRows = findings
    .map(
      (finding) =>
        `<div class="match-item"><span class="severity-badge ${severityClass(finding.severity)}">${escapeHtml(String(finding.severity || 'none').toUpperCase())}</span> <b>${escapeHtml(finding.title || finding.id || '')}</b><div class="text-faint">${escapeHtml(finding.detail || '')}</div></div>`
    )
    .join('');
  const tlsRows = (tls.hosts || [])
    .map(
      (entry) =>
        `<div class="match-item">${escapeHtml(entry.subdomain || entry.url || '')} <span class="mono text-faint">${escapeHtml(entry.version || 'TLS')} · ${escapeHtml(String(entry.days_remaining ?? '—'))}d${entry.expiring_soon ? ' · EXPIRING' : ''}${entry.expired ? ' · EXPIRED' : ''}${entry.weak_protocol ? ' · WEAK' : ''}</span></div>`
    )
    .join('');
  const danglingRows = dangling
    .map(
      (entry) =>
        `<div class="match-item"><b>${escapeHtml(entry.subdomain || '')}</b> → <span class="mono">${escapeHtml(entry.cname || '')}</span><div class="text-faint">${escapeHtml(entry.provider || '')} · ${escapeHtml(entry.status || '')}</div></div>`
    )
    .join('');
  const saasRows = saas
    .map(
      (provider) =>
        `<span class="backlink">${escapeHtml(provider.name || provider.id || 'provider')} <span class="text-faint">${escapeHtml(provider.category || '')}</span></span>`
    )
    .join('');
  const ipRows = ips
    .map((ip) => {
      const data = ip.osint || {};
      return `<div class="match-item"><b class="mono">${escapeHtml(ip.address || '')}</b><div class="mono text-faint">AS${escapeHtml(String(data.asn || '—').replace(/^AS/i, ''))} · ${escapeHtml(data.asn_name || data.org || '—')} · ${escapeHtml(data.prefix || '')}</div></div>`;
    })
    .join('');
  const waybackRows = wayback
    .slice(0, 30)
    .map((entry) => {
      const url = typeof entry === 'string' ? entry : entry.url;
      const safeUrl = /^https?:\/\//i.test(String(url || '')) ? url : '';
      return safeUrl
        ? `<div class="match-item"><a class="backlink" href="${escapeHtml(safeUrl)}" target="_blank" rel="noopener noreferrer">${escapeHtml(safeUrl)}</a></div>`
        : `<div class="match-item">${escapeHtml(String(url || ''))}</div>`;
    })
    .join('');
  const sourceRows = Object.entries(passive)
    .map(([source, count]) => `<span class="backlink">${escapeHtml(source)} <b>${escapeHtml(String(count))}</b></span>`)
    .join('');
  const hasPosture = Object.keys(posture).length > 0;
  const postureBlock = hasPosture
    ? [
        `<section class="dossier-section"><div class="dossier-section-title">${icon('shield-alert')} POSTURE FINDINGS</div><div class="match-list">${findingRows || '<div class="match-item">No posture findings recorded.</div>'}</div></section>`,
        `<section class="dossier-section"><div class="dossier-section-title">${icon('file-code-2')} HTTP SECURITY HEADERS</div><div class="match-list">${hostRows || '<div class="match-item">No HTTP services observed.</div>'}</div></section>`,
        `<section class="dossier-section"><div class="dossier-section-title">${icon('mail')} EMAIL / DNS HYGIENE</div>${archiveKv([
          ['SPF', email.spf_present ? 'present' : 'missing'],
          ['DMARC', `${email.dmarc_policy || 'none'} (${email.dmarc_present ? 'present' : 'missing'})`],
          ['CAA', email.caa_present ? 'present' : 'missing'],
          ['security.txt', securityTxt.present ? securityTxt.url : 'missing'],
          ['robots.txt', web.robots_txt?.present ? 'present' : 'missing'],
          ['sitemap.xml', web.sitemap_xml?.present ? 'present' : 'missing']
        ])}</section>`,
        `<section class="dossier-section"><div class="dossier-section-title">${icon('lock-keyhole')} TLS CERTIFICATES</div><div class="match-list">${tlsRows || '<div class="match-item">No TLS services observed.</div>'}</div></section>`,
        `<section class="dossier-section"><div class="dossier-section-title">${icon('triangle-alert')} DANGLING CNAME</div><div class="match-list">${danglingRows || '<div class="match-item">No dangling cloud CNAME candidates.</div>'}</div></section>`
      ].join('')
    : `<section class="dossier-section"><div class="dossier-section-title">${icon('shield-alert')} POSTURE AUDIT</div><div class="match-item">No posture audit stored for this scan. Run a new scan with <code>TWILIGHT_POSTURE_ENABLED=true</code>.</div></section>`;
  return `<div class="view-shell osint-screen">
    <div class="view-heading">
      <div>
        <div class="view-kicker">${icon('archive')} EXTERNAL ATTACK SURFACE / POSTURE</div>
        <h2 class="view-title">OSINT Archive</h2>
        <p class="view-subtitle">${escapeHtml(osint.target || snapshot.currentScan?.target || 'No target')} · registration, SaaS, passive DNS, historical URLs and configuration posture.</p>
      </div>
      <div class="view-actions"><span class="status-pill">${posture.score != null ? `${escapeHtml(String(posture.score))} / 100 POSTURE` : 'NO POSTURE DATA'}</span></div>
    </div>
    <div class="metric-grid osint-metrics">
      <div class="metric-card"><div class="metric-label">POSTURE FINDINGS</div><div class="metric-value">${stats.total || 0}</div></div>
      <div class="metric-card"><div class="metric-label">MISSING HEADERS</div><div class="metric-value">${headers.missing?.length || 0}</div></div>
      <div class="metric-card"><div class="metric-label">TLS EXPIRING</div><div class="metric-value">${tls.expiring_soon?.length || 0}</div></div>
      <div class="metric-card"><div class="metric-label">SAAS / CLOUD</div><div class="metric-value">${saas.length}</div></div>
    </div>
    <div class="dossier-grid">
      <div class="dossier-column">
        ${postureBlock}
      </div>
      <div class="dossier-column">
        <section class="dossier-section"><div class="dossier-section-title">${icon('cloud')} SAAS / CLOUD STACK</div><div class="backlink-list">${saasRows || '<span class="mono text-faint">—</span>'}</div></section>
        <section class="dossier-section"><div class="dossier-section-title">${icon('globe-2')} RDAP / REGISTRATION</div>${archiveKv([
          ['Registrar', rdap.registrar || '—'],
          ['Created', rdap.created || '—'],
          ['Expires', rdap.expires || '—'],
          ['Nameservers', (rdap.nameservers || []).join(', ') || '—'],
          ['Statuses', (rdap.statuses || []).join(', ') || '—']
        ])}</section>
        <section class="dossier-section"><div class="dossier-section-title">${icon('network')} IP / ASN / SHODAN</div><div class="match-list">${ipRows || '<div class="match-item">No IP intelligence stored.</div>'}</div></section>
        <section class="dossier-section"><div class="dossier-section-title">${icon('radar')} PASSIVE SOURCES</div><div class="backlink-list">${sourceRows || '<span class="mono text-faint">—</span>'}</div></section>
        <section class="dossier-section"><div class="dossier-section-title">${icon('history')} HISTORICAL URLS / WAYBACK</div><div class="match-list">${waybackRows || '<div class="match-item">No historical URLs recorded.</div>'}</div></section>
      </div>
    </div>
  </div>`;
}

async function renderPane(pane, tab) {
  const token = ++paneTokens[pane];
  const container = pane === 'primary' ? $('#primary-content') : $('#split-content');
  if (!container) return;
  destroyPane(pane);
  container.innerHTML = paneLoader(`Loading ${tab.title}…`);
  const paneKey = pane;
  try {
    if (tab.type === 'telemetry') {
      container.replaceChildren();
      if (!telemetryDeck) telemetryDeck = $('#telemetry-deck');
      if (telemetryDeck) {
        if (telemetryDeck.parentElement) telemetryDeck.remove();
        container.appendChild(telemetryDeck);
        telemetryController?.update(state.state);
        requestAnimationFrame(() => telemetryController?.update(state.state));
      }
      hydrateIcons(container);
      return;
    }
    if (tab.type === 'graph') {
      const data = await ensureGraph();
      if (token !== paneTokens[paneKey]) return;
      if (!data) {
        container.innerHTML = paneError(state.errors.graph || 'No graph data for this scan.');
        return;
      }
      container.replaceChildren();
      paneControllers[paneKey] = mountGraphView(container, {
        state,
        api,
        onSelect: (kind, key, item, meta) => selectEntity(kind, key, item, meta),
        onOpen: (target) => openTarget(target),
        toast
      });
      hydrateIcons(container);
      return;
    }
    if (tab.type === 'cve') {
      container.replaceChildren();
      paneControllers[paneKey] = new CveExplorer(container, {
        state,
        api,
        onOpenCve: (item) => openCveDossier(item),
        onOpenReport: () => openReport(),
        onOpenGraph: () => activateView('graph')
      });
      return;
    }
    if (tab.type === 'osint') {
      container.innerHTML = paneLoader('Decoding OSINT and posture archive…');
      if (!state.state.osint && state.currentScanId) {
        try {
          const data = await api.getScanOsint(state.currentScanId);
          if (token !== paneTokens[paneKey]) return;
          state.setOsint(data, state.currentScanId);
        } catch (error) {
          if (!isAbortError(error)) state.setError('osint', error.message || String(error));
        }
      }
      container.innerHTML = osintArchiveMarkup(state.state);
      hydrateIcons(container);
      return;
    }
    if (tab.type === 'diff') {
      const data = await ensureDiff();
      if (token !== paneTokens[paneKey]) return;
      if (!data) {
        container.innerHTML = paneError(state.errors.diff || 'No diff data for this scan.');
        return;
      }
      container.innerHTML = diffViewMarkup(state.state);
      hydrateIcons(container);
      return;
    }
    if (tab.type === 'ai') {
      const data = await ensureAi();
      if (token !== paneTokens[paneKey]) return;
      if (!data) {
        container.innerHTML = paneError(state.errors.ai || 'AI Oracle data unavailable.');
        return;
      }
      await ensureForecast();
      if (token !== paneTokens[paneKey]) return;
      container.innerHTML = aiViewMarkup(state.state);
      hydrateIcons(container);
      return;
    }
    if (tab.type === 'cve-detail') {
      const item = resolveCvePayload(tab.payload);
      if (item) state.select('cve', item.cve_id, item, { source: 'cve' });
      const selection = item
        ? { kind: 'cve', key: item.cve_id, item }
        : state.selection;
      const model = buildVaultModel(
        state.state.assets,
        state.state.vulnerabilities?.items || [],
        state.currentScan
      );
      renderEntityDossier(container, state.state, selection, model);
      return;
    }
    if (tab.type === 'asset') {
      const entity = resolveAssetPayload(tab.payload);
      if (entity) state.select(entity.kind, entity.key, entity.item, { source: 'asset' });
      const selection = entity
        ? { kind: entity.kind, key: entity.key, item: entity.item }
        : state.selection;
      const model = buildVaultModel(
        state.state.assets,
        state.state.vulnerabilities?.items || [],
        state.currentScan
      );
      renderEntityDossier(container, state.state, selection, model);
      return;
    }
    if (tab.type === 'report') {
      const markdown = await loadReport(state.currentScanId);
      if (token !== paneTokens[paneKey]) return;
      container.innerHTML = reportViewMarkup(markdown, state.state);
      hydrateIcons(container);
      return;
    }
    container.innerHTML = paneError(`Unsupported view: ${tab.type}`);
  } catch (error) {
    if (token !== paneTokens[paneKey]) return;
    container.innerHTML = paneError(error.message || String(error));
  }
}

function resolveCvePayload(payload) {
  if (!payload) return null;
  if (payload.cve_id) return payload;
  const id = payload.cve || payload.key;
  return (
    (state.vulnerabilities?.items || []).find((item) => item.cve_id === id) ||
    (state.catalog?.items || []).find((item) => item.cve_id === id) ||
    null
  );
}

function resolveAssetPayload(payload) {
  if (!payload) return null;
  if (payload.kind && payload.key) {
    const model = buildVaultModel(
      state.state.assets,
      state.state.vulnerabilities?.items || [],
      state.currentScan
    );
    const resolved = resolveEntity(
      state.state,
      { kind: payload.kind, key: payload.key },
      model
    );
    if (resolved) return resolved;
  }
  if (payload.node) return payload.node;
  return null;
}

function openTarget(target) {
  if (!target) return;
  if (target.type === 'cve-detail') {
    const item = resolveCvePayload(target.cve || target.item || target);
    if (item) openCveDossier(item);
    return;
  }
  if (target.type === 'asset') {
    const node = target.node;
    if (node) openAssetDossier(node.kind, node.key, node.data || node.item);
  }
}

function selectEntity(kind, key, item, meta = {}) {
  state.select(kind, key, item, meta);
  state.setInspectorTab('properties');
}

function openCveDossier(item) {
  if (!item) return;
  const resolved = resolveCvePayload(item) || item;
  state.select('cve', resolved.cve_id, resolved, { source: 'cve' });
  openAuxTab('cve-detail', resolved.cve_id, resolved.cve_id, resolved);
}

function openAssetDossier(kind, key, item) {
  const model = buildVaultModel(
    state.state.assets,
    state.state.vulnerabilities?.items || [],
    state.currentScan
  );
  const entity = resolveEntity(state.state, { kind, key, item }, model);
  if (!entity) return;
  state.select(entity.kind, entity.key, entity.item, { source: 'asset' });
  openAuxTab(
    'asset',
    `${entity.kind}:${entity.key}`,
    `ASSET · ${entity.item?.label || entity.key}`,
    {
      kind: entity.kind,
      key: entity.key,
      item: entity.item,
      label: entity.item?.label || entity.key
    }
  );
}

function openReport() {
  if (!state.currentScanId) {
    toast('Select a scan before opening a report', 'warning');
    return;
  }
  openAuxTab('report', state.currentScanId, `REPORT · ${state.currentTarget}`, {
    target: state.currentTarget
  });
}

function toggleSplit() {
  if (state.splitTab) {
    state.closeSplit();
    return;
  }
  let target = state.activeTab?.id;
  if (state.activeTab?.type === 'telemetry') target = 'graph';
  if (!state.state.tabs.some((tab) => tab.id === target)) return;
  state.openSplitTab(target);
}

/* ── Diff / AI / report views ───────────────────────────────────────────── */

function diffViewMarkup(snapshot) {
  const diff = snapshot.diff;
  if (!diff) return paneError('No diff loaded.');
  const summary = diff.summary || {};
  const categories = [
    ['SUBDOMAINS', 'subdomains', 'server'],
    ['IP ADDRESSES', 'ips', 'network'],
    ['PORTS', 'ports', 'plug'],
    ['TECHNOLOGIES', 'technologies', 'cpu'],
    ['CVEs', 'cves', 'shield-alert']
  ];
  const timeline = snapshot.scans
    .filter((scan) => scan.target === snapshot.currentScan?.target)
    .sort((left, right) => String(right.created_at).localeCompare(String(left.created_at)))
    .slice(0, 8);
  const cards = [
    ['TOTAL CHANGES', summary.total_changes ?? 0],
    ['ADDED CVE', summary.added_cves ?? 0],
    ['REMOVED CVE', summary.removed_cves ?? 0],
    ['ADDED HOSTS', summary.added_subdomains ?? 0],
    ['REMOVED HOSTS', summary.removed_subdomains ?? 0],
    ['ADDED PORTS', summary.added_ports ?? 0]
  ];
  return `<div class="view-shell diff-screen">
    <div class="view-heading">
      <div>
        <div class="view-kicker">${icon('git-compare')} DIFFERENTIAL ANALYSIS</div>
        <h2 class="view-title">Scan diff</h2>
        <p class="view-subtitle">Compared with ${diff.previous_scan_id ? `scan #${escapeHtml(shortId(diff.previous_scan_id))}` : 'an empty baseline'}. Added and removed facts are grouped by asset class.</p>
      </div>
      <div class="view-actions">
        <button class="btn btn-ghost" type="button" data-open-report>${icon('file-text')} REPORT</button>
        ${diff.previous_scan_id ? `<button class="btn btn-ghost" type="button" data-select-scan="${escapeHtml(diff.previous_scan_id)}">${icon('history')} PREVIOUS SCAN</button>` : ''}
      </div>
    </div>
    <div class="diff-summary">${cards.map(([label, value]) => `<div class="metric-card"><div class="metric-label">${label}</div><div class="metric-value">${value}</div></div>`).join('')}</div>
    ${diff.has_changes === false ? '<div class="empty-state"><h3>NO CHANGES</h3><p>This scan matches the previous baseline for all tracked asset classes.</p></div>' : ''}
    <div class="diff-columns">
      ${categories.map(([label, key, iconName]) => {
        const added = diff.added?.[key] || [];
        const removed = diff.removed?.[key] || [];
        return `<section class="diff-panel">
          <div class="diff-panel-head"><span>${icon(iconName)} ${label}</span><span class="mono">+${added.length} / −${removed.length}</span></div>
          <div class="diff-list">
            ${added.map((value) => `<div class="diff-item is-added">+ ${escapeHtml(value)}</div>`).join('')}
            ${removed.map((value) => `<div class="diff-item is-removed">− ${escapeHtml(value)}</div>`).join('')}
            ${!added.length && !removed.length ? '<div class="diff-empty">No changes.</div>' : ''}
          </div>
        </section>`;
      }).join('')}
    </div>
    <section class="panel">
      <div class="panel-head"><h3 class="panel-title">${icon('history')} SCAN TIMELINE</h3><span class="mono text-faint">${timeline.length} RUNS</span></div>
      <div class="timeline-list">${timeline.map((scan, index) => `<button class="timeline-entry ${scan.id === snapshot.currentScanId ? 'is-current' : ''}" type="button" data-select-scan="${escapeHtml(scan.id)}"><span class="timeline-dot"></span><span class="timeline-copy"><b>${escapeHtml(scan.target)} · ${escapeHtml(String(scan.status).toUpperCase())}</b><span>#${escapeHtml(shortId(scan.id))} · ${escapeHtml(formatDate(scan.created_at))} · ${escapeHtml(String(scan.stats?.vulnerabilities ?? 0))} CVE</span></span><span class="mono text-faint">${index === 0 ? 'LATEST' : ''}</span></button>`).join('') || '<div class="diff-empty">No scans for this target.</div>'}</div>
    </section>
  </div>`;
}

function forecastSummaryMarkup(snapshot) {
  const payload = snapshot.forecast || {};
  const record = payload.forecast || null;
  const loading = Boolean(snapshot.loading?.forecast);
  const dependencies = payload.dependencies || record?.dependencies || {};
  const overall = record?.overall_forecast || {};
  const paths = record?.attack_paths || [];
  const chokePoints =
    record?.choke_points_analysis ||
    dependencies.choke_points ||
    [];
  const runButton = `<button class="btn btn-accent" type="button" data-run-forecast="${escapeHtml(snapshot.currentScanId || '')}" ${loading || snapshot.currentScan?.status !== 'completed' ? 'disabled' : ''}>${icon(loading ? 'loader-circle' : 'brain-circuit')} ${loading ? t('FORECAST RUNNING') : t('BUILD AI FORECAST')}</button>`;
  if (!record) {
    return `<section class="forecast-summary is-empty">
      <div class="forecast-summary-head">
        <div><div class="view-kicker">${icon('git-fork')} ${t('AI RISK FORECAST')}</div><p class="forecast-lead">${t('Build a correlated dependency map and an AI forecast of cascading attack paths.')}</p></div>
        ${runButton}
      </div>
      <div class="forecast-empty">${t('No AI forecast yet. The correlator will link shared IP, ASN, TLS SAN, CNAME and SaaS dependencies first.')}</div>
    </section>`;
  }
  const threat = String(overall.threat_level || 'moderate_stable');
  const trend30 = overall.trend_30d || {};
  const trend90 = overall.trend_90d || {};
  const chokeMarkup = chokePoints.length
    ? chokePoints
        .slice(0, 5)
        .map(
          (point) => `<div class="forecast-choke"><div><b>${escapeHtml(point.label || point.node_id)}</b><div class="mono text-faint">${escapeHtml(point.cascade_impact || '')}</div></div><span class="forecast-score">${formatNumber(point.risk_score, 1)}</span></div>`
        )
        .join('')
    : `<div class="match-item">${t('No choke points identified')}</div>`;
  const pathMarkup = paths
    .slice(0, 6)
    .map(
      (path) => `<button class="forecast-path" type="button" data-forecast-path="${escapeHtml(path.id)}"><span class="forecast-path-bar"><b>${escapeHtml(path.title || path.id)}</b><span>${formatNumber(path.probability, 0)}% · ${formatNumber(path.impact_score, 1)}/10</span></span><span class="forecast-path-nodes">${(path.node_ids || []).map((node) => escapeHtml(node)).join(' → ')}</span><span class="forecast-path-factors">${escapeHtml((path.dependency_factors || []).slice(0, 3).join(' · '))}</span><span class="forecast-path-action">${icon('crosshair')} ${t('SHOW ON GRAPH')}</span></button>`
    )
    .join('');
  return `<section class="forecast-summary">
    <div class="forecast-summary-head">
      <div>
        <div class="view-kicker">${icon('git-fork')} ${t('AI RISK FORECAST')} · ${escapeHtml(record.model || 'deterministic')}</div>
        <div class="forecast-threat is-${escapeHtml(threat)}">${escapeHtml(threat.replaceAll('_', ' ').toUpperCase())}</div>
        <p class="forecast-lead">${escapeHtml(overall.summary || '')}</p>
      </div>
      <div class="view-actions">${runButton}</div>
    </div>
    <div class="forecast-trend-grid">
      <div class="forecast-trend-card"><span>${t('30-DAY TREND')}</span><b>${escapeHtml(String(trend30.direction || 'stable').toUpperCase())}</b><em>${formatNumber(trend30.probability, 0)}%</em><p>${escapeHtml(trend30.summary || '')}</p></div>
      <div class="forecast-trend-card"><span>${t('90-DAY TREND')}</span><b>${escapeHtml(String(trend90.direction || 'stable').toUpperCase())}</b><em>${formatNumber(trend90.probability, 0)}%</em><p>${escapeHtml(trend90.summary || '')}</p></div>
      <div class="forecast-trend-card"><span>${t('DEPENDENCIES')}</span><b>${formatNumber(dependencies.summary?.correlated_edges, 0)}</b><p>${escapeHtml(Object.entries(dependencies.summary?.edge_types || {}).map(([key, value]) => `${key} ${value}`).join(' · '))}</p></div>
      <div class="forecast-trend-card"><span>${t('AI PATHS')}</span><b>${paths.length}</b><p>${t('Correlated cascade scenarios')}</p></div>
    </div>
    <div class="forecast-grid">
      <div class="forecast-panel"><div class="dossier-section-title">${icon('route')} ${t('ATTACK PATHS')}</div><div class="forecast-path-list">${pathMarkup || `<div class="match-item">${t('No attack paths generated')}</div>`}</div></div>
      <div class="forecast-panel"><div class="dossier-section-title">${icon('git-fork')} ${t('CHOKE POINTS')}</div><div class="forecast-choke-list">${chokeMarkup}</div></div>
    </div>
  </section>`;
}

function aiViewMarkup(snapshot) {
  const ai = snapshot.ai || { status: 'never', report: null };
  const status = ai.status || ai.report?.status || 'never';
  const report = ai.report;
  const forecastBlock = forecastSummaryMarkup(snapshot);
  if (status === 'running') {
    return `<div class="view-shell ai-screen">${forecastBlock}<div class="view-loader"><span class="spinner"></span><span>AI ORACLE IS ANALYZING VERIFIED FACTS…</span></div></div>`;
  }
  if (!report || status === 'never') {
    return `<div class="view-shell ai-screen">
      ${forecastBlock}
      <div class="ai-hero">
        <div><div class="view-kicker">${icon('sparkles')} GROUNDED AI TRIAGE</div><h2>No AI report yet</h2><p>The Oracle receives only confirmed database facts: observed CPE/version, NVD match ranges, CVSS, CISA KEV and FIRST EPSS. It cannot invent CVE IDs or affected products.</p></div>
        <button class="btn btn-accent" type="button" data-run-ai="${escapeHtml(snapshot.currentScanId || '')}">${icon('sparkles')} RUN TRIAGE</button>
      </div>
    </div>`;
  }
  const triage = report.triage || [];
  const applicable = triage.filter((entry) => entry.applicable === true).length;
  const falsePositive = triage.filter((entry) => ['not_applicable', 'false_positive'].includes(entry.verdict)).length;
  const remediation = String(report.remediation_plan || '').split(/\n+/).filter(Boolean);
  const failed = status === 'failed' || report.status === 'failed';
  return `<div class="view-shell ai-screen">
    <div class="view-heading ai-hero">
      <div>
        <div class="view-kicker">${icon('sparkles')} AI ORACLE · ${escapeHtml(snapshot.currentScan?.target || snapshot.currentTarget || '')}</div>
        <h2 class="view-title">${failed ? 'AI triage failed' : 'Executive intelligence'}</h2>
        <p class="view-subtitle">${escapeHtml(report.model || 'model unavailable')} · ${escapeHtml(report.language || '')} · ${escapeHtml(formatDate(report.completed_at || report.created_at))}</p>
      </div>
      <div class="view-actions">
        ${!failed ? `<button class="btn btn-ghost" type="button" data-download-report>${icon('download')} MARKDOWN</button><button class="btn btn-ghost" type="button" data-download-report-json>${icon('braces')} JSON</button><button class="btn btn-ghost" type="button" data-download-report-html>${icon('file-code-2')} HTML</button>` : ''}
        <button class="btn btn-accent" type="button" data-run-ai="${escapeHtml(snapshot.currentScanId || '')}" ${snapshot.currentScan?.status !== 'completed' ? 'disabled' : ''}>${icon('refresh-cw')} RE-RUN</button>
      </div>
    </div>
    ${forecastBlock}
    ${failed ? `<div class="dossier-section" style="border-color:rgba(233,30,99,.4)"><div class="dossier-section-title text-critical">${icon('circle-alert')} ERROR</div><p class="dossier-description">${escapeHtml(report.error || 'LLM endpoint unavailable.')}</p></div>` : `
    <div class="ai-metrics">
      <div class="ai-metric"><div class="ai-metric-label">ASSESSED</div><div class="ai-metric-value">${triage.length}</div></div>
      <div class="ai-metric"><div class="ai-metric-label">APPLICABLE</div><div class="ai-metric-value text-critical">${applicable}</div></div>
      <div class="ai-metric"><div class="ai-metric-label">FALSE POSITIVES</div><div class="ai-metric-value text-success">${falsePositive}</div></div>
      <div class="ai-metric"><div class="ai-metric-label">MODEL</div><div class="ai-metric-value" style="font-size:10px">${escapeHtml(report.model || '—')}</div></div>
    </div>
    <div class="dossier-grid">
      <div class="dossier-column">
        <section class="ai-summary-panel"><div class="dossier-section-title">${icon('file-text')} EXECUTIVE SUMMARY</div><p class="ai-summary-copy">${escapeHtml(report.executive_summary || '—')}</p></section>
        <section class="dossier-section"><div class="dossier-section-head"><div class="dossier-section-title">${icon('list-checks')} APPLICABILITY TRIAGE</div><span class="badge badge-ai">${triage.length}</span></div>
          ${triage.length ? `<div class="triage-list">${triage.map((entry) => `<div class="triage-card"><div class="triage-head"><span class="triage-cve">${escapeHtml(entry.cve_id)}</span><span class="verdict-badge ${verdictClass(entry.verdict)}">${escapeHtml(String(entry.verdict || 'review').toUpperCase().replaceAll('_', ' '))}</span><span class="triage-confidence">confidence ${formatNumber(entry.confidence, 2)} · ${entry.applicable === true ? 'applicable' : entry.applicable === false ? 'not applicable' : 'unknown'}</span></div><div class="triage-body">${escapeHtml(entry.reasoning || '')}</div>${entry.recommendation ? `<div class="triage-recommendation">${escapeHtml(entry.recommendation)}</div>` : ''}</div>`).join('')}</div>` : '<div class="match-item">No triage verdicts returned.</div>'}
        </section>
      </div>
      <div class="dossier-column">
        <section class="dossier-section"><div class="dossier-section-title">${icon('wrench')} REMEDIATION PLAN</div><div class="remediation-list">${remediation.length ? remediation.map((step) => `<div class="remediation-step"><p>${escapeHtml(step.replace(/^\d+[.)]\s*/, ''))}</p></div>`).join('') : '<div class="match-item">No remediation plan.</div>'}</div></section>
      </div>
    </div>`}
  </div>`;
}

function verdictClass(verdict) {
  if (verdict === 'confirmed' || verdict === 'applicable') return 'is-confirmed';
  if (verdict === 'not_applicable' || verdict === 'false_positive') return 'is-false-positive';
  if (verdict === 'likely') return 'is-likely';
  return 'is-review';
}

async function fetchReportInto(container, scanId) {
  container.innerHTML = paneLoader('Loading Markdown report…');
  const markdown = await loadReport(scanId);
  if (!markdown) {
    container.innerHTML = paneError(state.errors.report || 'Report unavailable.');
    return;
  }
  container.innerHTML = reportViewMarkup(markdown, state.state);
  hydrateIcons(container);
}

function reportViewMarkup(markdown, snapshot) {
  const rendered = renderMarkdown(String(markdown || ''));
  return `<div class="view-shell markdown-screen">
    <div class="markdown-toolbar">
      <div class="view-kicker">${icon('file-text')} MARKDOWN REPORT · ${escapeHtml(snapshot.currentScan?.target || snapshot.currentTarget || '')}</div>
      <div class="view-actions"><button class="btn btn-ghost btn-sm" type="button" data-copy-report>${icon('copy')} COPY</button><button class="btn btn-accent btn-sm" type="button" data-download-report>${icon('download')} DOWNLOAD</button></div>
    </div>
    <article class="markdown-body">${rendered}</article>
  </div>`;
}

function sanitizeHtml(html) {
  const template = document.createElement('template');
  template.innerHTML = html;
  const allowed = new Set([
    'A', 'P', 'BR', 'STRONG', 'EM', 'B', 'I', 'U', 'S', 'DEL', 'CODE', 'PRE', 'BLOCKQUOTE',
    'UL', 'OL', 'LI', 'H1', 'H2', 'H3', 'H4', 'H5', 'H6', 'HR', 'TABLE', 'THEAD', 'TBODY',
    'TR', 'TH', 'TD', 'SPAN', 'DIV', 'IMG', 'SUP', 'SUB'
  ]);
  const dangerous = new Set(['SCRIPT', 'STYLE', 'IFRAME', 'OBJECT', 'EMBED', 'FORM', 'INPUT', 'BUTTON', 'LINK', 'META']);
  const walk = (node) => {
    for (const child of Array.from(node.children || [])) {
      if (dangerous.has(child.tagName)) {
        child.remove();
        continue;
      }
      if (!allowed.has(child.tagName)) {
        walk(child);
        child.replaceWith(...Array.from(child.childNodes));
        continue;
      }
      for (const attribute of Array.from(child.attributes)) {
        const name = attribute.name.toLowerCase();
        if (name.startsWith('on') || name === 'style' || name === 'id') {
          child.removeAttribute(attribute.name);
          continue;
        }
        if ((name === 'href' || name === 'src') && !/^(https?:|mailto:|#|data:image\/)/i.test(attribute.value)) {
          child.removeAttribute(attribute.name);
        }
      }
      if (child.tagName === 'A') {
        child.setAttribute('target', '_blank');
        child.setAttribute('rel', 'noreferrer noopener');
      }
      walk(child);
    }
  };
  walk(template.content);
  return template.innerHTML;
}

function renderMarkdown(markdown) {
  if (!window.marked?.parse) return `<pre>${escapeHtml(markdown)}</pre>`;
  return sanitizeHtml(window.marked.parse(markdown, { gfm: true, breaks: false }));
}

/* ── CVE Global view ────────────────────────────────────────────────────── */

class CveExplorer {
  constructor(container, { state, api: client, onOpenCve, onOpenReport, onOpenGraph }) {
    this.container = container;
    this.state = state;
    this.api = client;
    this.onOpenCve = onOpenCve;
    this.onOpenReport = onOpenReport;
    this.onOpenGraph = onOpenGraph;
    this.controller = new AbortController();
    this.token = 0;
    this.layout = 'table';
    this.mode = this.state.state.cveFilters.mode === 'live' ? 'live' : 'local';
    this.view = this.state.state.cveFilters.view || 'catalog';
    this.data = null;
    this.watchlists = [];
    this.sbom = null;
    this.sbomLoading = false;
    this.loading = false;
    this.error = null;
    this.scatterPoints = [];
    this.search = debounce((value) => {
      this.state.setCveFilter('query', value);
      this.load();
    }, 260);
    this.renderShell();
    this.bind();
    this.load();
  }

  params() {
    return {
      ...this.state.cveApiFilters(),
      page: 1,
      page_size: 500
    };
  }

  renderShell() {
    this.container.innerHTML = `<div class="view-shell cve-screen">
      <div class="view-heading">
        <div>
          <div class="view-kicker">${icon('shield-alert')} ${t('VULNERABILITY INTELLIGENCE')}</div>
          <h2 class="view-title">CVE Global Explorer</h2>
          <p class="view-subtitle">${t(
            'Confirmed CPE matches enriched with NVD, CISA KEV and FIRST EPSS. TRI is calculated from verified CVSS, EPSS and KEV facts.'
          )}</p>
        </div>
        <div class="view-actions">
          <button class="btn btn-ghost" type="button" data-cve-vex-open>${icon('file-check-2')} ${t('IMPORT VEX')}</button>
          <input type="file" class="is-hidden" data-cve-vex-file accept=".json,application/json" />
          <button class="btn btn-ghost" type="button" data-cve-sbom-open>${icon('package-search')} ${t('SCAN SBOM / LOCKFILE')}</button>
          <input type="file" class="is-hidden" data-cve-sbom-file accept=".txt,.json,.lock,.mod,requirements*.txt,package-lock.json,Cargo.lock,go.mod" />
          <button class="btn btn-ghost" type="button" data-cve-report>${icon('file-text')} ${t('REPORT')}</button>
          <button class="btn btn-ghost" type="button" data-cve-graph>${icon('share-2')} ${t('GRAPH')}</button>
        </div>
      </div>
      <div class="cve-toolbar">
        <input class="text-control cve-search" type="search" placeholder="${t('CVE / PRODUCT / VECTOR / CPE…')}" data-cve-search aria-label="${t('Search CVE')}" />
        <div class="filter-group"><span class="filter-label">${t('SEVERITY')}</span>
          <button class="filter-pill is-critical" type="button" data-cve-severity="critical">${t('CRITICAL')}</button>
          <button class="filter-pill is-high" type="button" data-cve-severity="high">${t('HIGH')}</button>
          <button class="filter-pill is-medium" type="button" data-cve-severity="medium">${t('MEDIUM')}</button>
          <button class="filter-pill is-low" type="button" data-cve-severity="low">${t('LOW')}</button>
        </div>
        <div class="segmented cve-mode-switch" role="group" aria-label="${t('CVE search mode')}">
          <button class="segmented-item is-active" type="button" data-cve-mode="local">${t('LOCAL DB')}</button>
          <button class="segmented-item" type="button" data-cve-mode="live">${t('LIVE GLOBAL')}</button>
        </div>
        <button class="filter-pill" type="button" data-cve-scope="scan">${t('SCAN MODE')}</button>
        <button class="filter-pill" type="button" data-cve-scope="all">${t('CATALOG MODE')}</button>
        <button class="micro-button" type="button" data-cve-reset>${t('RESET')}</button>
      </div>
      <div class="cve-toolbar cve-view-toolbar">
        <div class="segmented cve-view-switch" role="group" aria-label="CVE feed">
          <button class="segmented-item" type="button" data-cve-view="catalog">${t('CATALOG MODE')}</button>
          <button class="segmented-item" type="button" data-cve-view="fresh24">${t('FRESH CVES · 24H')}</button>
          <button class="segmented-item" type="button" data-cve-view="fresh7">${t('FRESH CVES · 7D')}</button>
          <button class="segmented-item" type="button" data-cve-view="watchlist">${t('WATCHLISTS')}</button>
          <button class="segmented-item" type="button" data-cve-view="patch">${t('PATCH / KB')}</button>
        </div>
        <label class="checkline"><input type="checkbox" data-cve-signal="watchlistOnly" /> ${t('WATCHLIST ONLY')}</label>
        <button class="micro-button" type="button" data-cve-watchlist-add>${icon('plus')} ${t('ADD WATCHLIST')}</button>
      </div>
      <div class="cve-filter-row">
        <label class="checkline"><input type="checkbox" data-cve-signal="kev" /> CISA KEV</label>
        <label class="checkline"><input type="checkbox" data-cve-signal="epss" /> EPSS &gt; 10%</label>
        <label class="checkline"><input type="checkbox" data-cve-signal="epssSpike" /> ${t('EPSS SPIKE')}</label>
        <label class="checkline"><input type="checkbox" data-cve-signal="scoreConflict" /> ${t('SCORE CONFLICT')}</label>
        <label class="checkline"><input type="checkbox" data-cve-signal="aiConfirmed" /> ${t('AI CONFIRMED')}</label>
        <label class="checkline"><input type="checkbox" data-cve-signal="includeUnversioned" /> ${t('SHOW UNCONFIRMED')}</label>
        <label class="range-control">${t('MIN TRI')} <input type="range" min="0" max="10" step="0.5" data-cve-tri /> <b data-cve-tri-value>0.0</b></label>
        <select class="select-control" style="width:130px;height:23px;font-size:7px" data-cve-sort aria-label="${t('SORT')}">
          <option value="tri">TRI ↓</option>
          <option value="kev">${t('KEV FIRST')}</option>
          <option value="cvss">CVSS ↓</option>
          <option value="epss">EPSS ↓</option>
          <option value="cve">${t('CVE ID')}</option>
        </select>
        <select class="select-control" style="width:92px;height:23px;font-size:7px" data-cve-page-size aria-label="Page size">
          <option value="25">25 / ${t('PAGE')}</option>
          <option value="50">50 / ${t('PAGE')}</option>
          <option value="100">100 / ${t('PAGE')}</option>
        </select>
        <div class="segmented" style="width:190px"><button class="segmented-item is-active" type="button" data-cve-layout="table">${t('TABLE')}</button><button class="segmented-item" type="button" data-cve-layout="cards">${t('CARDS')}</button><button class="segmented-item" type="button" data-cve-layout="scatter">${t('SCATTER')}</button></div>
      </div>
      <div class="cve-watchlist-panel is-hidden" data-cve-watchlist-panel></div>
      <div class="cve-summary" data-cve-summary><span>${t('Loading catalogue…')}</span></div>
      <div class="cve-remediation is-hidden" data-cve-remediation></div>
      <div class="sbom-panel is-hidden" data-sbom-panel></div>
      <div class="cve-table-wrap" data-cve-body>${paneLoader(t('Querying confirmed CVE matches…'))}</div>
      <div class="pagination" data-cve-pagination></div>
    </div>`;
    hydrateIcons(this.container);
    this.syncControls();
  }

  bind() {
    const signal = this.controller.signal;
    this.container.addEventListener(
      'input',
      (event) => {
        const search = event.target.closest('[data-cve-search]');
        if (search) {
          this.search(search.value);
          return;
        }
        const range = event.target.closest('[data-cve-tri]');
        if (range) {
          this.state.setCveFilter('minTri', Number(range.value));
          const label = $('[data-cve-tri-value]', this.container);
          if (label) label.textContent = formatNumber(Number(range.value), 1);
          window.clearTimeout(this.rangeTimer);
          this.rangeTimer = window.setTimeout(() => this.load(), 260);
        }
      },
      { signal }
    );
    this.container.addEventListener(
      'click',
      (event) => {
        const severity = event.target.closest('[data-cve-severity]');
        if (severity) {
          this.state.toggleCveSeverity(severity.dataset.cveSeverity);
          this.syncControls();
          this.load();
          return;
        }
        const mode = event.target.closest('[data-cve-mode]');
        if (mode) {
          this.mode = mode.dataset.cveMode === 'live' ? 'live' : 'local';
          this.state.setCveFilter('mode', this.mode);
          if (this.mode === 'live') {
            this.view = 'catalog';
            this.state.setCveFilter('view', 'catalog');
          }
          this.syncControls();
          this.load();
          return;
        }
        const view = event.target.closest('[data-cve-view]');
        if (view) {
          this.mode = 'local';
          this.state.setCveFilter('mode', 'local');
          this.view = view.dataset.cveView;
          this.state.setCveFilter('view', this.view);
          if (this.view.startsWith('fresh') || this.view === 'watchlist') {
            this.state.setCveFilter('query', '');
            const search = $('[data-cve-search]', this.container);
            if (search) search.value = '';
          }
          this.syncControls();
          this.load();
          return;
        }
        if (event.target.closest('[data-cve-watchlist-add]')) {
          this.addWatchlist();
          return;
        }
        const watchlistDelete = event.target.closest('[data-watchlist-delete]');
        if (watchlistDelete) {
          this.deleteWatchlist(Number(watchlistDelete.dataset.watchlistDelete));
          return;
        }
        if (event.target.closest('[data-watchlist-save]')) {
          this.saveWatchlist();
          return;
        }
        if (event.target.closest('[data-cve-vex-open]')) {
          $('[data-cve-vex-file]', this.container)?.click();
          return;
        }
        const scatter = event.target.closest('[data-cve-scatter]');
        if (scatter) {
          this.handleScatterClick(scatter, event);
          return;
        }
        const scope = event.target.closest('[data-cve-scope]');
        if (scope) {
          if (this.mode === 'live') return;
          this.state.setCveFilter('scope', scope.dataset.cveScope);
          this.syncControls();
          this.load();
          return;
        }
        const layout = event.target.closest('[data-cve-layout]');
        if (layout) {
          this.layout = layout.dataset.cveLayout;
          this.syncControls();
          this.renderResults();
          return;
        }
        const reset = event.target.closest('[data-cve-reset]');
        if (reset) {
          this.mode = 'local';
          this.view = 'catalog';
          this.state.resetCveFilters();
          const search = $('[data-cve-search]', this.container);
          if (search) search.value = '';
          this.syncControls();
          this.load();
          return;
        }
        const sbomOpen = event.target.closest('[data-cve-sbom-open]');
        if (sbomOpen) {
          $('[data-cve-sbom-file]', this.container)?.click();
          return;
        }
        if (event.target.closest('[data-sbom-close]')) {
          this.sbom = null;
          this.renderSbom();
          return;
        }
        const report = event.target.closest('[data-cve-report]');
        if (report) {
          this.onOpenReport?.();
          return;
        }
        const graph = event.target.closest('[data-cve-graph]');
        if (graph) {
          this.onOpenGraph?.();
          return;
        }
        const open = event.target.closest('[data-cve-open]');
        if (open) {
          event.preventDefault();
          const item = this.items().find((entry) => entry.cve_id === open.dataset.cveOpen);
          if (item) this.onOpenCve?.(item);
          return;
        }
        const row = event.target.closest('[data-cve-id]');
        if (row) {
          const item = this.items().find((entry) => entry.cve_id === row.dataset.cveId);
          if (item) this.onOpenCve?.(item);
          return;
        }
        const page = event.target.closest('[data-cve-page]');
        if (page) {
          this.state.setCveFilter('page', Number(page.dataset.cvePage));
          this.renderResults();
        }
      },
      { signal }
    );
    this.container.addEventListener(
      'change',
      (event) => {
        const sbomFile = event.target.closest('[data-cve-sbom-file]');
        if (sbomFile?.files?.length) {
          const file = sbomFile.files[0];
          sbomFile.value = '';
          this.scanSbom(file);
          return;
        }
        const vexFile = event.target.closest('[data-cve-vex-file]');
        if (vexFile?.files?.length) {
          const file = vexFile.files[0];
          vexFile.value = '';
          this.importVex(file);
          return;
        }
        const pageSize = event.target.closest('[data-cve-page-size]');
        if (pageSize) {
          this.state.setCveFilter('pageSize', Number(pageSize.value));
          this.renderResults();
          return;
        }
        const signalInput = event.target.closest('[data-cve-signal]');
        if (signalInput) {
          const key = signalInput.dataset.cveSignal;
          this.state.setCveFilter(key, signalInput.checked);
          if (key === 'includeUnversioned' || key === 'watchlistOnly') this.load();
          else this.renderResults();
          return;
        }
        const sort = event.target.closest('[data-cve-sort]');
        if (sort) {
          this.state.setCveFilter('sort', sort.value);
          this.renderResults();
        }
      },
      { signal }
    );
  }

  syncControls() {
    const filters = this.state.state.cveFilters;
    const search = $('[data-cve-search]', this.container);
    if (search && search.value !== filters.query) search.value = filters.query || '';
    for (const button of $$('[data-cve-severity]', this.container)) {
      button.classList.toggle('is-active', filters.severities.includes(button.dataset.cveSeverity));
    }
    for (const button of $$('[data-cve-mode]', this.container)) {
      button.classList.toggle('is-active', button.dataset.cveMode === this.mode);
    }
    for (const button of $$('[data-cve-view]', this.container)) {
      button.classList.toggle('is-active', button.dataset.cveView === this.view);
      button.classList.toggle('is-disabled', this.mode === 'live' && button.dataset.cveView !== 'catalog');
    }
    for (const button of $$('[data-cve-scope]', this.container)) {
      button.classList.toggle('is-active', button.dataset.cveScope === filters.scope);
      button.classList.toggle('is-disabled', this.mode === 'live');
      button.disabled = this.mode === 'live';
    }
    for (const input of $$('[data-cve-signal]', this.container)) {
      input.checked = Boolean(filters[input.dataset.cveSignal]);
    }
    const tri = $('[data-cve-tri]', this.container);
    if (tri) tri.value = String(filters.minTri);
    const triValue = $('[data-cve-tri-value]', this.container);
    if (triValue) triValue.textContent = formatNumber(filters.minTri, 1);
    const sort = $('[data-cve-sort]', this.container);
    if (sort) sort.value = filters.sort;
    const pageSize = $('[data-cve-page-size]', this.container);
    if (pageSize) pageSize.value = String(filters.pageSize);
    for (const button of $$('[data-cve-layout]', this.container)) {
      button.classList.toggle('is-active', button.dataset.cveLayout === this.layout);
    }
    this.renderWatchlistPanel();
  }

  normalizeItems(items = []) {
    return items.map((item) => {
      const id = String(
        item.cve_id || item.ghsa_id || item.id || 'UNKNOWN'
      ).toUpperCase();
      const cvss = item.cvss_score == null ? null : Number(item.cvss_score);
      const tri = item.tri == null ? cvss : Number(item.tri);
      return {
        ...item,
        id,
        cve_id: id,
        description: item.description || item.summary || '',
        severity: String(item.severity || item.cvss_severity || 'none').toLowerCase(),
        cvss_score: cvss,
        epss: item.epss == null ? null : Number(item.epss),
        epss_delta: item.epss_delta == null ? null : Number(item.epss_delta),
        epss_spike: Boolean(item.epss_spike),
        tri: Number(tri || 0),
        kev: Boolean(item.kev),
        vex_status: String(item.vex_status || '').toLowerCase(),
        match_confidence: String(item.match_confidence || 'confirmed').toLowerCase(),
        sources: item.sources || [item.source || 'LIVE'],
        score_conflict: item.score_conflict || {},
        exploit_refs: item.exploit_refs || [],
        mitre_attack: item.mitre_attack || [],
        capec: item.capec || [],
        aliases: item.aliases || [],
        affected: item.affected || []
      };
    });
  }

  async load() {
    const token = ++this.token;
    this.loading = true;
    this.error = null;
    const body = $('[data-cve-body]', this.container);
    const filters = this.state.state.cveFilters;
    const view = this.view;
    if (this.mode === 'live') {
      if (String(filters.query || '').trim().length < 2) {
        this.data = {
          items: [],
          total: 0,
          stats: {},
          sources: {},
          live: true,
          errors: [],
          emptyReason: 'live-query'
        };
        this.loading = false;
        this.renderResults();
        return;
      }
    }
    if (view === 'patch' && String(filters.query || '').trim().length < 2) {
      this.data = {
        items: [],
        total: 0,
        stats: {},
        sources: {},
        errors: [],
        emptyReason: 'patch-query'
      };
      this.loading = false;
      this.renderResults();
      return;
    }
    if (body) {
      body.innerHTML = paneLoader(
        this.mode === 'live'
          ? 'Querying NVD / OSV.dev / GitHub Advisory / KEV / EPSS…'
          : view === 'watchlist'
            ? 'Querying watchlist feed…'
            : view === 'patch'
              ? 'Looking up patch / KB / product version…'
              : view.startsWith('fresh')
                ? 'Querying fresh CVE feed…'
                : 'Querying confirmed CVE matches…'
      );
    }
    try {
      let data;
      if (this.mode === 'live') {
        data = await this.api.getCveLiveSearch({
          q: filters.query,
          severity: filters.severities.length ? filters.severities.join(',') : null,
          kev: filters.kev || null,
          min_epss: filters.epss ? 0.1 : null,
          live: true,
          limit: 200
        });
      } else if (view === 'patch') {
        data = await this.api.lookupPatch({ q: filters.query, live: true });
      } else if (view === 'fresh24' || view === 'fresh7' || view === 'watchlist') {
        const [fresh, watchlists] = await Promise.all([
          this.api.getFreshCves({
            period: view === 'fresh24' ? '24h' : '7d',
            watchlist_only: view === 'watchlist' || filters.watchlistOnly,
            limit: 300
          }),
          this.api.getWatchlists().catch(() => ({ items: [] }))
        ]);
        data = fresh;
        this.watchlists = watchlists.items || [];
      } else {
        data = await this.api.getCveCatalog(this.params());
      }
      if (token !== this.token) return;
      data.items = this.normalizeItems(data.items || []);
      data.total = data.items.length;
      this.data = data;
      this.state.setCatalog(data, this.state.currentScanId);
      this.renderResults();
      if (data.errors?.length) {
        const summary = $('[data-cve-summary]', this.container);
        if (summary) {
          summary.innerHTML += `<span class="text-warning">DEGRADED: ${escapeHtml(data.errors.slice(0, 2).join(' · '))}</span>`;
        }
      }
    } catch (error) {
      if (token !== this.token || isAbortError(error)) return;
      this.error = error;
      if (body) {
        body.innerHTML = `<div class="empty-state"><div class="empty-state-icon">${icon('triangle-alert')}</div><h3>${t('CVE QUERY FAILED')}</h3><p>${escapeHtml(error.message || String(error))}</p></div>`;
      }
    } finally {
      if (token === this.token) this.loading = false;
    }
  }

  async scanSbom(file) {
    const panel = $('[data-sbom-panel]', this.container);
    if (!panel) return;
    this.sbomLoading = true;
    panel.classList.remove('is-hidden');
    panel.innerHTML = paneLoader(`Scanning ${file.name || 'lockfile'} through OSV / GHSA / KEV / EPSS…`);
    try {
      this.sbom = await this.api.scanSbom(file);
      this.renderSbom();
      toast(
        `SBOM scanned: ${this.sbom.stats?.findings || 0} findings in ${this.sbom.stats?.packages || 0} packages`,
        'success',
        'SBOM'
      );
    } catch (error) {
      panel.innerHTML = `<div class="empty-state"><div class="empty-state-icon">${icon('triangle-alert')}</div><h3>SBOM SCAN FAILED</h3><p>${escapeHtml(error.message || String(error))}</p></div>`;
    } finally {
      this.sbomLoading = false;
    }
  }

  renderSbom() {
    const panel = $('[data-sbom-panel]', this.container);
    if (!panel) return;
    if (!this.sbom) {
      panel.classList.add('is-hidden');
      panel.innerHTML = '';
      return;
    }
    const stats = this.sbom.stats || {};
    const rows = (this.sbom.findings || [])
      .slice(0, 150)
      .map(
        (item) => `<tr>
          <td><b>${escapeHtml(item.package || '')}</b><div class="mono text-faint">${escapeHtml(item.ecosystem || '')}</div></td>
          <td class="mono">${escapeHtml(item.version || '')}</td>
          <td class="mono">${escapeHtml(item.cve_id || item.id || '')}</td>
          <td><span class="severity-badge ${severityClass(item.severity)}">${severityLabel(item.severity)}</span></td>
          <td class="mono">${formatNumber(item.cvss_score, 1)}</td>
          <td class="mono">${formatPercent(item.epss, 1)}</td>
          <td>${item.kev ? '<span class="kev-badge">KEV</span>' : '—'}</td>
          <td class="mono"><b>${formatNumber(item.tri, 2)}</b></td>
          <td class="mono text-success">${escapeHtml((item.patched_versions || []).join(', ') || '—')}</td>
        </tr>`
      )
      .join('');
    const errors = (this.sbom.errors || []).length
      ? `<div class="mono text-warning">degraded: ${escapeHtml(this.sbom.errors.slice(0, 3).join(' · '))}</div>`
      : '';
    const remediationRows = (this.sbom.remediation || [])
      .slice(0, 5)
      .map(
        (item) => `<div class="cve-remediation-item"><div><b>${escapeHtml(item.product || '')}</b><div class="mono text-faint">${escapeHtml((item.cve_ids || []).slice(0, 4).join(', '))}</div></div><div class="mono">${item.recommended_version ? `→ ${escapeHtml(item.recommended_version)}` : 'advisory required'}</div><b class="text-critical">-${formatNumber(item.tri_reduction, 1)} TRI</b></div>`
      )
      .join('');
    panel.classList.remove('is-hidden');
    panel.innerHTML = `<div class="sbom-head"><div><div class="view-kicker">${icon('package-search')} SBOM / LOCKFILE AUDIT</div><b>${escapeHtml(this.sbom.file_name || 'dependency file')}</b></div><button class="micro-button" type="button" data-sbom-close>CLEAR</button></div>
      <div class="sbom-stats">
        <span>PACKAGES <b>${stats.packages || 0}</b></span><span>FINDINGS <b>${stats.findings || 0}</b></span><span>CVEs <b>${stats.cves || 0}</b></span><span>KEV <b>${stats.kev || 0}</b></span><span>MAX TRI <b>${formatNumber(stats.max_tri, 1)}</b></span>
      </div>
      ${rows ? `<div class="cve-table-wrap"><table class="cve-table"><thead><tr><th>PACKAGE</th><th>VERSION</th><th>ADVISORY</th><th>SEVERITY</th><th>CVSS</th><th>EPSS</th><th>KEV</th><th>TRI</th><th>FIXED</th></tr></thead><tbody>${rows}</tbody></table></div>` : '<div class="match-item">No package vulnerabilities matched OSV/GHSA.</div>'}
      ${remediationRows ? `<div class="sbom-remediation"><div class="dossier-section-title">${icon('wrench')} TOP REMEDIATION ACTIONS</div><div class="cve-remediation-list">${remediationRows}</div></div>` : ''}
      ${errors}`;
    hydrateIcons(panel);
  }

  renderRemediation() {
    const panel = $('[data-cve-remediation]', this.container);
    if (!panel) return;
    const actions = this.data?.remediation || [];
    if (!actions.length) {
      panel.classList.add('is-hidden');
      panel.innerHTML = '';
      return;
    }
    panel.classList.remove('is-hidden');
    panel.innerHTML = `<div class="cve-remediation-head"><span>${icon('wrench')} TOP REMEDIATION ACTIONS</span><span class="mono text-faint">estimated TRI reduction</span></div>
      <div class="cve-remediation-list">${actions
        .slice(0, 6)
        .map(
          (item) => `<div class="cve-remediation-item"><div><b>${escapeHtml(item.product || '')}</b><div class="mono text-faint">${escapeHtml((item.cve_ids || []).slice(0, 5).join(', '))}</div></div><div class="mono">${item.recommended_version ? `→ ${escapeHtml(item.recommended_version)}` : 'advisory required'}</div><b class="text-critical">-${formatNumber(item.tri_reduction, 1)} TRI</b></div>`
        )
        .join('')}</div>`;
    hydrateIcons(panel);
  }

  items() {
    const items = this.data?.items || [];
    const filters = this.state.state.cveFilters;
    const query = String(filters.query || '').trim().toLowerCase();
    const severitySet = new Set(filters.severities || []);
    const filtered = items.filter((item) => {
      if (
        !filters.includeUnversioned &&
        String(item.match_confidence || 'confirmed').toLowerCase() === 'unversioned'
      ) {
        return false;
      }
      if (String(item.vex_status || '').toLowerCase() === 'not_affected') return false;
      if (severitySet.size && !severitySet.has(String(item.severity || 'none').toLowerCase())) return false;
      if (filters.kev && !item.kev) return false;
      if (filters.epss && !(Number(item.epss || 0) > 0.1)) return false;
      if (filters.epssSpike && !item.epss_spike) return false;
      if (filters.scoreConflict && !(item.score_conflict || {}).has_conflict) return false;
      if (filters.aiConfirmed && !(item.ai_applicable === true || item.ai_verdict)) return false;
      if (Number(item.tri || 0) < Number(filters.minTri || 0)) return false;
      if (query) {
        const haystack = [
          item.cve_id,
          item.description,
          item.vendor,
          item.product,
          ...(item.aliases || []),
          ...(item.cwe || []),
          ...(item.sources || []),
          ...(item.affected || []).map(
            (affected) =>
              `${affected.vendor || ''} ${affected.product || ''} ${affected.version || ''} ${affected.cpe || ''} ${affected.subdomain || ''}`
          )
        ]
          .filter(Boolean)
          .join(' ')
          .toLowerCase();
        if (!haystack.includes(query)) return false;
      }
      return true;
    });
    const sort = filters.sort;
    const sorted = [...filtered];
    sorted.sort((left, right) => {
      if (sort === 'kev') return Number(Boolean(right.kev)) - Number(Boolean(left.kev)) || Number(right.tri || 0) - Number(left.tri || 0);
      if (sort === 'cvss') return Number(right.cvss_score || 0) - Number(left.cvss_score || 0);
      if (sort === 'epss') return Number(right.epss || 0) - Number(left.epss || 0);
      if (sort === 'cve') return String(left.cve_id).localeCompare(String(right.cve_id));
      return Number(right.tri || 0) - Number(left.tri || 0);
    });
    return sorted;
  }

  pagedItems(items = this.items()) {
    const filters = this.state.state.cveFilters;
    const pageSize = Number(filters.pageSize) || 25;
    const pages = Math.max(1, Math.ceil(items.length / pageSize));
    const page = Math.min(Math.max(1, Number(filters.page) || 1), pages);
    return {
      page,
      pages,
      pageSize,
      total: items.length,
      items: items.slice((page - 1) * pageSize, page * pageSize)
    };
  }

  renderResults() {
    const body = $('[data-cve-body]', this.container);
    const summary = $('[data-cve-summary]', this.container);
    const pagination = $('[data-cve-pagination]', this.container);
    if (!body) return;
    this.renderRemediation();
    this.renderWatchlistPanel();
    const allItems = this.items();
    const paged = this.pagedItems(allItems);
    const items = paged.items;
    const filters = this.state.state.cveFilters;
    const stats = this.data?.stats || {};
    const total = allItems.length;
    if (summary) {
      const sourceCount = new Map();
      for (const item of allItems) {
        for (const source of item.sources || []) {
          sourceCount.set(source, (sourceCount.get(source) || 0) + 1);
        }
      }
      const sourceText = [...sourceCount.entries()]
        .sort((left, right) => right[1] - left[1])
        .slice(0, 4)
        .map(([source, count]) => `${escapeHtml(source)} ${count}`)
        .join(' · ');
      const viewLabel =
        this.mode === 'live'
          ? t('LIVE GLOBAL')
          : this.view === 'fresh24'
            ? t('FRESH CVES · 24H')
            : this.view === 'fresh7'
              ? t('FRESH CVES · 7D')
              : this.view === 'watchlist'
                ? t('WATCHLISTS')
                : this.view === 'patch'
                  ? t('PATCH / KB')
                  : filters.scope === 'all'
                    ? t('CATALOG MODE')
                    : t('SCAN MODE');
      summary.innerHTML = `<span><b>${total}</b> ${t('MATCHES')} · ${escapeHtml(String(stats.kev || allItems.filter((item) => item.kev).length))} KEV · ${escapeHtml(String(stats.epss_spikes || allItems.filter((item) => item.epss_spike).length))} ${t('EPSS SPIKE')} · ${escapeHtml(String(stats.score_conflicts || allItems.filter((item) => (item.score_conflict || {}).has_conflict).length))} ${t('SCORE CONFLICT')} · max TRI <b>${formatNumber(stats.max_tri || Math.max(0, ...allItems.map((item) => Number(item.tri || 0))), 1)}</b> · ${escapeHtml(viewLabel)}${sourceText ? ` · ${sourceText}` : ''}</span><span>${filters.query ? `QUERY “${escapeHtml(filters.query)}”` : t('ALL CONFIRMED MATCHES')}</span>`;
    }
    if (!allItems.length) {
      const emptyReason = this.data?.emptyReason;
      const hint =
        emptyReason === 'live-query'
          ? `<h3>${t('LIVE GLOBAL SEARCH')}</h3><p>${t('Enter a CVE or GHSA ID, CWE, CPE 2.3, or a product with version (for example nginx 1.18) to query NVD, OSV, GHSA, KEV and EPSS in real time.')}</p>`
          : emptyReason === 'patch-query'
            ? `<h3>${t('PATCH LOOKUP')}</h3><p>${t('Enter a KB, patch ID, product version or CVE-ID (for example KB5034441, nginx 1.24.0 or CVE-2024-1234).')}</p>`
            : this.view === 'watchlist'
              ? `<h3>${t('NO WATCHLISTS')}</h3><p>${t('Create a watchlist for a vendor, product, CPE, CWE or keyword. Matching fresh CVEs will appear here.')}</p>`
              : this.view === 'fresh24' || this.view === 'fresh7'
                ? `<h3>${t('FRESH')}</h3><p>${t('No fresh CVEs matched this period. Try 7 days or relax the filters.')}</p>`
                : this.mode === 'live'
                  ? `<h3>${t('NO LIVE MATCHES')}</h3><p>${t('Try a CVE/GHSA ID, CWE, CPE or a product name with version. External sources can be rate-limited.')}</p>`
                  : `<h3>${t('NO CONFIRMED CVE MATCHES')}</h3><p>${t('Relax the filters, enable unconfirmed versions, or switch the scope.')}</p>`;
      body.innerHTML = `<div class="empty-state"><div class="empty-state-icon">${icon(this.mode === 'live' ? 'radar' : 'shield-check')}</div>${hint}</div>`;
    } else if (this.layout === 'cards') {
      body.innerHTML = `<div class="cve-cards">${items.map((item) => this.cardMarkup(item)).join('')}</div>`;
    } else if (this.layout === 'scatter') {
      body.innerHTML = `<div class="cve-scatter-wrap"><canvas class="cve-scatter" data-cve-scatter aria-label="${t('CVSS vs EPSS')}"></canvas><div class="cve-scatter-legend"><span><i class="scatter-dot is-critical"></i>${t('CRITICAL')}</span><span><i class="scatter-dot is-high"></i>${t('HIGH')}</span><span><i class="scatter-dot is-medium"></i>${t('MEDIUM')}</span><span><i class="scatter-dot is-low"></i>${t('LOW')}</span><span class="text-faint">${t('CVSS')} → / ${t('EPSS')} ↑</span></div></div>`;
      this.renderScatter(allItems);
    } else {
      body.innerHTML = `<table class="cve-table"><thead><tr><th>${t('CVE / ADVISORY')}</th><th>${t('SEVERITY')}</th><th>CVSS</th><th>EPSS</th><th>KEV</th><th>TRI</th><th>${t('SOURCES')} / ${t('SIGNALS')}</th><th>${t('AFFECTED / MATCHES')}</th></tr></thead><tbody>${items.map((item) => this.rowMarkup(item)).join('')}</tbody></table>`;
    }
    if (pagination) {
      pagination.innerHTML = `<button class="btn btn-ghost btn-sm" type="button" data-cve-page="${Math.max(1, paged.page - 1)}" ${paged.page <= 1 ? 'disabled' : ''}>← ${t('PREV')}</button><span class="mono">${t('PAGE')} ${paged.page} / ${paged.pages} · ${paged.total} ${t('MATCHES')}</span><button class="btn btn-ghost btn-sm" type="button" data-cve-page="${Math.min(paged.pages, paged.page + 1)}" ${paged.page >= paged.pages ? 'disabled' : ''}>${t('NEXT')} →</button>`;
    }
    hydrateIcons(body);
  }

  badgeMarkup(item) {
    const badges = [];
    if (String(item.match_confidence || 'confirmed').toLowerCase() === 'unversioned') {
      badges.push(`<span class="signal-badge is-warning">${t('REQUIRES VERSION CHECK')}</span>`);
    }
    if (item.epss_spike) badges.push('<span class="signal-badge is-spike">EPSS SPIKE</span>');
    if ((item.score_conflict || {}).has_conflict) {
      badges.push(`<span class="signal-badge is-conflict">SCORE CONFLICT ${formatNumber((item.score_conflict || {}).diff, 1)}</span>`);
    }
    if (item.vex_status) {
      const status = String(item.vex_status).toLowerCase();
      badges.push(`<span class="signal-badge is-vex is-${escapeHtml(status)}">${escapeHtml(status.replaceAll('_', ' ').toUpperCase())}</span>`);
    }
    if ((item.exploit_refs || []).length) {
      badges.push(`<span class="signal-badge is-exploit">${t('EXPLOIT REFS')} ${item.exploit_refs.length}</span>`);
    }
    if ((item.regional_refs || []).length) {
      badges.push(`<span class="signal-badge is-regional">REGIONAL ${item.regional_refs.length}</span>`);
    }
    if ((item.mitre_attack || []).length) {
      badges.push(`<span class="signal-badge is-attack">ATT&CK ${item.mitre_attack.length}</span>`);
    }
    if ((item.capec || []).length) {
      badges.push(`<span class="signal-badge is-capec">CAPEC ${item.capec.length}</span>`);
    }
    for (const source of (item.sources || []).slice(0, 3)) {
      badges.push(`<span class="source-badge">${escapeHtml(source)}</span>`);
    }
    for (const name of (item.matched_watchlists || []).slice(0, 3)) {
      badges.push(`<span class="signal-badge is-watchlist">WATCHLIST · ${escapeHtml(name)}</span>`);
    }
    return badges.join(' ');
  }

  renderWatchlistPanel() {
    const panel = $('[data-cve-watchlist-panel]', this.container);
    if (!panel) return;
    if (this.view !== 'watchlist') {
      panel.classList.add('is-hidden');
      panel.innerHTML = '';
      return;
    }
    panel.classList.remove('is-hidden');
    const watchlists = this.watchlists || [];
    panel.innerHTML = `<div class="cve-watchlist-head"><span>${icon('eye')} ${t('WATCHLISTS')}</span><span class="mono text-faint">${watchlists.length} ${t('ACTIVE')}</span></div>
      <div class="cve-watchlist-form">
        <input class="text-control" data-watchlist-name placeholder="${t('WATCHLIST NAME')}" maxlength="160" />
        <select class="select-control" data-watchlist-type>
          <option value="vendor">${t('VENDOR')}</option>
          <option value="product">${t('PRODUCT')}</option>
          <option value="cpe">CPE 2.3</option>
          <option value="cwe">CWE</option>
          <option value="keyword">${t('KEYWORD')}</option>
        </select>
        <input class="text-control" data-watchlist-value placeholder="${t('WATCHLIST VALUE')}" maxlength="512" />
        <button class="btn btn-accent btn-sm" type="button" data-watchlist-save>${icon('plus')} ${t('ADD WATCHLIST')}</button>
      </div>
      <div class="cve-watchlist-list">${watchlists.length
        ? watchlists
            .map(
              (item) => `<div class="cve-watchlist-item"><div><b>${escapeHtml(item.name)}</b><div class="mono text-faint">${escapeHtml(String(item.query_type || '').toUpperCase())} · ${escapeHtml(item.query_value || '')}</div></div><button class="micro-button" type="button" data-watchlist-delete="${escapeHtml(item.id)}">${t('DELETE')}</button></div>`
            )
            .join('')
        : `<div class="mono text-faint">${t('NO WATCHLISTS')}</div>`}</div>`;
    hydrateIcons(panel);
  }

  async addWatchlist() {
    if (this.view !== 'watchlist') {
      this.view = 'watchlist';
      this.state.setCveFilter('view', 'watchlist');
      this.syncControls();
      await this.load();
    }
    $('[data-watchlist-name]', this.container)?.focus();
  }

  async saveWatchlist() {
    const name = String($('[data-watchlist-name]', this.container)?.value || '').trim();
    const type = String($('[data-watchlist-type]', this.container)?.value || 'keyword');
    const value = String($('[data-watchlist-value]', this.container)?.value || '').trim();
    if (!name || !value) {
      toast(t('Watchlist name and value are required'), 'warning');
      return;
    }
    try {
      await this.api.createWatchlist({ name, query_type: type, query_value: value });
      toast(t('Watchlist saved'), 'success', name);
      this.watchlists = (await this.api.getWatchlists()).items || [];
      this.renderWatchlistPanel();
      await this.load();
    } catch (error) {
      toast(t('Watchlist save failed') + `: ${error.message || error}`, 'error');
    }
  }

  async deleteWatchlist(id) {
    try {
      await this.api.deleteWatchlist(id);
      this.watchlists = (await this.api.getWatchlists()).items || [];
      this.renderWatchlistPanel();
      await this.load();
      toast(t('Watchlist deleted'), 'success');
    } catch (error) {
      toast(t('Watchlist delete failed') + `: ${error.message || error}`, 'error');
    }
  }

  async importVex(file) {
    try {
      const result = await this.api.importVex(file);
      toast(
        `${t('VEX imported')}: ${result.imported_rules || 0} ${t('rules')}`,
        'success',
        result.document?.document_name || file.name || 'VEX'
      );
      await this.load();
    } catch (error) {
      toast(`${t('VEX import failed')}: ${error.message || error}`, 'error');
    }
  }

  renderScatter(items) {
    const canvas = $('[data-cve-scatter]', this.container);
    if (!canvas) return;
    const draw = () => {
      const width = canvas.clientWidth || 900;
      const height = 420;
      const ratio = window.devicePixelRatio || 1;
      canvas.width = Math.max(1, Math.round(width * ratio));
      canvas.height = Math.round(height * ratio);
      canvas.style.height = `${height}px`;
      const ctx = canvas.getContext('2d');
      if (!ctx) return;
      ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
      ctx.clearRect(0, 0, width, height);
      const pad = { left: 48, right: 24, top: 22, bottom: 38 };
      const plotW = width - pad.left - pad.right;
      const plotH = height - pad.top - pad.bottom;
      ctx.strokeStyle = '#D4D4D8';
      ctx.lineWidth = 1;
      ctx.fillStyle = '#6B7280';
      ctx.font = '9px JetBrains Mono, monospace';
      for (let value = 0; value <= 10; value += 2) {
        const x = pad.left + (value / 10) * plotW;
        ctx.beginPath();
        ctx.moveTo(x, pad.top);
        ctx.lineTo(x, pad.top + plotH);
        ctx.stroke();
        ctx.fillText(String(value), x - 3, height - 20);
      }
      for (let value = 0; value <= 1; value += 0.25) {
        const y = pad.top + plotH - value * plotH;
        ctx.beginPath();
        ctx.moveTo(pad.left, y);
        ctx.lineTo(pad.left + plotW, y);
        ctx.stroke();
        ctx.fillText(`${Math.round(value * 100)}%`, 8, y + 3);
      }
      ctx.fillStyle = '#141414';
      ctx.fillText('CVSS', pad.left + plotW / 2 - 10, height - 6);
      ctx.save();
      ctx.translate(12, pad.top + plotH / 2);
      ctx.rotate(-Math.PI / 2);
      ctx.fillText('EPSS', -16, 0);
      ctx.restore();
      const colors = {
        critical: '#E91E63',
        high: '#FF2E93',
        medium: '#F59E0B',
        low: '#38BDF8',
        none: '#9CA3AF'
      };
      this.scatterPoints = [];
      for (const item of items) {
        const cvss = Number(item.cvss_score);
        const epss = Number(item.epss);
        if (!Number.isFinite(cvss) || !Number.isFinite(epss)) continue;
        const x = pad.left + (Math.max(0, Math.min(10, cvss)) / 10) * plotW;
        const y = pad.top + plotH - Math.max(0, Math.min(1, epss)) * plotH;
        const severity = String(item.severity || 'none').toLowerCase();
        const radius = item.kev ? 5 : 3.5;
        ctx.beginPath();
        ctx.fillStyle = colors[severity] || colors.none;
        ctx.strokeStyle = '#141414';
        ctx.lineWidth = item.kev ? 1.5 : 0.8;
        ctx.arc(x, y, radius, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();
        this.scatterPoints.push({ x, y, item });
      }
    };
    window.requestAnimationFrame(draw);
  }

  handleScatterClick(canvas, event) {
    const rect = canvas.getBoundingClientRect();
    const x = event.clientX - rect.left;
    const y = event.clientY - rect.top;
    let closest = null;
    let distance = 14;
    for (const point of this.scatterPoints || []) {
      const delta = Math.hypot(point.x - x, point.y - y);
      if (delta < distance) {
        distance = delta;
        closest = point;
      }
    }
    if (closest?.item) this.onOpenCve?.(closest.item);
  }

  rowMarkup(item) {
    const id = item.cve_id || item.ghsa_id || item.id || 'UNKNOWN';
    const triageStatus = String(item.triage_status || 'open').toLowerCase();
    const triageBadge =
      triageStatus === 'open'
        ? ''
        : `<span class="status-pill">${escapeHtml(triageStatus.toUpperCase().replaceAll('_', ' '))}</span> `;
    const affected = item.affected || [];
    const affectedLabel = affected.length
      ? `${affected.length} ${this.mode === 'live' ? t('MATCHES') : t('ASSETS')}`
      : '—';
    return `<tr data-cve-id="${escapeHtml(id)}">
      <td><button class="cve-id" type="button" data-cve-open="${escapeHtml(id)}">${escapeHtml(id)}</button><div class="mono text-faint">${escapeHtml(String(item.description || '').slice(0, 72))}</div><div class="cve-signal-row">${this.badgeMarkup(item)}</div></td>
      <td><span class="severity-badge ${severityClass(item.severity)}">${severityLabel(item.severity)}</span></td>
      <td><span class="cve-score ${severityClass(item.severity)}">${formatNumber(item.cvss_score, 1)}</span></td>
      <td class="mono">${formatPercent(item.epss, 1)}</td>
      <td>${item.kev ? '<span class="kev-badge">KEV</span>' : '—'}</td>
      <td class="mono"><b>${formatNumber(item.tri, 2)}</b></td>
      <td>${triageBadge}${item.has_public_poc_ref ? '<span class="verdict-badge is-false-positive">PUBLIC POC</span>' : ''}${item.ai_verdict ? `<span class="verdict-badge ${verdictClass(item.ai_verdict)}">${escapeHtml(String(item.ai_verdict).toUpperCase().replaceAll('_', ' '))}</span>` : ''}</td>
      <td class="mono">${affectedLabel}</td>
    </tr>`;
  }

  cardMarkup(item) {
    const id = item.cve_id || item.ghsa_id || item.id || 'UNKNOWN';
    const affected = item.affected || [];
    return `<button class="cve-card" type="button" data-cve-open="${escapeHtml(id)}">
      <div class="cve-card-head"><span class="cve-card-title">${escapeHtml(id)}</span><span class="severity-badge ${severityClass(item.severity)}">${severityLabel(item.severity)}</span></div>
      <div class="cve-card-desc">${escapeHtml(item.description || '')}</div>
      <div class="cve-signal-row">${this.badgeMarkup(item)}</div>
      <div class="cve-card-metrics"><span>CVSS <b>${formatNumber(item.cvss_score, 1)}</b></span><span>EPSS <b>${formatPercent(item.epss, 1)}</b></span><span>TRI <b>${formatNumber(item.tri, 2)}</b></span>${item.kev ? '<span class="kev-badge">KEV</span>' : ''}</div>
      <div class="cve-card-metrics"><span>${affected.length} ${t('ASSETS')}</span><span class="mono">${escapeHtml((item.sources || [item.source || '—']).join(' / '))}</span></div>
    </button>`;
  }

  destroy() {
    window.clearTimeout(this.rangeTimer);
    this.search.cancel?.();
    this.controller.abort();
  }
}

/* ── AI workflow ────────────────────────────────────────────────────────── */

function updateAiPanes() {
  for (const pane of ['primary', 'split']) {
    const tab = pane === 'primary' ? state.activeTab : state.splitTab;
    if (tab?.type !== 'ai') continue;
    const container = pane === 'primary' ? $('#primary-content') : $('#split-content');
    if (!container) continue;
    container.innerHTML = aiViewMarkup(state.state);
    hydrateIcons(container);
  }
}

async function runAi(scanId = state.currentScanId) {
  if (!scanId) {
    toast('Select a completed scan first', 'warning');
    return;
  }
  if (aiJobs.has(scanId)) {
    toast('AI triage is already running for this scan', 'info');
    return;
  }
  const scan = state.state.scans.find((entry) => entry.id === scanId) || state.currentScan;
  if (scan?.status !== 'completed') {
    toast('AI triage requires a completed scan', 'warning');
    return;
  }
  aiJobs.add(scanId);
  state.setAi(
    { scan_id: scanId, status: 'running', report: state.state.ai?.report || null },
    scanId
  );
  updateAiPanes();
  toast('AI Oracle started', 'info', scan?.target || '');
  try {
    await api.startAi(scanId);
    const final = await api.waitForAi(scanId, {
      onTick: (payload) => {
        if (!aiJobs.has(scanId)) return;
        state.setAi(payload, scanId);
      }
    });
    state.setAi(final, scanId);
    if (state.currentScanId === scanId) {
      try {
        const vulnerabilities = await api.getVulnerabilities(scanId);
        state.setVulnerabilities(vulnerabilities, scanId);
      } catch {
        /* Keep the last verified CVE list. */
      }
      updateAiPanes();
      inspector?.render();
    }
    if (final.status === 'completed') {
      toast('AI triage completed', 'success', scan?.target || '');
    } else {
      toast(`AI triage failed: ${final.report?.error || 'LLM unavailable'}`, 'error');
    }
  } catch (error) {
    if (!isAbortError(error)) {
      state.setError('ai', error.message || String(error));
      state.setAi(
        {
          status: 'failed',
          scan_id: scanId,
          report: { status: 'failed', error: error.message || String(error), triage: [], executive_summary: '', remediation_plan: '' }
        },
        scanId
      );
      toast(`AI triage failed: ${error.message || error}`, 'error');
      updateAiPanes();
    }
  } finally {
    aiJobs.delete(scanId);
  }
}

/* ── Render orchestration ───────────────────────────────────────────────── */

function renderAll() {
  renderChrome();
  renderTabs();
  applyShell();
  renderAiFilterBanner();
  vault?.render();
  inspector?.render();
  telemetryController?.update(state.state);
  renderToasts();
  hydrateIcons();
}

async function refreshActiveView() {
  await refreshHealth();
  await refreshScans({ quiet: true });
  const type = state.activeTab?.type;
  if (!type) return;
  if (type === 'telemetry') await loadScanBundle({ force: true });
  else if (type === 'graph') {
    await ensureGraph(true);
    await renderPanes();
  } else if (type === 'cve') {
    paneControllers.primary?.load?.();
  } else if (type === 'diff') {
    await ensureDiff(true);
    await renderPanes();
  } else if (type === 'ai') {
    await ensureAi(true);
    await ensureForecast(true);
    await renderPanes();
  } else if (type === 'report') {
    if (state.currentScanId) {
      reportCache.delete(state.currentScanId);
      await renderPanes();
    }
  }
  toast('Workspace refreshed', 'success');
}

function renderClock() {
  const now = new Date();
  setText('#topbar-clock', now.toISOString().slice(11, 19));
}

/* ── Global events ──────────────────────────────────────────────────────── */

function bindChrome() {
  $('#topbar-refresh')?.addEventListener('click', () => refreshActiveView());
  $('#topbar-chat')?.addEventListener('click', () => openChat());
  $('#ai-filter-banner-reset')?.addEventListener('click', () => window.resetAiFilter());
  document.addEventListener('keydown', (event) => {
    if (event.target?.matches?.('[data-chat-input]') && event.key === 'Enter' && !event.shiftKey) {
      event.preventDefault();
      const input = event.target;
      sendChatMessage(input.value);
      input.value = '';
    }
  });
  $('#topbar-vault-toggle')?.addEventListener('click', () => state.toggleVault());
  $('#topbar-inspector-toggle')?.addEventListener('click', () => state.toggleInspector());
  $('#vault-collapse')?.addEventListener('click', () => state.toggleVault(true));
  $('#inspector-collapse')?.addEventListener('click', () => state.toggleInspector(true));
  $('#inspector-toggle')?.addEventListener('click', () => state.toggleInspector());
  $('#tab-refresh')?.addEventListener('click', () => refreshActiveView());
  $('#split-right')?.addEventListener('click', () => toggleSplit());
  $('#split-close')?.addEventListener('click', () => state.closeSplit());
  $('#split-swap')?.addEventListener('click', () => state.swapSplit());
  $('#workspace-tabs')?.addEventListener(
    'click',
    (event) => {
      const close = event.target.closest('[data-tab-close]');
      if (close) {
        event.stopPropagation();
        state.closeTab(close.dataset.tabClose);
        return;
      }
      const tab = event.target.closest('[data-tab-id]');
      if (!tab) return;
      const id = tab.dataset.tabId;
      if (event.ctrlKey || event.metaKey) {
        const targetTab = state.state.tabs.find((entry) => entry.id === id);
        if (targetTab?.type === 'telemetry' && state.activeTab?.type === 'telemetry') {
          state.openSplitTab('graph');
        } else {
          state.openSplitTab(id);
        }
        return;
      }
      const targetTab = state.state.tabs.find((entry) => entry.id === id);
      if (targetTab?.type === 'telemetry' && state.splitTab?.type === 'telemetry') state.closeSplit();
      state.activateTab(id);
    }
  );
  $('#workspace-tabs')?.addEventListener(
    'auxclick',
    (event) => {
      if (event.button !== 1) return;
      const tab = event.target.closest('[data-tab-id]');
      if (tab) state.closeTab(tab.dataset.tabId);
    }
  );
  document.addEventListener('click', handleGlobalClick);
  document.addEventListener('change', handleGlobalChange);
  document.addEventListener('keydown', handleGlobalKeydown);
  window.addEventListener('twilight:locale', () => {
    renderAll();
    renderPanes();
  });
}

async function handleGlobalChange(event) {
  const chatAuto = event.target.closest('[data-chat-auto]');
  if (chatAuto) {
    state.setChatAutoFilter(chatAuto.checked);
    toast(t(chatAuto.checked ? 'Auto-filter enabled' : 'Auto-filter disabled'), 'info');
    return;
  }
  const select = event.target.closest('[data-triage-status]');
  if (!select) return;
  const scanId = state.currentScanId;
  if (!scanId) return;
  const cveId = select.dataset.cveId;
  const target = select.dataset.triageTarget || state.currentScan?.target;
  const previous = select.dataset.previousStatus || 'open';
  select.disabled = true;
  try {
    const result = await api.setCveTriage(cveId, {
      target,
      scan_id: scanId,
      status: select.value,
      cpe_or_product: select.dataset.triageScope || ''
    });
    const vulnerabilities = await api.getVulnerabilities(scanId, {});
    state.setVulnerabilities(vulnerabilities, scanId);
    const updated = (vulnerabilities.items || []).find((item) => item.cve_id === cveId);
    if (updated) state.select('cve', cveId, updated, { source: 'triage' });
    if (state.activeTab?.type === 'cve') paneControllers.primary?.load?.();
    if (state.splitTab?.type === 'cve') paneControllers.split?.load?.();
    select.dataset.previousStatus = result.status || select.value;
    toast(`Triage saved: ${cveId} → ${String(result.status || select.value).replaceAll('_', ' ')}`, 'success');
  } catch (error) {
    select.value = previous;
    toast(`Triage update failed: ${error.message || error}`, 'error');
  } finally {
    select.disabled = false;
  }
}

function handleGlobalClick(event) {
  const closeToast = event.target.closest('[data-toast-close]');
  if (closeToast) {
    state.removeToast(closeToast.dataset.toastClose);
    return;
  }
  const chatPreset = event.target.closest('[data-chat-preset]');
  if (chatPreset) {
    sendChatMessage(chatPreset.dataset.chatPreset, { preset: true });
    return;
  }
  const chatSend = event.target.closest('[data-chat-send]');
  if (chatSend) {
    const input = $('[data-chat-input]');
    sendChatMessage(input?.value || '');
    if (input) input.value = '';
    return;
  }
  const chatClear = event.target.closest('[data-chat-clear]');
  if (chatClear) {
    api.clearChat(state.currentScanId || '0')
      .then(() => ensureChat(true))
      .then(() => {
        inspector?.render();
        toast(t('Chat history cleared'), 'success');
      })
      .catch((error) => toast(`${t('Chat clear failed')}: ${error.message || error}`, 'error'));
    return;
  }
  const chatApply = event.target.closest('[data-chat-apply]');
  if (chatApply) {
    const id = String(chatApply.dataset.chatApply || '');
    const message = (state.state.chat?.messages || []).find((item) => String(item.id) === id);
    if (message?.ui_action) applyChatAction(message.ui_action);
    return;
  }

  const forecastButton = event.target.closest('[data-run-forecast]');
  if (forecastButton) {
    runForecast(forecastButton.dataset.runForecast || state.currentScanId);
    return;
  }
  const forecastPath = event.target.closest('[data-forecast-path]');
  if (forecastPath) {
    showForecastOnGraph(forecastPath.dataset.forecastPath);
    return;
  }
  const copyRef = event.target.closest('[data-copy-ref]');
  if (copyRef && state.selection) {
    copyText(`[[${state.selection.kind}:${state.selection.key}]]`)
      .then((ok) => toast(ok ? 'Reference copied' : 'Copy failed', ok ? 'success' : 'error'))
      .catch(() => toast('Copy failed', 'error'));
    return;
  }
  const copyReport = event.target.closest('[data-copy-report]');
  if (copyReport && state.state.reportMarkdown) {
    copyText(state.state.reportMarkdown)
      .then((ok) => toast(ok ? 'Report copied' : 'Copy failed', ok ? 'success' : 'error'))
      .catch(() => toast('Copy failed', 'error'));
    return;
  }
  const run = event.target.closest('[data-run-ai]');
  if (run) {
    if (!event.target.closest('#inspector-content')) {
      runAi(run.dataset.runAi || state.currentScanId);
    }
    return;
  }
  const download = event.target.closest('[data-download-report]');
  if (download) {
    if (!state.currentScanId) return;
    api.downloadReport(state.currentScanId, 'markdown', state.currentTarget)
      .then(() => toast('Markdown report downloaded', 'success'))
      .catch((error) => toast(`Download failed: ${error.message || error}`, 'error'));
    return;
  }
  const downloadJson = event.target.closest('[data-download-report-json]');
  if (downloadJson) {
    if (!state.currentScanId) return;
    api.downloadReport(state.currentScanId, 'json', state.currentTarget)
      .then(() => toast('JSON report downloaded', 'success'))
      .catch((error) => toast(`Download failed: ${error.message || error}`, 'error'));
    return;
  }
  const downloadHtml = event.target.closest('[data-download-report-html]');
  if (downloadHtml) {
    if (!state.currentScanId) return;
    api.downloadReport(state.currentScanId, 'html', state.currentTarget)
      .then(() => toast('HTML report downloaded', 'success'))
      .catch((error) => toast(`Download failed: ${error.message || error}`, 'error'));
    return;
  }
  const openReport = event.target.closest('[data-open-report]');
  if (openReport) {
    openReportAction();
    return;
  }
  const selectScan = event.target.closest('[data-select-scan]');
  if (selectScan) {
    selectScanById(selectScan.dataset.selectScan);
    return;
  }
  const link = event.target.closest('[data-select-kind]');
  if (link && !event.target.closest('#inspector-content')) {
    const kind = link.dataset.selectKind;
    const key = link.dataset.selectKey;
    const model = buildVaultModel(
      state.state.assets,
      state.state.vulnerabilities?.items || [],
      state.currentScan
    );
    const entity = resolveEntity(state.state, { kind, key }, model);
    selectEntity(kind, key, entity?.item || { kind, key }, { source: 'dossier' });
    return;
  }
  const view = event.target.closest('[data-view]');
  if (view && !event.target.closest('#workspace-tabs')) {
    activateView(view.dataset.view);
  }
}

function openReportAction() {
  if (!state.currentScanId) {
    toast('Select a scan before opening a report', 'warning');
    return;
  }
  openReport();
}

function handleGlobalKeydown(event) {
  if (event.key === 'Escape') {
    return;
  }
  if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'i') {
    event.preventDefault();
    openChat();
    return;
  }
  if (isEditableTarget(event.target)) return;
  if (event.ctrlKey || event.metaKey || event.altKey) return;
  if (event.key === '/') {
    event.preventDefault();
    $('#vault-search')?.focus();
    return;
  }
  const key = event.key.toLowerCase();
  const mapping = { q: 'all', w: 'kev', e: 'crit', r: 'high', t: 'med', y: 'epss', u: 'ai', i: 'diff' };
  if (mapping[key] && state.activeTab?.type === 'telemetry') {
    event.preventDefault();
    state.setTimelineFilter(mapping[key]);
    if (mapping[key] === 'diff' && !state.state.diff) ensureDiff(true);
  }
}

/* ── State subscription ─────────────────────────────────────────────────── */

function subscribe() {
  state.on('health:update', () => renderHealth());
  state.on('scans:update', () => {
    renderChrome();
    renderTabs();
    vault?.render();
    telemetryController?.update(state.state);
  });
  state.on('scan:select', () => {
    renderAll();
    renderPanes();
  });
  state.on('scan:clear', () => renderAll());
  state.on('scan:update', () => {
    renderChrome();
    vault?.render();
    telemetryController?.update(state.state);
    if (state.currentScan?.status && lastScanStatus !== state.currentScan.status) {
      lastScanStatus = state.currentScan.status;
      if (['completed', 'failed'].includes(lastScanStatus)) {
        loadScanBundle({ force: true });
      }
    }
  });
  state.on('assets:update', () => {
    vault?.render();
    inspector?.render();
    telemetryController?.update(state.state);
  });
  state.on('vulnerabilities:update', () => {
    vault?.render();
    inspector?.render();
    telemetryController?.update(state.state);
    if (state.activeTab?.type === 'diff') renderPanes();
  });
  state.on('osint:update', () => {
    inspector?.render();
    if (['asset', 'cve-detail', 'osint'].includes(state.activeTab?.type)) {
      renderPanes();
    }
  });
  state.on('graph:update', () => {
    renderChrome();
    paneControllers.primary?.update?.(state.state);
    paneControllers.split?.update?.(state.state);
  });
  state.on('graph:settings', () => {
    paneControllers.primary?.update?.(state.state);
    paneControllers.split?.update?.(state.state);
  });
  state.on('diff:update', () => {
    telemetryController?.update(state.state);
    if (state.activeTab?.type === 'diff' || state.splitTab?.type === 'diff') renderPanes();
  });
  state.on('ai:update', () => {
    inspector?.render();
    updateAiPanes();
  });
  state.on('forecast:update', () => {
    inspector?.render();
    updateAiPanes();
    paneControllers.primary?.update?.(state.state);
    paneControllers.split?.update?.(state.state);
  });
  state.on('forecast:focus', () => {
    paneControllers.primary?.update?.(state.state);
    paneControllers.split?.update?.(state.state);
  });
  state.on('chat:update', () => {
    inspector?.render();
    renderAiFilterBanner();
  });
  state.on('chat:loading', () => inspector?.render());
  state.on('chat:auto-filter', () => inspector?.render());
  state.on('ai-filter:update', () => {
    vault?.render();
    inspector?.render();
    paneControllers.primary?.focusAiFilter?.();
    paneControllers.split?.focusAiFilter?.();
    renderAiFilterBanner();
  });
  state.on('ai-filter:clear', () => {
    vault?.render();
    inspector?.render();
    paneControllers.primary?.updateSelection?.(state.state);
    paneControllers.split?.updateSelection?.(state.state);
    renderAiFilterBanner();
  });
  state.on('report:update', () => {
    inspector?.render();
  });
  state.on('selection:update', () => {
    renderChrome();
    vault?.render();
    inspector?.render();
    telemetryController?.update(state.state);
    paneControllers.primary?.updateSelection?.(state.state);
    paneControllers.split?.updateSelection?.(state.state);
  });
  state.on('selection:clear', () => {
    renderChrome();
    vault?.render();
    inspector?.render();
  });
  state.on('inspector:tab', (snapshot, detail) => {
    inspector?.render();
    if (detail?.tab === 'ai' && state.currentScanId && !state.state.ai) {
      ensureAi().then(() => inspector?.render());
    }
    if (detail?.tab === 'chat') {
      ensureChat().then(() => inspector?.render());
    }
  });
  state.on('inspector:toggle', () => applyShell());
  state.on('vault:toggle', () => applyShell());
  state.on('vault:query', () => vault?.render());
  state.on('timeline:filter', () => {
    telemetryController?.update(state.state);
    if (state.timelineFilter === 'diff' && !state.state.diff) ensureDiff(true);
  });
  state.on('filters:cve', () => {
    if (state.activeTab?.type === 'cve') paneControllers.primary?.syncControls?.();
    if (state.splitTab?.type === 'cve') paneControllers.split?.syncControls?.();
  });
  for (const event of ['tabs:update', 'tabs:activate', 'tabs:close', 'split:open', 'split:close', 'split:swap']) {
    state.on(event, () => {
      renderTabs();
      renderPanes();
    });
  }
  state.on('toast:add', () => renderToasts());
  state.on('toast:remove', () => renderToasts());
  state.on('toast:clear', () => renderToasts());
}

/* ── Boot ───────────────────────────────────────────────────────────────── */

function startTimers() {
  window.clearInterval(clockTimer);
  window.clearInterval(scanTimer);
  window.clearInterval(healthTimer);
  renderClock();
  clockTimer = window.setInterval(renderClock, 1000);
  scanTimer = window.setInterval(() => {
    if (document.visibilityState === 'visible') refreshScans({ quiet: true });
  }, 6000);
  healthTimer = window.setInterval(() => {
    if (document.visibilityState === 'visible') refreshHealth();
  }, 25000);
}

async function boot() {
  if (booted) return;
  booted = true;
  initI18n();
  telemetryDeck = $('#telemetry-deck');
  if (window.innerWidth <= 1280) state.toggleInspector(true);
  if (window.innerWidth <= 1080) state.toggleVault(true);
  applyShell();
  renderTabs();
  renderToasts();
  renderClock();

  inspector = new InspectorView($('#inspector'), {
    state,
    onSelect: selectEntity,
    onOpenDossier: () => {
      const selection = state.selection;
      if (!selection) return;
      if (selection.kind === 'cve') {
        const item = resolveCvePayload(selection.item) || selection.item;
        if (item) openCveDossier(item);
      } else {
        openAssetDossier(selection.kind, selection.key, selection.item);
      }
    },
    onRunAi: (scanId) => runAi(scanId),
    onToast: toast
  });

  vault = new VaultExplorer($('#vault'), {
    state,
    onSelectScan: selectScanById,
    onRefresh: () => refreshScans(),
    onSelect: selectEntity,
    onOpen: (node) => {
      if (node.kind === 'cve') openCveDossier(node.item);
      else openAssetDossier(node.kind, node.key, node.item);
    },
    toast
  });

  newScan = new NewScanController({
    state,
    api,
    onCreated: async (scan) => {
      await refreshScans({ quiet: true });
      if (scan?.id && scan.status === 'completed') {
        const current = state.state.scans.find((entry) => entry.id === scan.id);
        if (current) {
          state.selectScan(current);
          await handleScanSelection(current);
        }
      }
    },
    onRefreshScans: () => refreshScans({ quiet: true }),
    onToast: toast
  });

  palette = new CommandPalette($('#command-palette'), {
    state,
    api,
    onAction: (action, value) => {
      if (action === 'new-scan') newScan.open();
      else if (action === 'view') activateView(value);
      else if (action === 'report') openReportAction();
      else if (action === 'refresh') refreshActiveView();
      else if (action === 'toggle-inspector') state.toggleInspector();
    },
    onSelectScan: (scanId) => selectScanById(scanId),
    onOpenAsset: async (asset) => {
      if (asset.scan_id && asset.scan_id !== state.currentScanId) {
        await selectScanById(asset.scan_id);
        await loadScanBundle();
      }
      const model = buildVaultModel(
        state.state.assets,
        state.state.vulnerabilities?.items || [],
        state.currentScan
      );
      const entity = resolveEntity(state.state, { kind: asset.kind, key: asset.value }, model);
      if (entity) {
        selectEntity(entity.kind, entity.key, entity.item, { source: 'palette' });
      } else {
        toast('Asset is not present in the active scan', 'warning');
      }
    },
    onOpenCve: (cve) => openCveDossier(cve),
    onToast: toast
  });

  telemetryController = mountTelemetryDeck(telemetryDeck, {
    state,
    api,
    onSelect: (kind, key, item, meta) => selectEntity(kind, key, item, meta),
    onOpen: (target) => {
      if (target?.kind === 'technology' || target?.kind === 'service') {
        openAssetDossier(target.kind, target.key, target.item);
      } else if (target?.type === 'cve-detail') {
        const item = resolveCvePayload(target.cve || target.item);
        if (item) openCveDossier(item);
      }
    },
    toast
  });

  bindChrome();
  subscribe();
  state.ensureMainTabs();
  renderTabs();
  renderChrome();
  renderToasts();
  applyShell();
  vault.render();
  inspector.render();
  telemetryController.update(state.state);
  hydrateIcons();

  await refreshHealth();
  await refreshScans();
  if (state.currentScanId && (!state.state.assets || !state.state.vulnerabilities)) {
    await handleScanSelection(state.currentScan);
  } else {
    await renderPanes();
  }
  startTimers();

  document.body.classList.remove('is-booting');
  document.body.classList.add('is-ready');
  $('#boot-screen')?.classList.add('is-hidden');
  window.__TWILIGHT_BOOTED__ = true;
}

function failBoot(error) {
  window.__BOOT_ERROR__ = `${error?.name || 'Error'}: ${error?.message || error}`;
  console.error('Twilight Eye boot failed', error);
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', () => boot().catch(failBoot), { once: true });
} else {
  boot().catch(failBoot);
}
