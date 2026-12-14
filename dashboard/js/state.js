/**
 * Twilight Eye · Workspace store
 * ----------------------------------------------------------------------------
 * Single observable state container for the light DAW dashboard. It owns
 * scans, resources, tabs, split view, selection, inspector context, filters,
 * New Scan progress, Operator HUD media, command palette and toasts.
 *
 * UI modules never mutate this object directly: they call actions so listeners
 * receive deterministic events and the persisted workspace preferences stay in
 * sync with the running interface.
 */

export const APP_VERSION = '1.0.0';
export const STORAGE_KEY = 'twilight.daw.workspace.v1';
export const MAX_TABS = 16;
export const MAX_TOASTS = 6;

export const SCAN_STAGES = Object.freeze([
  Object.freeze({ id: 'recon', label: 'RECON', port: 'CT' }),
  Object.freeze({ id: 'dns', label: 'DNS', port: '53' }),
  Object.freeze({ id: 'probe', label: 'PROBE', port: '80/443' }),
  Object.freeze({ id: 'fingerprint', label: 'FINGERPRINT', port: 'CPE' }),
  Object.freeze({ id: 'posture', label: 'POSTURE', port: 'CFG' }),
  Object.freeze({ id: 'intel', label: 'INTEL', port: 'CVE' })
]);

export const MAIN_VIEWS = Object.freeze(['telemetry', 'graph', 'cve', 'osint', 'diff', 'ai']);

export const VIEW_META = Object.freeze({
  telemetry: Object.freeze({
    id: 'telemetry',
    index: '01',
    title: '01_TELEMETRY_DECK',
    label: 'TELEMETRY DECK',
    short: 'DECK',
    icon: 'audio-waveform',
    closable: false
  }),
  graph: Object.freeze({
    id: 'graph',
    index: '02',
    title: '02_ASSET_VECTOR',
    label: 'ASSET VECTOR',
    short: 'VECTOR',
    icon: 'share-2',
    closable: false
  }),
  cve: Object.freeze({
    id: 'cve',
    index: '03',
    title: '03_CVE_GLOBAL',
    label: 'CVE GLOBAL',
    short: 'CVE',
    icon: 'shield-alert',
    closable: false
  }),
  osint: Object.freeze({
    id: 'osint',
    index: '04',
    title: '04_OSINT_ARCHIVE',
    label: 'OSINT ARCHIVE',
    short: 'OSINT',
    icon: 'archive',
    closable: false
  }),
  diff: Object.freeze({
    id: 'diff',
    index: '05',
    title: '05_SCAN_DIFF',
    label: 'SCAN DIFF',
    short: 'DIFF',
    icon: 'git-compare',
    closable: false
  }),
  ai: Object.freeze({
    id: 'ai',
    index: '06',
    title: '06_AI_ORACLE',
    label: 'AI ORACLE',
    short: 'ORACLE',
    icon: 'sparkles',
    closable: false
  })
});

export const TIMELINE_FILTERS = Object.freeze([
  Object.freeze({ id: 'all', label: 'ALL', hotkey: 'Q' }),
  Object.freeze({ id: 'kev', label: 'KEV', hotkey: 'W' }),
  Object.freeze({ id: 'crit', label: 'CRIT', hotkey: 'E' }),
  Object.freeze({ id: 'high', label: 'HIGH', hotkey: 'R' }),
  Object.freeze({ id: 'med', label: 'MED', hotkey: 'T' }),
  Object.freeze({ id: 'epss', label: 'EPSS>10%', hotkey: 'Y' }),
  Object.freeze({ id: 'ai', label: 'AI_CONFIRMED', hotkey: 'U' }),
  Object.freeze({ id: 'diff', label: 'DIFF', hotkey: 'I' })
]);

export const DEFAULT_CVE_FILTERS = Object.freeze({
  query: '',
  severities: Object.freeze([]),
  kev: false,
  epss: false,
  aiConfirmed: false,
  includeUnversioned: false,
  epssSpike: false,
  scoreConflict: false,
  minTri: 0,
  scope: 'scan',
  page: 1,
  pageSize: 25,
  sort: 'tri',
  mode: 'local',
  view: 'catalog'
});

export const DEFAULT_GRAPH_SETTINGS = Object.freeze({
  mode: 'global',
  depth: 2,
  showIp: true,
  showSafe: true,
  cveOnly: false,
  layout: 'hierarchy',
  physics: true,
  highlight: true,
  freeze: false,
  repulsion: 16000,
  linkLength: 90,
  gravity: 0.18,
  nodeScale: 1,
  labelZoom: 0.85,
  dependencies: false
});

export const DEFAULT_HEALTH = Object.freeze({
  status: 'pending',
  database: 'unknown',
  version: APP_VERSION,
  app: 'Twilight Eye',
  counts: Object.freeze({}),
  latencyMs: null,
  checkedAt: null,
  error: null
});

function mainTab(type) {
  const meta = VIEW_META[type];
  return {
    id: type,
    type,
    title: meta.title,
    label: meta.label,
    index: meta.index,
    icon: meta.icon,
    pinned: true,
    closable: false,
    scanId: null,
    payload: null
  };
}

export function createMainTabs() {
  return MAIN_VIEWS.map((type) => mainTab(type));
}

export const DEFAULT_HUD = Object.freeze({
  mediaUrl: '/assets/operator.gif',
  mediaVersion: null,
  uploadStatus: 'idle',
  uploadError: null,
  dragActive: false,
  sourceFormat: null,
  bytes: null,
  updatedAt: null,
  status: 'IDLE',
  startedAt: null,
  elapsedMs: 0,
  rate: 0
});

/* ── Generic helpers ─────────────────────────────────────────────────────── */

export function clamp(value, min, max) {
  const number = Number(value);
  if (!Number.isFinite(number)) return min;
  return Math.min(max, Math.max(min, number));
}

export function uniqueId(prefix = 'id') {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return `${prefix}-${crypto.randomUUID()}`;
  }
  return `${prefix}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
}

export function debounce(fn, wait = 180) {
  let timer = null;
  const wrapped = (...args) => {
    if (timer) window.clearTimeout(timer);
    timer = window.setTimeout(() => {
      timer = null;
      fn(...args);
    }, wait);
  };
  wrapped.cancel = () => {
    if (timer) window.clearTimeout(timer);
    timer = null;
  };
  return wrapped;
}

export function throttle(fn, wait = 120) {
  let last = 0;
  let timer = null;
  return (...args) => {
    const now = Date.now();
    const remaining = wait - (now - last);
    if (remaining <= 0) {
      last = now;
      fn(...args);
      return;
    }
    if (timer) return;
    timer = window.setTimeout(() => {
      timer = null;
      last = Date.now();
      fn(...args);
    }, remaining);
  };
}

export function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

export function isEditableTarget(target) {
  if (!target || !(target instanceof Element)) return false;
  return Boolean(
    target.closest(
      'input, textarea, select, [contenteditable="true"], [contenteditable=""], [role="textbox"]'
    )
  );
}

export function severityRank(severity) {
  switch (normalizeSeverity(severity)) {
    case 'critical':
      return 4;
    case 'high':
      return 3;
    case 'medium':
      return 2;
    case 'low':
      return 1;
    default:
      return 0;
  }
}

export function normalizeSeverity(severity) {
  const value = String(severity || 'none').toLowerCase();
  if (value === 'crit') return 'critical';
  if (value === 'med') return 'medium';
  if (['critical', 'high', 'medium', 'low'].includes(value)) return value;
  return 'none';
}

export function severityLabel(severity) {
  return normalizeSeverity(severity).toUpperCase();
}

export function severityClass(severity) {
  return `is-${normalizeSeverity(severity)}`;
}

export function normalizeEpss(probability) {
  const value = Number(probability);
  if (!Number.isFinite(value) || value <= 0) return 0;
  if (value >= 0.5) return 1;
  if (value >= 0.1) return 0.8;
  if (value >= 0.01) return 0.5;
  if (value >= 0.001) return 0.25;
  return 0.1;
}

export function normalizeCvss(score) {
  const value = Number(score);
  if (!Number.isFinite(value)) return 0;
  return clamp(value, 0, 10) / 10;
}

export function riskBreakdown(cvss, epss, kev, exposure = 'external', epssSpike = false) {
  const cvssN = normalizeCvss(cvss);
  const epssN = normalizeEpss(epss);
  const kevWeight = kev ? 1 : 0;
  const multiplier = exposure === 'internal' ? 0.6 : 1.1;
  const weighted = 0.45 * cvssN + 0.25 * epssN + 0.3 * kevWeight;
  const raw = 10 * weighted * multiplier;
  let tri = clamp(raw, 0, 10);
  if (kev) tri = Math.max(tri, 8);
  if (epssSpike) tri = clamp(tri + 0.5, 0, 10);
  tri = Math.round(tri * 100) / 100;
  return {
    cvssN,
    epssN,
    kevWeight,
    weighted,
    multiplier,
    raw,
    tri,
    epssSpike: Boolean(epssSpike),
    epssSpikeBonus: epssSpike ? 0.5 : 0,
    kevFloor: Boolean(kev),
    severity: severityLabel(
      tri >= 9 ? 'critical' : tri >= 7 ? 'high' : tri >= 4 ? 'medium' : tri > 0 ? 'low' : 'none'
    ).toLowerCase(),
    kevFloor: Boolean(kev && tri >= 8)
  };
}

export function riskColor(score) {
  const value = clamp(score, 0, 10);
  if (value >= 9) return '#E91E63';
  if (value >= 7) return '#FF2E93';
  if (value >= 4) return '#B46A86';
  if (value > 0) return '#6F6F74';
  return '#BDBDC2';
}

export function triColor(score) {
  const value = clamp(score, 0, 10);
  if (value >= 8) return '#141414';
  if (value >= 6) return '#E91E63';
  if (value >= 4) return '#FF2E93';
  return '#6F6F74';
}

export function formatDate(value, options = {}) {
  if (!value) return '—';
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return new Intl.DateTimeFormat('ru-RU', {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    ...options
  }).format(date);
}

export function formatDateShort(value) {
  if (!value) return '—';
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return new Intl.DateTimeFormat('ru-RU', {
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit'
  }).format(date);
}

export function formatRelativeTime(value) {
  if (!value) return '—';
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  const diff = Date.now() - date.getTime();
  const minutes = Math.round(diff / 60_000);
  if (Math.abs(minutes) < 1) return 'just now';
  if (Math.abs(minutes) < 60) return `${minutes}m ago`;
  const hours = Math.round(minutes / 60);
  if (Math.abs(hours) < 48) return `${hours}h ago`;
  return formatDateShort(date);
}

export function formatNumber(value, digits = 1) {
  const number = Number(value);
  if (!Number.isFinite(number)) return '—';
  return new Intl.NumberFormat('en-US', {
    minimumFractionDigits: digits,
    maximumFractionDigits: digits
  }).format(number);
}

export function formatPercent(value, digits = 1) {
  const number = Number(value);
  if (!Number.isFinite(number)) return '—';
  const normalized = number <= 1 ? number * 100 : number;
  return `${formatNumber(normalized, digits)}%`;
}

export function formatBytes(bytes) {
  const number = Number(bytes);
  if (!Number.isFinite(number) || number <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  const exponent = Math.min(Math.floor(Math.log(number) / Math.log(1024)), units.length - 1);
  return `${formatNumber(number / 1024 ** exponent, exponent === 0 ? 0 : 1)} ${units[exponent]}`;
}

export function formatDuration(milliseconds) {
  const total = Math.max(0, Math.floor(Number(milliseconds || 0) / 1000));
  const hours = Math.floor(total / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const seconds = total % 60;
  if (hours > 0) {
    return [hours, minutes, seconds].map((part) => String(part).padStart(2, '0')).join(':');
  }
  return [minutes, seconds].map((part) => String(part).padStart(2, '0')).join(':');
}

export function formatDurationCompact(seconds) {
  const value = Number(seconds);
  if (!Number.isFinite(value)) return '—';
  if (value < 60) return `${formatNumber(value, value < 10 ? 1 : 0)}s`;
  return formatDuration(value * 1000);
}

export function stageLabel(stage) {
  const normalized = String(stage || '').toLowerCase();
  return SCAN_STAGES.find((entry) => entry.id === normalized)?.label || String(stage || 'IDLE').toUpperCase();
}

export function stageIndex(stage) {
  const normalized = String(stage || '').toLowerCase();
  return SCAN_STAGES.findIndex((entry) => entry.id === normalized);
}

export function stageProgress(input = {}) {
  const scan = input?.scan || input || {};
  const status = String(scan.status || input.status || '').toLowerCase();
  const stage = String(scan.stats?.stage || input.stage || '').toLowerCase();
  if (status === 'completed') return 100;
  const index = stageIndex(stage);
  if (status === 'failed') return Math.max(5, index >= 0 ? (index + 1) * 14 : 5);
  if (status === 'queued' || status === 'pending') return 2;
  if (status === 'running') {
    if (index < 0) return 8;
    return Math.min(96, 8 + ((index + 1) / SCAN_STAGES.length) * 82);
  }
  return index >= 0 ? (index / SCAN_STAGES.length) * 100 : 0;
}

export function summarizeRisk(items = []) {
  const source = Array.isArray(items) ? items : [];
  const suppressedStatuses = new Set(['false_positive', 'patched']);
  const summary = {
    total: source.length,
    activeTotal: 0,
    suppressed: 0,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    none: 0,
    kev: 0,
    epssHigh: 0,
    aiConfirmed: 0,
    maxTri: 0,
    avgTri: 0
  };
  let activeTriTotal = 0;
  for (const item of source) {
    const suppressed = suppressedStatuses.has(String(item?.triage_status || 'open').toLowerCase());
    if (suppressed) {
      summary.suppressed += 1;
      continue;
    }
    summary.activeTotal += 1;
    const severity = normalizeSeverity(item?.severity || item?.tri_severity);
    summary[severity] = (summary[severity] || 0) + 1;
    if (item?.kev) summary.kev += 1;
    if (Number(item?.epss) >= 0.1) summary.epssHigh += 1;
    if (item?.ai_applicable === true || item?.ai_verdict === 'confirmed') summary.aiConfirmed += 1;
    const tri = Number(item?.tri) || 0;
    summary.maxTri = Math.max(summary.maxTri, tri);
    activeTriTotal += tri;
  }
  summary.maxTri = Math.round(summary.maxTri * 10) / 10;
  summary.avgTri = summary.activeTotal
    ? Math.round((activeTriTotal / summary.activeTotal) * 10) / 10
    : 0;
  return summary;
}

export function tabTitleFor(tab = {}, scan = null) {
  const type = tab.type || tab.id;
  if (VIEW_META[type]) return VIEW_META[type].title;
  if (type === 'asset') {
    return `ASSET · ${tab.label || tab.payload?.label || tab.payload?.item?.label || tab.payload?.name || 'DOSSIER'}`;
  }
  if (type === 'cve-detail') {
    return tab.payload?.cve_id || tab.label || 'CVE DOSSIER';
  }
  if (type === 'report') {
    return `REPORT · ${scan?.target || tab.payload?.target || 'SCAN'}`;
  }
  return tab.title || String(type || 'TAB').toUpperCase().replaceAll('_', ' ');
}

export function tabIdFor(tab = {}) {
  const type = tab.type || 'view';
  if (VIEW_META[type]) return type;
  const key = tab.key ?? tab.payload?.id ?? tab.payload?.cve_id ?? tab.label ?? uniqueId(type);
  return `${type}:${String(key)}`;
}

export function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  anchor.rel = 'noopener';
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1_500);
}

export async function copyText(value) {
  const text = String(value ?? '');
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    /* Fall through to the textarea selection path. */
  }
  const area = document.createElement('textarea');
  area.value = text;
  area.setAttribute('readonly', '');
  area.style.position = 'fixed';
  area.style.opacity = '0';
  document.body.appendChild(area);
  area.select();
  const ok = document.execCommand('copy');
  area.remove();
  return ok;
}

/* ── Persistence helpers ─────────────────────────────────────────────────── */

function readStorage() {
  if (typeof window === 'undefined') return null;
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

function writeStorage(payload) {
  if (typeof window === 'undefined') return;
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(payload));
  } catch {
    /* Privacy mode can disable storage; the live workspace still works. */
  }
}

function clearStorage() {
  if (typeof window === 'undefined') return;
  try {
    window.localStorage.removeItem(STORAGE_KEY);
  } catch {
    /* Ignore storage failures. */
  }
}

function mergeObject(defaults, value) {
  const merged = { ...defaults };
  if (!value || typeof value !== 'object') return merged;
  for (const [key, defaultValue] of Object.entries(defaults)) {
    const incoming = value[key];
    if (typeof defaultValue === 'boolean') merged[key] = Boolean(incoming ?? defaultValue);
    else if (typeof defaultValue === 'number') merged[key] = clamp(incoming ?? defaultValue, 0, 1_000_000);
    else if (Array.isArray(defaultValue)) merged[key] = Array.isArray(incoming) ? incoming.slice() : defaultValue.slice();
    else if (incoming !== undefined && incoming !== null) merged[key] = incoming;
  }
  return merged;
}

/* ── Store ───────────────────────────────────────────────────────────────── */

export class WorkspaceStore {
  constructor() {
    this._listeners = new Map();
    this._toastTimers = new Map();
    this._state = this._defaultState();
    const saved = readStorage();
    this._restore(saved);
    if (!saved && typeof window !== 'undefined') {
      if (window.innerWidth <= 1280) this._state.inspectorCollapsed = true;
      if (window.innerWidth <= 1080) this._state.vaultCollapsed = true;
    }
  }

  _defaultState() {
    return {
      health: { ...DEFAULT_HEALTH },
      scans: [],
      scansTotal: 0,
      currentScanId: null,
      currentScan: null,
      assets: null,
      vulnerabilities: null,
      osint: null,
      catalog: null,
      graph: null,
      diff: null,
      ai: null,
      forecast: null,
      forecastFocus: null,
      chat: {
        scanId: null,
        messages: [],
        loading: false,
        error: null,
        autoFilter: true
      },
      aiFilter: null,
      reportMarkdown: '',
      selection: null,
      inspectorTab: 'properties',
      vaultCollapsed: false,
      inspectorCollapsed: false,
      cveFilters: { ...DEFAULT_CVE_FILTERS, severities: [] },
      vaultQuery: '',
      timelineFilter: 'all',
      graphSettings: { ...DEFAULT_GRAPH_SETTINGS },
      tabs: createMainTabs(),
      activeTabId: 'telemetry',
      splitTabId: null,
      palette: {
        open: false,
        query: '',
        scope: 'all',
        selectedIndex: 0,
        results: null,
        loading: false
      },
      newScan: {
        open: false,
        target: '',
        exposure: 'external',
        deep: false,
        brute: false,
        useAi: false,
        status: 'idle',
        stage: '',
        progress: 0,
        message: '',
        scanId: null,
        error: null
      },
      hud: { ...DEFAULT_HUD },
      loading: {
        scans: false,
        scan: false,
        assets: false,
        vulnerabilities: false,
        catalog: false,
        graph: false,
        diff: false,
        ai: false,
        forecast: false,
        report: false,
        search: false,
        hud: false
      },
      errors: {},
      toasts: [],
      lastUpdated: null
    };
  }

  /* ── Events / persistence ─────────────────────────────────────────────── */

  on(event, handler) {
    if (typeof handler !== 'function') return () => {};
    if (!this._listeners.has(event)) this._listeners.set(event, new Set());
    this._listeners.get(event).add(handler);
    return () => this.off(event, handler);
  }

  off(event, handler) {
    this._listeners.get(event)?.delete(handler);
  }

  subscribe(handler) {
    return this.on('change', handler);
  }

  _emit(event, detail = null) {
    const listeners = this._listeners.get(event);
    if (listeners) {
      for (const handler of Array.from(listeners)) {
        try {
          handler(this._state, detail);
        } catch (error) {
          console.error(`Twilight state listener failed for "${event}"`, error);
        }
      }
    }
    if (event !== 'change') {
      const changeListeners = this._listeners.get('change');
      if (changeListeners) {
        for (const handler of Array.from(changeListeners)) {
          try {
            handler(this._state, { event, detail });
          } catch (error) {
            console.error('Twilight change listener failed', error);
          }
        }
      }
    }
  }

  _persist() {
    writeStorage({
      currentScanId: this._state.currentScanId,
      activeTabId: this._state.activeTabId,
      vaultCollapsed: this._state.vaultCollapsed,
      inspectorCollapsed: this._state.inspectorCollapsed,
      inspectorTab: this._state.inspectorTab,
      cveFilters: this._state.cveFilters,
      graphSettings: this._state.graphSettings,
      timelineFilter: this._state.timelineFilter,
      hudVersion: this._state.hud.mediaVersion
    });
  }

  _restore(saved) {
    if (!saved) return;
    const state = this._state;
    if (typeof saved.currentScanId === 'string') state.currentScanId = saved.currentScanId;
    if (typeof saved.vaultCollapsed === 'boolean') state.vaultCollapsed = saved.vaultCollapsed;
    if (typeof saved.inspectorCollapsed === 'boolean') state.inspectorCollapsed = saved.inspectorCollapsed;
    if (['properties', 'backlinks', 'ai', 'chat'].includes(saved.inspectorTab)) {
      state.inspectorTab = saved.inspectorTab;
    }
    if (MAIN_VIEWS.includes(saved.activeTabId)) state.activeTabId = saved.activeTabId;
    if (saved.cveFilters && typeof saved.cveFilters === 'object') {
      state.cveFilters = mergeObject(DEFAULT_CVE_FILTERS, saved.cveFilters);
      state.cveFilters.severities = Array.isArray(saved.cveFilters.severities)
        ? saved.cveFilters.severities.map(normalizeSeverity).filter((item) => item !== 'none')
        : [];
    }
    if (saved.graphSettings && typeof saved.graphSettings === 'object') {
      state.graphSettings = mergeObject(DEFAULT_GRAPH_SETTINGS, saved.graphSettings);
      if (!['hierarchy', 'patchbay', 'orbit'].includes(state.graphSettings.layout)) {
        state.graphSettings.layout = 'hierarchy';
      }
    }
    if (TIMELINE_FILTERS.some((item) => item.id === saved.timelineFilter)) {
      state.timelineFilter = saved.timelineFilter;
    }
    if (saved.hudVersion) {
      state.hud.mediaVersion = String(saved.hudVersion);
      state.hud.mediaUrl = `/assets/operator.gif?v=${encodeURIComponent(String(saved.hudVersion))}`;
    }
  }

  _commit(event, detail = null) {
    this._state.lastUpdated = Date.now();
    this._persist();
    this._emit(event, detail);
  }

  /* ── Public getters ───────────────────────────────────────────────────── */

  get state() {
    return this._state;
  }

  get currentScanId() {
    return this._state.currentScanId;
  }

  get currentScan() {
    return this._state.currentScan;
  }

  get currentTarget() {
    return this._state.currentScan?.target || '';
  }

  get activeTab() {
    return this._state.tabs.find((tab) => tab.id === this._state.activeTabId) || null;
  }

  get splitTab() {
    if (!this._state.splitTabId) return null;
    return this._state.tabs.find((tab) => tab.id === this._state.splitTabId) || null;
  }

  get selection() {
    return this._state.selection;
  }

  get health() {
    return this._state.health;
  }

  get loading() {
    return this._state.loading;
  }

  get errors() {
    return this._state.errors;
  }

  get isVaultCollapsed() {
    return this._state.vaultCollapsed;
  }

  get isInspectorCollapsed() {
    return this._state.inspectorCollapsed;
  }

  get hasScan() {
    return Boolean(this._state.currentScanId);
  }

  /* ── Health ───────────────────────────────────────────────────────────── */

  setHealth(payload, { latencyMs = null, error = null } = {}) {
    const data = payload && typeof payload === 'object' ? payload : {};
    this._state.health = {
      ...DEFAULT_HEALTH,
      ...data,
      counts: data.counts && typeof data.counts === 'object' ? data.counts : {},
      status: error ? 'offline' : data.status || 'ok',
      latencyMs,
      checkedAt: Date.now(),
      error: error ? String(error) : null
    };
    this._commit('health:update', { health: this._state.health });
  }

  setHealthError(message) {
    this._state.health = {
      ...this._state.health,
      status: 'offline',
      database: 'unavailable',
      error: String(message || 'API unavailable'),
      checkedAt: Date.now()
    };
    this._commit('health:update', { health: this._state.health });
  }

  /* ── Scans and resources ──────────────────────────────────────────────── */

  setScans(items, total = null) {
    const scans = Array.isArray(items) ? items.filter((item) => item && item.id) : [];
    this._state.scans = scans;
    this._state.scansTotal = Number.isFinite(Number(total)) ? Number(total) : scans.length;
    if (this._state.currentScanId) {
      const latest = scans.find((scan) => scan.id === this._state.currentScanId);
      if (latest) this._state.currentScan = latest;
      else this._state.currentScan = null;
    }
    this._state.lastUpdated = Date.now();
    this._persist();
    this._emit('scans:update', { scans, total: this._state.scansTotal });
    this._emit('change', { event: 'scans:update', detail: { scans } });
  }

  ensureScanSelection(preferredId = null) {
    const scans = this._state.scans;
    if (!scans.length) {
      if (this._state.currentScanId) this.clearScanSelection();
      return null;
    }
    if (this._state.currentScanId && scans.some((scan) => scan.id === this._state.currentScanId)) {
      return this._state.currentScan;
    }
    const preferred = scans.find((scan) => scan.id === preferredId);
    const completed = scans.find((scan) => scan.status === 'completed');
    return this.selectScan(preferred || completed || scans[0]);
  }

  selectScan(scanOrId, { resetData = true } = {}) {
    const scan =
      typeof scanOrId === 'string'
        ? this._state.scans.find((item) => item.id === scanOrId) || null
        : scanOrId;
    if (!scan?.id) return null;
    const previous = this._state.currentScanId;
    this._state.currentScanId = scan.id;
    this._state.currentScan = scan;
    if (previous && previous !== scan.id && resetData) {
      this._clearScanData();
      this._state.selection = null;
      this._state.splitTabId = null;
      this._closeAuxiliaryTabs();
      if (!VIEW_META[this.activeTab?.type]) this._state.activeTabId = 'telemetry';
    }
    this._commit('scan:select', { scan, previous });
    return scan;
  }

  updateScan(scan) {
    if (!scan?.id) return null;
    const index = this._state.scans.findIndex((item) => item.id === scan.id);
    if (index >= 0) this._state.scans[index] = { ...this._state.scans[index], ...scan };
    if (this._state.currentScanId === scan.id) {
      this._state.currentScan = { ...(this._state.currentScan || {}), ...scan };
    }
    this._commit('scan:update', { scan });
    return this._state.currentScan;
  }

  clearScanSelection() {
    this._state.currentScanId = null;
    this._state.currentScan = null;
    this._clearScanData();
    this._state.selection = null;
    this._state.splitTabId = null;
    this._closeAuxiliaryTabs();
    this._state.activeTabId = 'telemetry';
    this._commit('scan:clear', null);
  }

  _isCurrentScan(scanId) {
    if (!scanId) return true;
    if (!this._state.currentScanId) return false;
    return scanId === this._state.currentScanId;
  }

  setAssets(data, scanId = null) {
    if (!this._isCurrentScan(scanId)) return false;
    this._state.assets = data || null;
    this._commit('assets:update', { data, scanId: this._state.currentScanId });
    return true;
  }

  setVulnerabilities(data, scanId = null) {
    if (!this._isCurrentScan(scanId)) return false;
    this._state.vulnerabilities = data || null;
    this._commit('vulnerabilities:update', { data, scanId: this._state.currentScanId });
    return true;
  }

  setOsint(data, scanId = null) {
    if (!this._isCurrentScan(scanId)) return false;
    this._state.osint = data || null;
    this._commit('osint:update', { data, scanId: this._state.currentScanId });
    return true;
  }

  setCatalog(data, scanId = null) {
    if (!this._isCurrentScan(scanId)) return false;
    this._state.catalog = data || null;
    this._commit('catalog:update', { data, scanId: this._state.currentScanId });
    return true;
  }

  setGraph(data, scanId = null) {
    if (!this._isCurrentScan(scanId)) return false;
    this._state.graph = data || null;
    this._commit('graph:update', { data, scanId: this._state.currentScanId });
    return true;
  }

  setDiff(data, scanId = null) {
    if (!this._isCurrentScan(scanId)) return false;
    this._state.diff = data || null;
    this._commit('diff:update', { data, scanId: this._state.currentScanId });
    return true;
  }

  setAi(data, scanId = null) {
    if (!this._isCurrentScan(scanId)) return false;
    this._state.ai = data || null;
    this._commit('ai:update', { data, scanId: this._state.currentScanId });
    return true;
  }

  setForecast(data, scanId = null) {
    if (!this._isCurrentScan(scanId)) return false;
    this._state.forecast = data || null;
    this._commit('forecast:update', { data, scanId: this._state.currentScanId });
    return true;
  }

  setForecastFocus(pathId) {
    this._state.forecastFocus = pathId ? String(pathId) : null;
    this._commit('forecast:focus', { pathId: this._state.forecastFocus });
  }

  setChat(data, scanId = null) {
    const key = scanId || this._state.currentScanId || '0';
    this._state.chat = {
      ...this._state.chat,
      scanId: String(key),
      messages: Array.isArray(data?.messages) ? data.messages : this._state.chat.messages,
      error: data?.error ?? null,
      loading: false
    };
    this._commit('chat:update', { chat: this._state.chat });
    return true;
  }

  appendChatMessage(message) {
    if (!message) return;
    this._state.chat = {
      ...this._state.chat,
      messages: [...(this._state.chat.messages || []), message]
    };
    this._commit('chat:update', { chat: this._state.chat });
  }

  setChatLoading(value) {
    this._state.chat = { ...this._state.chat, loading: Boolean(value) };
    this._commit('chat:loading', { loading: Boolean(value) });
  }

  setChatError(message) {
    this._state.chat = { ...this._state.chat, error: message ? String(message) : null };
    this._commit('chat:update', { chat: this._state.chat });
  }

  setChatAutoFilter(value) {
    this._state.chat = { ...this._state.chat, autoFilter: Boolean(value) };
    this._commit('chat:auto-filter', { autoFilter: Boolean(value) });
  }

  setAiFilter(filter) {
    this._state.aiFilter = filter || null;
    this._commit('ai-filter:update', { filter: this._state.aiFilter });
  }

  clearAiFilter() {
    this._state.aiFilter = null;
    this._commit('ai-filter:clear', null);
  }

  setReport(markdown, scanId = null) {
    if (!this._isCurrentScan(scanId)) return false;
    this._state.reportMarkdown = String(markdown || '');
    this._commit('report:update', {
      markdown: this._state.reportMarkdown,
      scanId: this._state.currentScanId
    });
    return true;
  }

  _clearScanData() {
    this._state.assets = null;
    this._state.vulnerabilities = null;
    this._state.osint = null;
    this._state.catalog = null;
    this._state.graph = null;
    this._state.diff = null;
    this._state.ai = null;
    this._state.forecast = null;
    this._state.forecastFocus = null;
    this._state.chat = {
      scanId: null,
      messages: [],
      loading: false,
      error: null,
      autoFilter: this._state.chat?.autoFilter !== false
    };
    this._state.aiFilter = null;
    this._state.reportMarkdown = '';
    this._state.errors = {};
  }

  /* ── Selection and inspector ──────────────────────────────────────────── */

  select(kind, key, item = null, { source = '' } = {}) {
    this._state.selection = {
      kind: String(kind || 'entity'),
      key: String(key ?? ''),
      item,
      source,
      at: Date.now()
    };
    this._commit('selection:update', { selection: this._state.selection });
    return this._state.selection;
  }

  clearSelection() {
    this._state.selection = null;
    this._commit('selection:clear', null);
  }

  setInspectorTab(tab) {
    if (!['properties', 'backlinks', 'ai', 'chat'].includes(tab)) return;
    this._state.inspectorTab = tab;
    this._commit('inspector:tab', { tab });
  }

  toggleVault(force = null) {
    this._state.vaultCollapsed =
      typeof force === 'boolean' ? force : !this._state.vaultCollapsed;
    this._commit('vault:toggle', { collapsed: this._state.vaultCollapsed });
  }

  toggleInspector(force = null) {
    this._state.inspectorCollapsed =
      typeof force === 'boolean' ? force : !this._state.inspectorCollapsed;
    this._commit('inspector:toggle', { collapsed: this._state.inspectorCollapsed });
  }

  setVaultQuery(query) {
    this._state.vaultQuery = String(query || '');
    this._commit('vault:query', { query: this._state.vaultQuery });
  }

  /* ── Filters ──────────────────────────────────────────────────────────── */

  setCveFilter(key, value) {
    if (!(key in DEFAULT_CVE_FILTERS)) return;
    const filters = { ...this._state.cveFilters, [key]: value };
    if (key !== 'page') filters.page = 1;
    this._state.cveFilters = filters;
    this._commit('filters:cve', { filters });
  }

  applyCveFilters(patch = {}, { reset = false } = {}) {
    const base = reset
      ? { ...DEFAULT_CVE_FILTERS, severities: [] }
      : { ...DEFAULT_CVE_FILTERS, ...this._state.cveFilters, severities: [] };
    const next = { ...base, ...(patch || {}) };
    next.page = 1;
    next.severities = Array.isArray(next.severities)
      ? next.severities.map((item) => String(item).toLowerCase())
      : [];
    this._state.cveFilters = next;
    this._commit('filters:cve', { filters: next });
  }

  toggleCveSeverity(severity) {
    const normalized = normalizeSeverity(severity);
    if (normalized === 'none') return;
    const current = new Set(this._state.cveFilters.severities);
    if (current.has(normalized)) current.delete(normalized);
    else current.add(normalized);
    this._state.cveFilters = {
      ...this._state.cveFilters,
      severities: Array.from(current),
      page: 1
    };
    this._commit('filters:cve', { filters: this._state.cveFilters });
  }

  resetCveFilters() {
    this._state.cveFilters = { ...DEFAULT_CVE_FILTERS, severities: [] };
    this._commit('filters:cve', { filters: this._state.cveFilters });
  }

  cveApiFilters() {
    const filters = this._state.cveFilters;
    return {
      scan_id: filters.scope === 'all' ? null : this._state.currentScanId,
      q: filters.query || null,
      severity: filters.severities.length ? filters.severities.join(',') : null,
      kev: filters.kev || null,
      min_tri: filters.minTri > 0 ? filters.minTri : null,
      min_epss: filters.epss ? 0.1 : null,
      ai_confirmed: filters.aiConfirmed || null,
      include_unversioned: filters.includeUnversioned || null,
      page: filters.page,
      page_size: filters.pageSize
    };
  }

  setTimelineFilter(filterId) {
    if (!TIMELINE_FILTERS.some((item) => item.id === filterId)) return;
    this._state.timelineFilter = filterId;
    this._commit('timeline:filter', { filter: filterId });
  }

  patchGraphSettings(patch) {
    this._state.graphSettings = {
      ...this._state.graphSettings,
      ...(patch && typeof patch === 'object' ? patch : {})
    };
    this._commit('graph:settings', { settings: this._state.graphSettings });
  }

  resetGraphSettings() {
    this._state.graphSettings = { ...DEFAULT_GRAPH_SETTINGS };
    this._commit('graph:settings', { settings: this._state.graphSettings });
  }

  /* ── Tabs and split view ──────────────────────────────────────────────── */

  ensureMainTabs() {
    const missing = MAIN_VIEWS.filter(
      (type) => !this._state.tabs.some((tab) => tab.id === type)
    ).map((type) => mainTab(type));
    if (!missing.length) return;
    this._state.tabs = [...missing, ...this._state.tabs];
    this._commit('tabs:update', { tabs: this._state.tabs });
  }

  openTab(tab, { activate = true, split = false } = {}) {
    if (!tab || (!tab.type && !tab.id)) return null;
    const type = tab.type || tab.id;
    const id = tabIdFor({ ...tab, type });
    const existing = this._state.tabs.find((entry) => entry.id === id);
    let entry = existing;
    if (existing) {
      entry = { ...existing, ...tab, id, title: tabTitleFor({ ...existing, ...tab }, this._state.currentScan) };
      this._state.tabs = this._state.tabs.map((item) => (item.id === id ? entry : item));
    } else {
      entry = {
        id,
        type,
        title: tabTitleFor({ ...tab, type }, this._state.currentScan),
        label: tab.label || '',
        index: tab.index || '',
        icon: tab.icon || VIEW_META[type]?.icon || 'file',
        pinned: Boolean(VIEW_META[type]),
        closable: !VIEW_META[type],
        scanId: tab.scanId || this._state.currentScanId,
        payload: tab.payload || null
      };
      const auxiliary = this._state.tabs.filter((item) => !item.pinned);
      if (auxiliary.length >= MAX_TABS - MAIN_VIEWS.length) {
        const removable = auxiliary.find((item) => item.id !== this._state.activeTabId && item.id !== this._state.splitTabId);
        if (removable) this._state.tabs = this._state.tabs.filter((item) => item.id !== removable.id);
      }
      this._state.tabs = [...this._state.tabs, entry];
    }
    if (split) this._state.splitTabId = id;
    else if (activate) this._state.activeTabId = id;
    this._commit('tabs:update', { tab: entry, activate, split });
    return entry;
  }

  activateTab(id) {
    if (!this._state.tabs.some((tab) => tab.id === id)) return false;
    this._state.activeTabId = id;
    this._commit('tabs:activate', { id });
    return true;
  }

  closeTab(id) {
    const tab = this._state.tabs.find((item) => item.id === id);
    if (!tab || tab.pinned) return false;
    const index = this._state.tabs.findIndex((item) => item.id === id);
    this._state.tabs = this._state.tabs.filter((item) => item.id !== id);
    if (this._state.splitTabId === id) this._state.splitTabId = null;
    if (this._state.activeTabId === id) {
      const fallback = this._state.tabs[Math.max(0, index - 1)] || this._state.tabs.find((item) => item.pinned);
      this._state.activeTabId = fallback?.id || 'telemetry';
    }
    this._commit('tabs:close', { id });
    return true;
  }

  openSplitTab(id = null) {
    const target = id || this._state.activeTabId;
    if (!this._state.tabs.some((tab) => tab.id === target)) return false;
    this._state.splitTabId = target;
    this._commit('split:open', { id: target });
    return true;
  }

  closeSplit() {
    this._state.splitTabId = null;
    this._commit('split:close', null);
  }

  swapSplit() {
    const splitId = this._state.splitTabId;
    if (!splitId) return false;
    this._state.splitTabId = this._state.activeTabId;
    this._state.activeTabId = splitId;
    this._commit('split:swap', { active: this._state.activeTabId, split: this._state.splitTabId });
    return true;
  }

  updateTab(id, patch) {
    const tab = this._state.tabs.find((item) => item.id === id);
    if (!tab) return null;
    const updated = { ...tab, ...patch, id };
    updated.title = patch.title || tabTitleFor(updated, this._state.currentScan);
    this._state.tabs = this._state.tabs.map((item) => (item.id === id ? updated : item));
    this._commit('tabs:update', { tab: updated });
    return updated;
  }

  _closeAuxiliaryTabs() {
    this._state.tabs = this._state.tabs.filter((tab) => tab.pinned);
    if (!this._state.tabs.some((tab) => tab.id === this._state.activeTabId)) {
      this._state.activeTabId = 'telemetry';
    }
  }

  /* ── Command palette ──────────────────────────────────────────────────── */

  openPalette(query = '') {
    this._state.palette = {
      ...this._state.palette,
      open: true,
      query: String(query || ''),
      selectedIndex: 0
    };
    this._commit('palette:open', { query: this._state.palette.query });
  }

  closePalette() {
    this._state.palette = {
      ...this._state.palette,
      open: false,
      loading: false,
      selectedIndex: 0
    };
    this._commit('palette:close', null);
  }

  setPaletteQuery(query) {
    this._state.palette = {
      ...this._state.palette,
      query: String(query || ''),
      selectedIndex: 0
    };
    this._commit('palette:query', { query: this._state.palette.query });
  }

  setPaletteScope(scope) {
    if (!['all', 'scans', 'assets', 'cve'].includes(scope)) return;
    this._state.palette = { ...this._state.palette, scope, selectedIndex: 0 };
    this._commit('palette:scope', { scope });
  }

  setPaletteResults(results) {
    this._state.palette = {
      ...this._state.palette,
      results: results || null,
      loading: false,
      selectedIndex: 0
    };
    this._commit('palette:results', { results: this._state.palette.results });
  }

  setPaletteLoading(loading) {
    this._state.palette = { ...this._state.palette, loading: Boolean(loading) };
    this._commit('palette:loading', { loading: this._state.palette.loading });
  }

  setPaletteSelectedIndex(index) {
    this._state.palette = {
      ...this._state.palette,
      selectedIndex: Math.max(0, Number(index) || 0)
    };
    this._commit('palette:selected', { index: this._state.palette.selectedIndex });
  }

  /* ── New Scan workflow ────────────────────────────────────────────────── */

  openNewScan() {
    this._state.newScan = { ...this._state.newScan, open: true, error: null };
    this._commit('newscan:open', null);
  }

  closeNewScan() {
    this._state.newScan = { ...this._state.newScan, open: false };
    this._commit('newscan:close', null);
  }

  patchNewScan(patch) {
    this._state.newScan = {
      ...this._state.newScan,
      ...(patch && typeof patch === 'object' ? patch : {})
    };
    this._commit('newscan:update', { draft: this._state.newScan });
  }

  setNewScanProgress(progress = {}) {
    this._state.newScan = {
      ...this._state.newScan,
      ...progress
    };
    this._commit('newscan:progress', { draft: this._state.newScan });
  }

  resetNewScan() {
    this._state.newScan = {
      open: this._state.newScan.open,
      target: '',
      exposure: 'external',
      deep: false,
      brute: false,
      useAi: false,
      status: 'idle',
      stage: '',
      progress: 0,
      message: '',
      scanId: null,
      error: null
    };
    this._commit('newscan:reset', null);
  }

  /* ── Operator HUD ─────────────────────────────────────────────────────── */

  setHudMedia(payload = {}) {
    const version = payload.version ? String(payload.version) : String(Date.now());
    const baseUrl = payload.url || '/assets/operator.gif';
    const separator = baseUrl.includes('?') ? '&' : '?';
    this._state.hud = {
      ...this._state.hud,
      mediaUrl: `${baseUrl}${separator}v=${encodeURIComponent(version)}`,
      mediaVersion: version,
      uploadStatus: 'ready',
      uploadError: null,
      sourceFormat: payload.format || null,
      bytes: Number(payload.bytes) || null,
      updatedAt: payload.updated_at || new Date().toISOString(),
      dragActive: false
    };
    this._commit('hud:media', { hud: this._state.hud });
  }

  setHudUploadState(status, { error = null } = {}) {
    if (!['idle', 'selecting', 'uploading', 'ready', 'error'].includes(status)) return;
    this._state.hud = {
      ...this._state.hud,
      uploadStatus: status,
      uploadError: error ? String(error) : null
    };
    this._commit('hud:upload', { status, error: this._state.hud.uploadError });
  }

  setHudDragActive(active) {
    this._state.hud = { ...this._state.hud, dragActive: Boolean(active) };
    this._commit('hud:drag', { active: Boolean(active) });
  }

  setHudTelemetry({ status = null, startedAt = null, elapsedMs = null, rate = null } = {}) {
    const hud = this._state.hud;
    this._state.hud = {
      ...hud,
      status: status === null ? hud.status : String(status).toUpperCase(),
      startedAt: startedAt === null ? hud.startedAt : startedAt,
      elapsedMs: elapsedMs === null ? hud.elapsedMs : Math.max(0, Number(elapsedMs) || 0),
      rate: rate === null ? hud.rate : Math.max(0, Number(rate) || 0)
    };
    this._emit('hud:telemetry', { hud: this._state.hud });
  }

  setHudError(message) {
    this._state.hud = {
      ...this._state.hud,
      uploadStatus: 'error',
      uploadError: String(message || 'HUD media unavailable')
    };
    this._commit('hud:error', { error: this._state.hud.uploadError });
  }

  /* ── Loading, errors and toasts ───────────────────────────────────────── */

  setLoading(key, value) {
    if (!(key in this._state.loading)) this._state.loading[key] = false;
    this._state.loading = { ...this._state.loading, [key]: Boolean(value) };
    this._emit('loading:update', { key, value: Boolean(value) });
    this._emit('change', { event: 'loading:update', detail: { key } });
  }

  setError(key, message) {
    const errors = { ...this._state.errors };
    if (message) errors[key] = String(message);
    else delete errors[key];
    this._state.errors = errors;
    this._emit('error:update', { key, message: message ? String(message) : null });
    this._emit('change', { event: 'error:update', detail: { key } });
  }

  addToast({ title = '', message = '', kind = 'info', timeout = 5_000 } = {}) {
    const normalizedKind = ['info', 'success', 'warning', 'error'].includes(kind) ? kind : 'info';
    const toast = {
      id: uniqueId('toast'),
      title: String(title || ''),
      message: String(message || ''),
      kind: normalizedKind,
      createdAt: Date.now()
    };
    this._state.toasts = [...this._state.toasts, toast].slice(-MAX_TOASTS);
    this._commit('toast:add', { toast });
    if (timeout > 0) {
      const timer = window.setTimeout(() => this.removeToast(toast.id), timeout);
      this._toastTimers.set(toast.id, timer);
    }
    return toast;
  }

  removeToast(toastId) {
    const timer = this._toastTimers.get(toastId);
    if (timer) window.clearTimeout(timer);
    this._toastTimers.delete(toastId);
    const before = this._state.toasts.length;
    this._state.toasts = this._state.toasts.filter((toast) => toast.id !== toastId);
    if (this._state.toasts.length !== before) this._commit('toast:remove', { toastId });
  }

  clearToasts() {
    for (const timer of this._toastTimers.values()) window.clearTimeout(timer);
    this._toastTimers.clear();
    this._state.toasts = [];
    this._commit('toast:clear', null);
  }

  /* ── Workspace lifecycle ──────────────────────────────────────────────── */

  resetWorkspace({ keepStorage = false } = {}) {
    for (const timer of this._toastTimers.values()) window.clearTimeout(timer);
    this._toastTimers.clear();
    this._state = this._defaultState();
    if (!keepStorage) clearStorage();
    this._emit('workspace:reset', null);
    this._emit('change', { event: 'workspace:reset', detail: null });
  }
}

export const appState = new WorkspaceStore();

export default appState;
