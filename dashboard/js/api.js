/**
 * Twilight Eye · API client
 * ----------------------------------------------------------------------------
 * Dependency-free fetch wrapper for the FastAPI backend. Every method returns
 * plain JSON/text/blob data and throws ApiError with a human-readable message.
 * The module also owns scan/AI polling and the Operator HUD media upload.
 */

export const API_BASE =
  typeof window !== 'undefined' && window.TWILIGHT_API_BASE
    ? String(window.TWILIGHT_API_BASE).replace(/\/+$/, '')
    : '';

export const HUD_MEDIA_PATH = '/assets/operator.gif';
export const HUD_MEDIA_MAX_BYTES = 16 * 1024 * 1024;

const DEFAULT_TIMEOUT = 45_000;
const DEFAULT_POLL_INTERVAL = 2_000;
const DEFAULT_SCAN_TIMEOUT = 20 * 60_000;
const DEFAULT_AI_TIMEOUT = 10 * 60_000;
const HUD_UPLOAD_TIMEOUT = 120_000;

const HUD_MEDIA_TYPES = new Set(['image/gif', 'image/png', 'image/webp']);

export class ApiError extends Error {
  constructor(
    message,
    { status = 0, detail = null, url = '', payload = null, cause = null } = {}
  ) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.detail = detail;
    this.url = url;
    this.payload = payload;
    this.cause = cause;
    this.isAbort = status === 0 && /abort|cancel/i.test(message);
  }
}

export function isAbortError(error) {
  return Boolean(error && (error.name === 'AbortError' || error.name === 'TimeoutError' || error.isAbort));
}

export function buildQuery(params = {}) {
  const search = new URLSearchParams();
  for (const [key, rawValue] of Object.entries(params)) {
    if (rawValue === undefined || rawValue === null || rawValue === '') continue;
    if (Array.isArray(rawValue)) {
      if (!rawValue.length) continue;
      search.set(key, rawValue.map((item) => String(item)).join(','));
      continue;
    }
    if (typeof rawValue === 'boolean') {
      search.set(key, rawValue ? 'true' : 'false');
      continue;
    }
    if (typeof rawValue === 'object') {
      search.set(key, JSON.stringify(rawValue));
      continue;
    }
    search.set(key, String(rawValue));
  }
  const query = search.toString();
  return query ? `?${query}` : '';
}

function describeDetail(detail) {
  if (!detail) return '';
  if (typeof detail === 'string') return detail;
  if (Array.isArray(detail)) {
    return detail
      .map((item) => {
        if (typeof item === 'string') return item;
        if (item && typeof item === 'object') {
          const location = Array.isArray(item.loc) ? item.loc.join('.') : '';
          return [location, item.msg || item.message || JSON.stringify(item)]
            .filter(Boolean)
            .join(': ');
        }
        return String(item);
      })
      .join('; ');
  }
  if (typeof detail === 'object') {
    return detail.message || detail.msg || JSON.stringify(detail);
  }
  return String(detail);
}

function delay(ms, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason || new DOMException('Aborted', 'AbortError'));
      return;
    }
    const timer = window.setTimeout(() => {
      cleanup();
      resolve();
    }, ms);
    const onAbort = () => {
      window.clearTimeout(timer);
      cleanup();
      reject(signal.reason || new DOMException('Aborted', 'AbortError'));
    };
    const cleanup = () => {
      signal?.removeEventListener('abort', onAbort);
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

function sanitizeFilename(value) {
  return String(value || 'twilight')
    .replace(/[\\/:*?"<>|]+/g, '-')
    .replace(/\s+/g, '-')
    .slice(0, 120);
}

function saveBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = sanitizeFilename(filename);
  anchor.rel = 'noopener';
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1_500);
}

export class ApiClient {
  constructor({ baseUrl = API_BASE, timeout = DEFAULT_TIMEOUT } = {}) {
    this.baseUrl = String(baseUrl || '').replace(/\/+$/, '');
    this.timeout = timeout;
  }

  url(path = '') {
    const normalized = path.startsWith('/') ? path : `/${path}`;
    return `${this.baseUrl}${normalized}`;
  }

  async request(path, options = {}) {
    const {
      method = 'GET',
      query = null,
      body = undefined,
      headers = {},
      timeout = this.timeout,
      responseType = 'json',
      signal = null,
      cache = 'no-store'
    } = options;

    const queryString = query ? buildQuery(query) : '';
    const url = `${this.url(path)}${queryString}`;
    const controller = new AbortController();
    let timer = null;
    let timedOut = false;

    if (timeout > 0) {
      timer = window.setTimeout(() => {
        timedOut = true;
        controller.abort(new DOMException('Request timed out', 'TimeoutError'));
      }, timeout);
    }
    const onExternalAbort = () => {
      controller.abort(signal.reason || new DOMException('Aborted', 'AbortError'));
    };
    if (signal) {
      if (signal.aborted) onExternalAbort();
      else signal.addEventListener('abort', onExternalAbort, { once: true });
    }

    const requestHeaders = {
      Accept: responseType === 'blob' ? '*/*' : 'application/json, text/plain;q=0.9, */*;q=0.8',
      ...headers
    };
    let payloadBody;
    if (body !== undefined) {
      if (body instanceof FormData || body instanceof Blob) {
        payloadBody = body;
      } else {
        requestHeaders['Content-Type'] = 'application/json';
        payloadBody = JSON.stringify(body);
      }
    }

    let response;
    try {
      response = await fetch(url, {
        method,
        headers: requestHeaders,
        body: payloadBody,
        credentials: 'same-origin',
        cache,
        signal: controller.signal
      });
    } catch (error) {
      if (timedOut) {
        throw new ApiError(`Request timed out after ${Math.round(timeout / 1000)}s`, {
          url,
          cause: error
        });
      }
      if (controller.signal.aborted || isAbortError(error)) {
        throw new ApiError('Request cancelled', { url, cause: error, status: 0 });
      }
      throw new ApiError(`Network error: ${error.message || error}`, { url, cause: error });
    } finally {
      if (timer) window.clearTimeout(timer);
      signal?.removeEventListener('abort', onExternalAbort);
    }

    if (!response.ok) {
      let detail = null;
      let text = '';
      try {
        text = await response.text();
        detail = text ? JSON.parse(text) : null;
      } catch {
        detail = text || null;
      }
      const message =
        describeDetail(detail?.detail ?? detail) ||
        `${response.status} ${response.statusText}`;
      throw new ApiError(message, {
        status: response.status,
        detail,
        url,
        payload: detail
      });
    }

    if (response.status === 204) return null;

    try {
      if (responseType === 'text') return await response.text();
      if (responseType === 'blob') return await response.blob();
      if (responseType === 'arrayBuffer') return await response.arrayBuffer();
      if (responseType === 'response') return response;
      const text = await response.text();
      if (!text) return null;
      try {
        return JSON.parse(text);
      } catch {
        return text;
      }
    } catch (error) {
      throw new ApiError(`Failed to read response: ${error.message || error}`, {
        url,
        cause: error,
        status: response.status
      });
    }
  }

  get(path, { query = null, ...options } = {}) {
    return this.request(path, { ...options, method: 'GET', query });
  }

  post(path, { body = undefined, query = null, ...options } = {}) {
    return this.request(path, { ...options, method: 'POST', body, query });
  }

  patch(path, { body = undefined, query = null, ...options } = {}) {
    return this.request(path, { ...options, method: 'PATCH', body, query });
  }

  delete(path, { body = undefined, query = null, ...options } = {}) {
    return this.request(path, { ...options, method: 'DELETE', body, query });
  }

  /* ── Health and scans ────────────────────────────────────────────────── */

  health({ signal = null } = {}) {
    return this.get('/api/health', { timeout: 8_000, signal });
  }

  listScans({ limit = 200, offset = 0, signal = null } = {}) {
    return this.get('/api/scans', { query: { limit, offset }, signal });
  }

  createScan(
    { target, use_ai = false, deep = false, brute = false, exposure = 'external', max_subdomains = 0 },
    { signal = null } = {}
  ) {
    return this.post('/api/scans', {
      body: { target, use_ai, deep, brute, exposure, max_subdomains },
      signal
    });
  }

  getScan(scanId, { signal = null } = {}) {
    return this.get(`/api/scans/${encodeURIComponent(scanId)}`, { signal });
  }

  getAssets(scanId, { signal = null } = {}) {
    return this.get(`/api/scans/${encodeURIComponent(scanId)}/assets`, {
      timeout: 60_000,
      signal
    });
  }

  getVulnerabilities(scanId, filters = {}, { signal = null } = {}) {
    const {
      q = null,
      severity = null,
      kev = null,
      min_tri = null,
      min_epss = null,
      only_applicable = null,
      ai_confirmed = null,
      limit = 5_000,
      offset = 0
    } = filters;
    return this.get(`/api/scans/${encodeURIComponent(scanId)}/vulnerabilities`, {
      query: {
        q,
        severity,
        kev,
        min_tri,
        min_epss,
        only_applicable,
        ai_confirmed,
        limit,
        offset
      },
      timeout: 60_000,
      signal
    });
  }

  getCveCatalog(filters = {}, { signal = null } = {}) {
    const {
      scan_id = null,
      q = null,
      severity = null,
      kev = null,
      min_tri = null,
      min_epss = null,
      only_applicable = null,
      ai_confirmed = null,
      include_unversioned = null,
      page = 1,
      page_size = 100
    } = filters;
    return this.get('/api/cve', {
      query: {
        scan_id,
        q,
        severity,
        kev,
        min_tri,
        min_epss,
        only_applicable,
        ai_confirmed,
        include_unversioned,
        page,
        page_size
      },
      timeout: 60_000,
      signal
    });
  }

  getFreshCves({ period = '24h', watchlist_only = false, limit = 100, signal = null } = {}) {
    return this.get('/api/cve/fresh', {
      query: { period, watchlist_only, limit },
      timeout: 90_000,
      signal
    });
  }

  getWatchlists({ signal = null } = {}) {
    return this.get('/api/watchlists', { timeout: 20_000, signal });
  }

  createWatchlist({ name, query_type = 'keyword', query_value, min_tri = 0 }, { signal = null } = {}) {
    return this.post('/api/watchlists', {
      body: { name, query_type, query_value, min_tri },
      timeout: 20_000,
      signal
    });
  }

  deleteWatchlist(id, { signal = null } = {}) {
    return this.delete(`/api/watchlists/${encodeURIComponent(id)}`, {
      timeout: 20_000,
      signal
    });
  }

  lookupPatch({ q, live = true, signal = null } = {}) {
    return this.get('/api/patches/lookup', {
      query: { q, live },
      timeout: 90_000,
      signal
    });
  }

  getVexRules({ signal = null } = {}) {
    return this.get('/api/vex/rules', { timeout: 20_000, signal });
  }

  async importVex(file, { signal = null } = {}) {
    if (!(file instanceof Blob) || !file.size) {
      throw new ApiError('Choose a VEX document first', { status: 0 });
    }
    const form = new FormData();
    form.append('file', file, file.name || 'vex.json');
    return this.post('/api/vex/import', {
      body: form,
      timeout: 60_000,
      signal
    });
  }

  getCveLiveSearch(filters = {}, { signal = null } = {}) {
    const {
      q = '',
      severity = null,
      kev = null,
      min_epss = null,
      live = true,
      limit = 50
    } = filters;
    return this.get('/api/cve/search', {
      query: { q, severity, kev, min_epss, live, limit },
      timeout: 90_000,
      signal
    });
  }

  getScanOsint(scanId, { signal = null } = {}) {
    return this.get(`/api/scans/${encodeURIComponent(scanId)}/osint`, {
      timeout: 45_000,
      signal
    });
  }

  async scanSbom(file, { exposure = null, signal = null } = {}) {
    if (!(file instanceof Blob) || !file.size) {
      throw new ApiError('Choose a dependency lockfile first', { status: 0 });
    }
    const form = new FormData();
    form.append('file', file, file.name || 'requirements.txt');
    return this.post('/api/sbom/scan', {
      body: form,
      query: { exposure },
      timeout: 180_000,
      signal
    });
  }

  setCveTriage(cveId, { target = null, scan_id = null, status, note = '', cpe_or_product = '' } = {}, { signal = null } = {}) {
    return this.patch(`/api/cve/${encodeURIComponent(cveId)}/triage`, {
      body: { target, scan_id, status, note, cpe_or_product },
      timeout: 20_000,
      signal
    });
  }

  search(query, { limit = 12, signal = null } = {}) {
    const normalized = String(query || '').trim();
    if (normalized.length < 2) {
      return Promise.resolve({
        query: normalized,
        scans: [],
        assets: [],
        cves: [],
        stats: {}
      });
    }
    return this.get('/api/search', {
      query: { q: normalized, limit },
      timeout: 20_000,
      signal
    });
  }

  globalSearch(query, options = {}) {
    return this.search(query, options);
  }

  /* ── Graph, diff, AI and reports ─────────────────────────────────────── */

  async getGraph(scanId, format = 'cytoscape', { signal = null, includeForecast = false } = {}) {
    const responseType = format === 'graphml' ? 'text' : 'json';
    return this.get(`/api/scans/${encodeURIComponent(scanId)}/graph`, {
      query: { format, include_forecast: includeForecast ? true : null },
      responseType,
      timeout: 60_000,
      signal
    });
  }

  getForecast(scanId, { signal = null } = {}) {
    return this.get(`/api/scans/${encodeURIComponent(scanId)}/forecast`, {
      timeout: 30_000,
      signal
    });
  }

  runForecast(scanId, { signal = null } = {}) {
    return this.post(`/api/scans/${encodeURIComponent(scanId)}/forecast`, {
      timeout: 240_000,
      signal
    });
  }

  getChat(scanId, { signal = null } = {}) {
    return this.get(`/api/scans/${encodeURIComponent(scanId || '0')}/chat`, {
      timeout: 30_000,
      signal
    });
  }

  sendChat(scanId, message, { autoFilter = true, currentFilters = null, signal = null } = {}) {
    return this.post(`/api/scans/${encodeURIComponent(scanId || '0')}/chat`, {
      body: {
        message,
        auto_filter: Boolean(autoFilter),
        current_filters: currentFilters || null
      },
      timeout: 240_000,
      signal
    });
  }

  clearChat(scanId, { signal = null } = {}) {
    return this.delete(`/api/scans/${encodeURIComponent(scanId || '0')}/chat`, {
      timeout: 30_000,
      signal
    });
  }

  getDiff(scanId, { signal = null } = {}) {
    return this.get(`/api/scans/${encodeURIComponent(scanId)}/diff`, { signal });
  }

  getAi(scanId, { signal = null } = {}) {
    return this.get(`/api/scans/${encodeURIComponent(scanId)}/ai`, { signal });
  }

  startAi(scanId, { signal = null } = {}) {
    return this.post(`/api/scans/${encodeURIComponent(scanId)}/ai`, { signal });
  }

  getReportMarkdown(scanId, { signal = null } = {}) {
    return this.get(`/api/scans/${encodeURIComponent(scanId)}/report.md`, {
      responseType: 'text',
      timeout: 60_000,
      signal
    });
  }

  getReportJson(scanId, { signal = null } = {}) {
    return this.get(`/api/scans/${encodeURIComponent(scanId)}/report.json`, {
      timeout: 60_000,
      signal
    });
  }

  getReportHtml(scanId, { signal = null } = {}) {
    return this.get(`/api/scans/${encodeURIComponent(scanId)}/report.html`, {
      responseType: 'text',
      timeout: 60_000,
      signal
    });
  }

  reportUrl(scanId, format = 'markdown') {
    const suffix =
      format === 'json' ? 'report.json' : format === 'html' ? 'report.html' : 'report.md';
    return this.url(`/api/scans/${encodeURIComponent(scanId)}/${suffix}`);
  }

  graphUrl(scanId, format = 'graphml') {
    return this.url(
      `/api/scans/${encodeURIComponent(scanId)}/graph?format=${encodeURIComponent(format)}`
    );
  }

  async download(path, filename, { signal = null, timeout = 60_000 } = {}) {
    const blob = await this.request(path, {
      responseType: 'blob',
      timeout,
      signal
    });
    saveBlob(blob, filename);
    return true;
  }

  async downloadReport(scanId, format = 'markdown', target = '') {
    if (format === 'json') {
      const data = await this.getReportJson(scanId);
      const blob = new Blob([JSON.stringify(data, null, 2)], {
        type: 'application/json'
      });
      saveBlob(blob, `twilight-${target || scanId}-report.json`);
      return true;
    }
    if (format === 'html') {
      const documentHtml = await this.getReportHtml(scanId);
      const blob = new Blob([documentHtml], {
        type: 'text/html;charset=utf-8'
      });
      saveBlob(blob, `twilight-${target || scanId}-report.html`);
      return true;
    }
    const markdown = await this.getReportMarkdown(scanId);
    const blob = new Blob([markdown], {
      type: 'text/markdown;charset=utf-8'
    });
    saveBlob(blob, `twilight-${target || scanId}-report.md`);
    return true;
  }

  async downloadGraph(scanId, format = 'cytoscape', target = '') {
    if (format === 'graphml') {
      const graphml = await this.getGraph(scanId, 'graphml');
      const blob = new Blob([graphml], {
        type: 'application/graphml+xml;charset=utf-8'
      });
      saveBlob(blob, `twilight-${target || scanId}-graph.graphml`);
      return true;
    }
    const data = await this.getGraph(scanId, format);
    const blob = new Blob([JSON.stringify(data, null, 2)], {
      type: 'application/json;charset=utf-8'
    });
    saveBlob(blob, `twilight-${target || scanId}-graph-${format}.json`);
    return true;
  }

  /* ── Operator HUD media ──────────────────────────────────────────────── */

  hudMediaUrl(version = null) {
    const base = this.url(HUD_MEDIA_PATH);
    if (version === null || version === undefined || version === '') return base;
    return `${base}?v=${encodeURIComponent(String(version))}`;
  }

  async uploadHudMedia(file, { signal = null } = {}) {
    if (!(file instanceof Blob) || !file.size) {
      throw new ApiError('Choose a GIF, PNG or WebP file first', { status: 0 });
    }
    if (file.size > HUD_MEDIA_MAX_BYTES) {
      throw new ApiError(
        `HUD media is limited to ${Math.round(HUD_MEDIA_MAX_BYTES / (1024 * 1024))} MiB`,
        { status: 0 }
      );
    }
    if (file.type && !HUD_MEDIA_TYPES.has(file.type)) {
      throw new ApiError('HUD media must be a GIF, PNG or WebP image', { status: 0 });
    }
    const form = new FormData();
    form.append('file', file, file.name || 'operator.gif');
    return this.post('/api/hud/media', {
      body: form,
      timeout: HUD_UPLOAD_TIMEOUT,
      signal
    });
  }

  /* ── Polling helpers ─────────────────────────────────────────────────── */

  async waitForScan(
    scanId,
    {
      intervalMs = DEFAULT_POLL_INTERVAL,
      timeoutMs = DEFAULT_SCAN_TIMEOUT,
      onTick = null,
      signal = null
    } = {}
  ) {
    const started = Date.now();
    while (true) {
      if (signal?.aborted) throw new ApiError('Polling cancelled', { status: 0 });
      const payload = await this.getScan(scanId, { signal });
      const scan = payload?.scan || payload;
      if (typeof onTick === 'function') onTick(scan, payload);
      if (scan?.status === 'completed' || scan?.status === 'failed') return scan;
      if (Date.now() - started >= timeoutMs) {
        throw new ApiError(`Timed out waiting for scan ${scanId}`, { status: 0 });
      }
      await delay(intervalMs, signal);
    }
  }

  async waitForAi(
    scanId,
    {
      intervalMs = 2_500,
      timeoutMs = DEFAULT_AI_TIMEOUT,
      onTick = null,
      signal = null
    } = {}
  ) {
    const started = Date.now();
    while (true) {
      if (signal?.aborted) throw new ApiError('Polling cancelled', { status: 0 });
      const payload = await this.getAi(scanId, { signal });
      if (typeof onTick === 'function') onTick(payload);
      if (payload?.status === 'completed' || payload?.status === 'failed') return payload;
      if (Date.now() - started >= timeoutMs) {
        throw new ApiError(`Timed out waiting for AI triage on ${scanId}`, { status: 0 });
      }
      await delay(intervalMs, signal);
    }
  }
}

export const api = new ApiClient();

export default api;
