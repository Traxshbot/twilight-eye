/**
 * Twilight Eye · DAW telemetry widgets
 * ----------------------------------------------------------------------------
 * Draws the touchable telemetry deck:
 *   - dot-matrix scan pulse + pipeline ladder
 *   - Operator HUD media, drag & drop upload and live counters
 *   - piano-roll asset / port / CPE matrix
 *   - waveform, EPSS scope, severity spectrum and asset vector canvases
 *   - TRI rotary gauge and rhythm-game threat timeline
 */

import {
  SCAN_STAGES,
  clamp,
  formatBytes,
  formatDuration,
  formatNumber,
  formatPercent,
  normalizeSeverity,
  severityLabel,
  stageProgress,
  summarizeRisk
} from './state.js';

const SVG_NS = 'http://www.w3.org/2000/svg';
const STANDARD_PORTS = [80, 443, 8080, 8443, 22];
const MEDIA_TYPES = new Set(['image/gif', 'image/png', 'image/webp']);
const MAX_MEDIA_BYTES = 16 * 1024 * 1024;

function $(selector, root) {
  return root.querySelector(selector);
}

function $$(selector, root) {
  return Array.from(root.querySelectorAll(selector));
}

function svgElement(tag, attrs = {}) {
  const element = document.createElementNS(SVG_NS, tag);
  for (const [key, value] of Object.entries(attrs)) {
    element.setAttribute(key, String(value));
  }
  return element;
}

function hashString(value) {
  let hash = 2166136261;
  const text = String(value || '');
  for (let index = 0; index < text.length; index += 1) {
    hash ^= text.charCodeAt(index);
    hash = Math.imul(hash, 16777619);
  }
  return hash >>> 0;
}

function pseudoRandom(seed, index) {
  let value = hashString(`${seed}:${index}`);
  value ^= value << 13;
  value ^= value >>> 17;
  value ^= value << 5;
  return (value >>> 0) / 4294967295;
}

function timestamp(value) {
  if (!value) return null;
  const date = value instanceof Date ? value : new Date(value);
  return Number.isNaN(date.getTime()) ? null : date.getTime();
}

function scanElapsed(scan, now = Date.now()) {
  if (!scan) return 0;
  const started = timestamp(scan.started_at) || timestamp(scan.created_at);
  if (!started) return 0;
  const finished = timestamp(scan.finished_at);
  if (finished) return Math.max(0, finished - started);
  if (scan.status === 'running') return Math.max(0, now - started);
  return 0;
}

function scanRate(scan) {
  if (!scan) return 0;
  const seconds = Math.max(1, scanElapsed(scan) / 1000);
  const stats = scan.stats || {};
  const work =
    Number(stats.subdomains || 0) +
    Number(stats.resolved_subdomains || 0) +
    Number(stats.services || stats.open_services || 0) +
    Number(stats.technologies || 0);
  return work / seconds;
}

function statusLabel(status) {
  switch (String(status || '').toLowerCase()) {
    case 'running':
      return 'LIVE';
    case 'completed':
      return 'STANDBY';
    case 'failed':
      return 'FAILED';
    case 'queued':
    case 'pending':
      return 'QUEUED';
    default:
      return 'STANDBY';
  }
}

function setClassState(element, base, state) {
  if (!element) return;
  element.className = `${base} ${state}`;
}

function drawGrid(ctx, width, height, step = 22) {
  ctx.save();
  ctx.strokeStyle = '#d4d4d8';
  ctx.lineWidth = 0.5;
  ctx.beginPath();
  for (let x = 0; x <= width; x += step) {
    ctx.moveTo(x + 0.5, 0);
    ctx.lineTo(x + 0.5, height);
  }
  for (let y = 0; y <= height; y += step) {
    ctx.moveTo(0, y + 0.5);
    ctx.lineTo(width, y + 0.5);
  }
  ctx.stroke();
  ctx.restore();
}

function prepareCanvas(canvas) {
  if (!canvas) return null;
  const rect = canvas.getBoundingClientRect();
  const width = Math.max(1, Math.round(rect.width));
  const height = Math.max(1, Math.round(rect.height));
  const ratio = window.devicePixelRatio || 1;
  canvas.width = Math.round(width * ratio);
  canvas.height = Math.round(height * ratio);
  const ctx = canvas.getContext('2d');
  if (!ctx) return null;
  ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
  ctx.clearRect(0, 0, width, height);
  return { ctx, width, height };
}

export function mountTelemetryDeck(root, { state, api, onSelect, onOpen, toast }) {
  const refs = {
    deck: root,
    pulseLive: $('#pulse-live', root),
    pulseRings: $('#pulse-rings', root),
    pulseDots: $('#pulse-dots', root),
    pulseRate: $('#pulse-rate', root),
    pulseStage: $('#pulse-stage', root),
    pulseElapsed: $('#pulse-elapsed', root),
    stageLadder: $('#pulse-stage-ladder', root),
    gif: $('#operator-gif', root),
    hudStage: $('#hud-dropzone', root),
    hudTimer: $('#hud-timer', root),
    hudRate: $('#hud-rate', root),
    hudActivity: $('#hud-activity', root),
    hudClock: $('#hud-clock', root),
    hudStatus: $('#hud-status', root),
    hudInput: $('#hud-media-input', root),
    hudSet: $('#hud-set-gif', root),
    hudUploadStatus: $('#hud-upload-status', root),
    hudMeta: $('#hud-media-meta', root),
    hudDropCopy: $('#hud-drop-copy', root),
    triArc: $('#tri-arc', root),
    triTicks: $('#tri-ticks', root),
    triNeedle: $('#tri-needle', root),
    triValue: $('#tri-value', root),
    triSeverity: $('#tri-severity', root),
    triKevCount: $('#tri-kev-count', root),
    triAvg: $('#tri-avg', root),
    pianoPorts: $('#piano-ports', root),
    pianoRoll: $('#piano-roll', root),
    pianoMeta: $('#piano-meta', root),
    waveform: $('#waveform-canvas', root),
    scope: $('#scope-canvas', root),
    spectrum: $('#spectrum-canvas', root),
    vector: $('#vector-canvas', root),
    waveformP50: $('#waveform-p50', root),
    waveformP95: $('#waveform-p95', root),
    waveformRtt: $('#waveform-rtt', root),
    scopeMax: $('#scope-max', root),
    scopeHigh: $('#scope-high', root),
    scopeAvg: $('#scope-avg', root),
    spectrumCritical: $('#spectrum-critical', root),
    spectrumHigh: $('#spectrum-high', root),
    spectrumMedium: $('#spectrum-medium', root),
    spectrumLow: $('#spectrum-low', root),
    vectorNodes: $('#vector-nodes', root),
    vectorEdges: $('#vector-edges', root),
    vectorCves: $('#vector-cves', root),
    timelineMarkers: $('#threat-markers', root),
    timelineEmpty: $('#threat-empty', root),
    timelineScore: $('#timeline-score', root),
    timelineCount: $('#timeline-count', root),
    timelineKev: $('#timeline-kev', root),
    keyGrid: $('#threat-key-grid', root)
  };

  const controller = new AbortController();
  const signal = controller.signal;
  const nodeIndex = new Map();
  let lastMediaUrl = '';
  let ticksReady = false;
  let dragDepth = 0;
  let lastScanId = null;

  function notify(message, kind = 'info', title = '') {
    if (typeof toast === 'function') toast(message, kind, title);
  }

  function currentState() {
    return state.state;
  }

  function scanSummary(snapshot) {
    const items = snapshot.vulnerabilities?.items || [];
    return summarizeRisk(items);
  }

  function servicePorts(assets) {
    const observed = new Set();
    for (const subdomain of assets?.subdomains || []) {
      for (const service of subdomain.services || []) {
        const port = Number(service.port);
        if (port > 0) observed.add(port);
      }
    }
    const ports = [...STANDARD_PORTS, ...observed]
      .filter((port, index, list) => list.indexOf(port) === index)
      .sort((left, right) => left - right);
    return ports.slice(0, 8);
  }

  function timelineItems(snapshot) {
    const items = snapshot.vulnerabilities?.items || [];
    const filter = snapshot.timelineFilter;
    const diffCves = new Set(snapshot.diff?.added?.cves || []);
    return items.filter((item) => {
      const severity = normalizeSeverity(item.severity);
      switch (filter) {
        case 'kev':
          return Boolean(item.kev);
        case 'crit':
          return severity === 'critical';
        case 'high':
          return severity === 'high';
        case 'med':
          return severity === 'medium';
        case 'epss':
          return Number(item.epss) >= 0.1;
        case 'ai':
          return item.ai_applicable === true || item.ai_verdict === 'confirmed';
        case 'diff':
          return diffCves.has(item.cve_id);
        default:
          return true;
      }
    });
  }

  function drawPulse(snapshot) {
    if (!refs.pulseDots || !refs.pulseRings) return;
    const summary = scanSummary(snapshot);
    const scan = snapshot.currentScan;
    const seed = scan?.id || 'empty';
    const density = clamp(
      0.2 +
        (snapshot.assets?.subdomains?.length || 0) * 0.035 +
        (summary.total || 0) * 0.04 +
        (scan?.status === 'running' ? 0.2 : 0),
      0.14,
      0.88
    );
    refs.pulseDots.replaceChildren();
    refs.pulseRings.replaceChildren();
    const columns = 16;
    const rows = 10;
    const width = 640;
    const height = 366;
    const left = 22;
    const top = 22;
    const stepX = (width - left * 2) / (columns - 1);
    const stepY = (height - top * 2 - 36) / (rows - 1);

    for (let ring = 1; ring <= 3; ring += 1) {
      const circle = svgElement('circle', {
        cx: width / 2,
        cy: height / 2,
        r: 34 * ring,
        class: 'pulse-ring'
      });
      circle.style.animationDelay = `${ring * 0.9}s`;
      refs.pulseRings.appendChild(circle);
    }

    for (let row = 0; row < rows; row += 1) {
      for (let column = 0; column < columns; column += 1) {
        const index = row * columns + column;
        const random = pseudoRandom(seed, index);
        if (random > density) continue;
        const cx = left + column * stepX;
        const cy = top + row * stepY;
        const distance = Math.hypot(cx - width / 2, cy - height / 2);
        const centerBias = clamp(1 - distance / 340, 0.12, 1);
        const hot = random > 0.88 && summary.total > 0;
        const warm = random > 0.7;
        const radius = 1.7 + centerBias * 2.9 + random * 1.8;
        const isRing = (index + Math.floor(random * 7)) % 6 === 0;
        const attrs = {
          cx,
          cy,
          r: isRing ? Math.max(3.2, radius - 1) : radius,
          class: hot
            ? 'pulse-dot is-hot'
            : warm
              ? 'pulse-dot is-warm'
              : 'pulse-dot'
        };
        if (isRing) {
          attrs.fill = 'none';
          attrs.stroke = hot ? '#141414' : '#e91e63';
          attrs['stroke-width'] = hot ? 1.4 : 1;
          attrs.opacity = hot ? 0.85 : 0.55;
        }
        if (random > 0.94) attrs.class += ' is-live';
        refs.pulseDots.appendChild(svgElement('circle', attrs));
      }
    }
  }

  function drawStages(snapshot) {
    if (!refs.stageLadder) return;
    const scan = snapshot.currentScan;
    const stage = String(scan?.stats?.stage || '').toLowerCase();
    const status = String(scan?.status || '').toLowerCase();
    const activeIndex = SCAN_STAGES.findIndex((item) => item.id === stage);
    for (const step of $$('.stage-step', refs.stageLadder)) {
      const stepIndex = SCAN_STAGES.findIndex((item) => item.id === step.dataset.stage);
      step.classList.toggle('is-active', status === 'running' && stepIndex === activeIndex);
      step.classList.toggle('is-complete', status === 'completed' || (activeIndex >= 0 && stepIndex < activeIndex));
      step.classList.toggle('is-failed', status === 'failed' && stepIndex === activeIndex);
      const fill = $('.stage-scale i', step);
      if (fill) {
        const ratio =
          status === 'completed' || stepIndex < activeIndex
            ? 100
            : stepIndex === activeIndex && status === 'running'
              ? 58
              : status === 'failed' && stepIndex === activeIndex
                ? 100
                : 0;
        fill.style.width = `${ratio}%`;
      }
    }
  }

  function updateHudClock(snapshot = currentState()) {
    const now = new Date();
    if (refs.hudClock) {
      refs.hudClock.textContent = now.toISOString().slice(11, 19);
    }
    const scan = snapshot.currentScan;
    const elapsed = scanElapsed(scan, now.getTime()) || snapshot.hud.elapsedMs;
    if (refs.hudTimer) refs.hudTimer.textContent = formatDuration(elapsed);
    if (refs.pulseElapsed) refs.pulseElapsed.textContent = formatDuration(elapsed);
  }

  function applyHudMedia(snapshot) {
    const url = snapshot.hud.mediaUrl || '/assets/operator.gif';
    if (!refs.gif || url === lastMediaUrl) return;
    lastMediaUrl = url;
    refs.gif.classList.remove('is-missing');
    refs.hudStage?.classList.remove('is-missing', 'has-media');
    refs.gif.src = url;
    if (refs.gif.complete) {
      if (refs.gif.naturalWidth === 0) {
        refs.gif.classList.add('is-missing');
        refs.hudStage?.classList.add('is-missing');
      } else {
        refs.hudStage?.classList.add('has-media');
      }
    }
  }

  function renderHud(snapshot) {
    applyHudMedia(snapshot);
    const scan = snapshot.currentScan;
    const hud = snapshot.hud;
    const status = scan ? String(scan.status || 'idle').toUpperCase() : 'STANDBY';
    const live = status === 'RUNNING';
    if (refs.hudStatus) {
      refs.hudStatus.textContent = live ? 'LIVE' : status === 'COMPLETED' ? 'STANDBY' : status;
      refs.hudStatus.className = `live-badge ${live ? 'is-live' : status === 'FAILED' ? 'is-error' : 'is-idle'}`;
    }
    if (refs.hudActivity) {
      refs.hudActivity.textContent = live ? 'ACTIVE' : status;
    }
    if (refs.hudTimer) {
      refs.hudTimer.textContent = formatDuration(scanElapsed(scan) || hud.elapsedMs);
    }
    if (refs.hudRate) {
      refs.hudRate.textContent = formatNumber(scanRate(scan), 1);
    }
    if (refs.hudUploadStatus) {
      const uploading = hud.uploadStatus === 'uploading';
      const error = hud.uploadStatus === 'error';
      refs.hudUploadStatus.textContent = uploading
        ? 'UPLOADING…'
        : error
          ? hud.uploadError || 'SIGNAL ERROR'
          : hud.mediaVersion
            ? `CUSTOM / ${hud.sourceFormat || 'IMAGE'}`
            : 'DEFAULT FEED';
      refs.hudUploadStatus.classList.toggle('is-error', error);
    }
    if (refs.hudMeta) {
      refs.hudMeta.textContent = hud.bytes
        ? `${formatBytes(hud.bytes)} / MAX 16 MiB`
        : 'MAX 16 MiB';
    }
    if (refs.hudStage) {
      refs.hudStage.classList.toggle('is-dragging', hud.dragActive);
    }
    updateHudClock(snapshot);
  }

  function buildTicks() {
    if (!refs.triTicks || ticksReady) return;
    refs.triTicks.replaceChildren();
    for (let index = 0; index <= 24; index += 1) {
      const angle = ((150 + index * 10) * Math.PI) / 180;
      const major = index % 6 === 0;
      const outer = 131;
      const inner = major ? 119 : 125;
      const line = svgElement('line', {
        x1: 160 + Math.cos(angle) * inner,
        y1: 160 + Math.sin(angle) * inner,
        x2: 160 + Math.cos(angle) * outer,
        y2: 160 + Math.sin(angle) * outer,
        class: major ? 'is-major' : ''
      });
      refs.triTicks.appendChild(line);
    }
    ticksReady = true;
  }

  function renderTri(snapshot) {
    buildTicks();
    const summary = scanSummary(snapshot);
    const score = clamp(summary.maxTri, 0, 10);
    const ratio = score / 10;
    if (refs.triValue) refs.triValue.textContent = formatNumber(score, 1);
    if (refs.triArc) {
      refs.triArc.style.strokeDasharray = `${ratio * 100} 100`;
    }
    if (refs.triNeedle) {
      refs.triNeedle.style.transform = `rotate(${-120 + ratio * 240}deg)`;
    }
    if (refs.triSeverity) {
      const severity = score >= 9 ? 'critical' : score >= 7 ? 'high' : score >= 4 ? 'medium' : score > 0 ? 'low' : 'none';
      refs.triSeverity.className = `tri-severity is-${severity}`;
      refs.triSeverity.textContent =
        severity === 'none' ? 'NO SIGNAL' : `${severityLabel(severity)} / ${formatNumber(score, 1)}`;
    }
    if (refs.triKevCount) refs.triKevCount.textContent = String(summary.kev);
    if (refs.triAvg) refs.triAvg.textContent = formatNumber(summary.avgTri, 1);
    const kev = $('#tri-kev', root);
    kev?.classList.toggle('is-alert', summary.kev > 0);
  }

  function pianoEntries(snapshot) {
    const assets = snapshot.assets;
    const vulnerabilities = snapshot.vulnerabilities?.items || [];
    const cvesByTech = new Map();
    for (const item of vulnerabilities) {
      for (const affected of item.affected || []) {
        const id = Number(affected.technology_id);
        if (!Number.isFinite(id)) continue;
        if (!cvesByTech.has(id)) cvesByTech.set(id, []);
        cvesByTech.get(id).push(item);
      }
    }
    const ports = servicePorts(assets);
    const entries = new Map();
    const rows = [];
    for (const subdomain of assets?.subdomains || []) {
      const services = subdomain.services || [];
      const cells = new Map();
      const subdomainCves = vulnerabilities.filter((item) =>
        (item.affected || []).some((affected) => affected.subdomain === subdomain.name)
      );
      for (const service of services) {
        const cellItems = [];
        for (const tech of service.technologies || []) {
          const techCves = cvesByTech.get(Number(tech.id)) || [];
          const techKey = tech.cpe || String(tech.id);
          const key = `technology:${techKey}`;
          const item = { ...tech, service, subdomain };
          entries.set(key, { kind: 'technology', key: techKey, item });
          cellItems.push({
            key,
            label: `${tech.name}${tech.version ? ` ${tech.version}` : ''}`,
            kind: 'technology',
            severity: techCves.reduce(
              (level, cve) => Math.max(level, normalizeSeverity(cve.severity) === 'critical' ? 4 : normalizeSeverity(cve.severity) === 'high' ? 3 : normalizeSeverity(cve.severity) === 'medium' ? 2 : 1),
              0
            ),
            cveCount: techCves.length
          });
        }
        if (!cellItems.length) {
          const key = `service:${subdomain.name}:${service.port}`;
          const item = { ...service, subdomain };
          entries.set(key, { kind: 'service', key, item });
          cellItems.push({
            key,
            label: `${service.scheme || 'HTTP'} ${service.status_code || ''}`.trim(),
            kind: 'service',
            severity: subdomainCves.some((cve) => normalizeSeverity(cve.severity) === 'critical') ? 3 : 1,
            cveCount: 0
          });
        }
        if (cellItems.length) cells.set(Number(service.port), cellItems);
      }
      rows.push({
        subdomain,
        cells,
        severity: subdomainCves.reduce(
          (max, item) => Math.max(max, normalizeSeverity(item.severity) === 'critical' ? 4 : normalizeSeverity(item.severity) === 'high' ? 3 : normalizeSeverity(item.severity) === 'medium' ? 2 : 1),
          0
        )
      });
    }
    return { ports, rows, entries };
  }

  function renderPiano(snapshot) {
    if (!refs.pianoPorts || !refs.pianoRoll) return;
    const { ports, rows, entries } = pianoEntries(snapshot);
    const selection = snapshot.selection;
    nodeIndex.clear();
    refs.pianoPorts.style.gridTemplateColumns = `var(--piano-label-w) repeat(${ports.length}, minmax(var(--piano-col-w), 1fr))`;
    refs.pianoPorts.innerHTML = `<div class="piano-port-head">HOST / PORT</div>${ports
      .map((port) => `<div class="piano-port-head ${[80, 443, 8080, 8443].includes(port) ? 'is-cve' : ''}">:${port}</div>`)
      .join('')}`;
    if (!rows.length) {
      refs.pianoRoll.innerHTML = `
        <div id="piano-empty" class="piano-empty">
          <span class="piano-empty-line"></span>
          <p>AWAITING RECON TELEMETRY</p>
          <span>Subdomains become lanes; ports become keys; CPE blocks become notes.</span>
        </div>`;
      if (refs.pianoMeta) refs.pianoMeta.textContent = '0 LANES / 0 BLOCKS';
      return;
    }
    let blockCount = 0;
    const rowMarkup = rows
      .map((row) => {
        const cells = ports
          .map((port) => {
            const items = row.cells.get(port) || [];
            if (!items.length) return '<div class="piano-cell"></div>';
            blockCount += items.length;
            const blocks = items
              .map((item) => {
                const severityClass =
                  item.severity >= 4 ? 'is-critical' : item.severity >= 3 ? 'is-high' : '';
                const kindClass = item.kind === 'technology' ? 'is-tech' : 'is-service';
                const selectedClass =
                  selection &&
                  selection.kind === item.kind &&
                  String(selection.key) === String(item.key)
                    ? 'is-selected'
                    : '';
                return `<button class="piano-block ${kindClass} ${severityClass} ${selectedClass}" type="button" data-piano-key="${subdomainAttribute(item.key)}" title="${subdomainAttribute(item.key)}"><span class="piano-block-label">${subdomainText(item.label)}</span>${item.cveCount ? `<span class="piano-block-code">CVE ${item.cveCount}</span>` : ''}</button>`;
              })
              .join('');
            return `<div class="piano-cell">${blocks}</div>`;
          })
          .join('');
        const severityClass =
          row.severity >= 4 ? 'is-critical' : row.severity >= 3 ? 'is-high' : row.severity >= 2 ? 'is-medium' : 'is-low';
        return `<div class="piano-row" data-subdomain="${subdomainAttribute(row.subdomain.name)}"><div class="piano-lane-label"><span class="piano-lane-risk ${severityClass}"></span><b>${subdomainText(row.subdomain.name)}</b></div>${cells}</div>`;
      })
      .join('');
    refs.pianoRoll.innerHTML = `<div class="piano-grid" style="--piano-cols:${ports.length}">${rowMarkup}</div><div class="piano-playhead" id="piano-playhead"></div>`;
    for (const [key, entry] of entries) nodeIndex.set(key, entry);
    if (refs.pianoMeta) {
      refs.pianoMeta.textContent = `${rows.length} LANES / ${blockCount} BLOCKS`;
    }
  }

  function subdomainText(value) {
    return String(value || '')
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;')
      .replaceAll('"', '&quot;');
  }

  function subdomainAttribute(value) {
    return subdomainText(value).replaceAll("'", '&#39;');
  }

  function waveformSeries(snapshot) {
    const summary = scanSummary(snapshot);
    const scan = snapshot.currentScan;
    const observed = Array.isArray(snapshot.latencySamples) ? snapshot.latencySamples : [];
    const count = 58;
    const values = [];
    for (let index = 0; index < count; index += 1) {
      if (observed.length) {
        values.push(observed[index % observed.length]);
        continue;
      }
      const wave = Math.sin(index * 0.52) * 0.22 + Math.sin(index * 0.19 + 1.2) * 0.11;
      const noise = pseudoRandom(scan?.id || 'wave', index) * 0.12;
      const baseline = summary.total > 0 ? 0.32 : 0.14;
      values.push(Math.max(0.02, baseline + wave + noise));
    }
    return values;
  }

  function drawWaveform(snapshot) {
    const prepared = prepareCanvas(refs.waveform);
    if (!prepared) return;
    const { ctx, width, height } = prepared;
    drawGrid(ctx, width, height, 22);
    const observed = Array.isArray(snapshot.latencySamples) ? snapshot.latencySamples : [];
    const services = (snapshot.assets?.subdomains || []).reduce(
      (sum, subdomain) => sum + (subdomain.services?.length || 0),
      0
    );
    if (!observed.length && !services) {
      ctx.save();
      ctx.strokeStyle = '#141414';
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(0, height / 2);
      ctx.lineTo(width, height / 2);
      ctx.stroke();
      ctx.strokeStyle = '#f5a9c8';
      ctx.beginPath();
      ctx.moveTo(0, height / 2 + 7);
      ctx.lineTo(width, height / 2 + 7);
      ctx.stroke();
      ctx.restore();
      if (refs.waveformP50) refs.waveformP50.textContent = '—';
      if (refs.waveformP95) refs.waveformP95.textContent = '—';
      if (refs.waveformRtt) refs.waveformRtt.textContent = '—';
      return;
    }
    const values = waveformSeries(snapshot);
    const max = Math.max(...values, 1);
    const min = Math.min(...values);
    const span = Math.max(0.001, max - min);
    const points = values.map((value, index) => ({
      x: (index / (values.length - 1)) * width,
      y: height - 8 - ((value - min) / span) * (height - 18)
    }));
    ctx.save();
    ctx.beginPath();
    ctx.moveTo(points[0].x, points[0].y);
    for (const point of points.slice(1)) ctx.lineTo(point.x, point.y);
    ctx.strokeStyle = '#141414';
    ctx.lineWidth = 1.1;
    ctx.stroke();
    ctx.beginPath();
    ctx.moveTo(points[0].x, points[0].y + 7);
    for (const point of points.slice(1)) ctx.lineTo(point.x, point.y + 7);
    ctx.strokeStyle = '#f5a9c8';
    ctx.lineWidth = 1;
    ctx.stroke();
    const last = points[points.length - 1];
    ctx.strokeStyle = '#e91e63';
    ctx.beginPath();
    ctx.moveTo(last.x, 0);
    ctx.lineTo(last.x, height);
    ctx.stroke();
    ctx.restore();
    const sorted = [...values].sort((left, right) => left - right);
    const p50 = sorted[Math.floor(sorted.length * 0.5)] || 0;
    const p95 = sorted[Math.floor(sorted.length * 0.95)] || 0;
    if (refs.waveformP50) refs.waveformP50.textContent = `${formatNumber(p50 * 120, 0)}ms`;
    if (refs.waveformP95) refs.waveformP95.textContent = `${formatNumber(p95 * 120, 0)}ms`;
    if (refs.waveformRtt) refs.waveformRtt.textContent = `${formatNumber(p50 * 120, 0)}ms`;
  }

  function drawScope(snapshot) {
    const prepared = prepareCanvas(refs.scope);
    if (!prepared) return;
    const { ctx, width, height } = prepared;
    drawGrid(ctx, width, height, 22);
    const items = snapshot.vulnerabilities?.items || [];
    const values = items.map((item) => Number(item.epss) || 0).sort((left, right) => left - right);
    if (!values.length) {
      ctx.save();
      ctx.strokeStyle = '#e91e63';
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(5, height - 8);
      ctx.lineTo(width - 5, height - 8);
      ctx.stroke();
      ctx.restore();
      if (refs.scopeMax) refs.scopeMax.textContent = '—';
      if (refs.scopeHigh) refs.scopeHigh.textContent = '0';
      if (refs.scopeAvg) refs.scopeAvg.textContent = '—';
      return;
    }
    const points = values;
    const max = Math.max(1, ...points);
    ctx.save();
    ctx.beginPath();
    points.forEach((value, index) => {
      const x = 5 + (index / Math.max(1, points.length - 1)) * (width - 10);
      const y = height - 7 - (value / max) * (height - 15);
      if (index === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.lineTo(width - 5, height - 7);
    ctx.lineTo(5, height - 7);
    ctx.closePath();
    ctx.fillStyle = 'rgba(248, 187, 208, 0.34)';
    ctx.fill();
    ctx.beginPath();
    points.forEach((value, index) => {
      const x = 5 + (index / Math.max(1, points.length - 1)) * (width - 10);
      const y = height - 7 - (value / max) * (height - 15);
      if (index === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = '#e91e63';
    ctx.lineWidth = 1.3;
    ctx.stroke();
    ctx.fillStyle = '#141414';
    points.forEach((value, index) => {
      if (index % 3 !== 0) return;
      const x = 5 + (index / Math.max(1, points.length - 1)) * (width - 10);
      const y = height - 7 - (value / max) * (height - 15);
      ctx.beginPath();
      ctx.arc(x, y, 1.4, 0, Math.PI * 2);
      ctx.fill();
    });
    ctx.restore();
    const average = points.reduce((sum, value) => sum + value, 0) / Math.max(1, points.length);
    if (refs.scopeMax) refs.scopeMax.textContent = formatPercent(max, 1);
    if (refs.scopeHigh) refs.scopeHigh.textContent = String(points.filter((value) => value >= 0.1).length);
    if (refs.scopeAvg) refs.scopeAvg.textContent = formatPercent(average, 1);
  }

  function drawSpectrum(snapshot) {
    const prepared = prepareCanvas(refs.spectrum);
    if (!prepared) return;
    const { ctx, width, height } = prepared;
    drawGrid(ctx, width, height, 22);
    const summary = scanSummary(snapshot);
    const levels = [
      { value: summary.critical, color: '#141414', accent: '#e91e63' },
      { value: summary.high, color: '#e91e63', accent: '#ff2e93' },
      { value: summary.medium, color: '#ff8db8', accent: '#e91e63' },
      { value: summary.low, color: '#b9b9bf', accent: '#8f8f95' }
    ];
    const max = Math.max(1, ...levels.map((level) => level.value));
    const slot = width / levels.length;
    const base = height - 8;
    levels.forEach((level, index) => {
      const barWidth = Math.max(6, slot * 0.56);
      const x = index * slot + (slot - barWidth) / 2;
      const barHeight = (level.value / max) * (height - 22);
      ctx.fillStyle = level.color;
      ctx.fillRect(x, base - barHeight, barWidth, barHeight);
      ctx.fillStyle = level.accent;
      ctx.fillRect(x, base - barHeight, barWidth, 2);
      ctx.fillStyle = '#6c6c72';
      ctx.font = '7px "JetBrains Mono", monospace';
      ctx.textAlign = 'center';
      ctx.fillText(['CRIT', 'HIGH', 'MED', 'LOW'][index], x + barWidth / 2, height - 1);
    });
    if (refs.spectrumCritical) refs.spectrumCritical.textContent = String(summary.critical);
    if (refs.spectrumHigh) refs.spectrumHigh.textContent = String(summary.high);
    if (refs.spectrumMedium) refs.spectrumMedium.textContent = String(summary.medium);
    if (refs.spectrumLow) refs.spectrumLow.textContent = String(summary.low);
  }

  function drawVector(snapshot) {
    const prepared = prepareCanvas(refs.vector);
    if (!prepared) return;
    const { ctx, width, height } = prepared;
    drawGrid(ctx, width, height, 22);
    const subdomains = snapshot.assets?.subdomains || [];
    const services = subdomains.reduce((sum, item) => sum + (item.services?.length || 0), 0);
    const cves = snapshot.vulnerabilities?.items || [];
    const nodes = [];
    const center = { x: width / 2, y: height / 2 };
    const count = Math.min(15, 3 + subdomains.length + Math.min(6, services) + Math.min(8, cves.length));
    for (let index = 0; index < count; index += 1) {
      const angle = (index / count) * Math.PI * 2 + pseudoRandom(snapshot.currentScan?.id || 'vector', index) * 0.4;
      const radius = 20 + pseudoRandom(snapshot.currentScan?.id || 'vector', index + 40) * Math.min(width, height) * 0.34;
      nodes.push({
        x: center.x + Math.cos(angle) * radius,
        y: center.y + Math.sin(angle) * radius,
        cve: index % 4 === 0
      });
    }
    ctx.save();
    ctx.strokeStyle = 'rgba(233, 30, 99, 0.58)';
    ctx.lineWidth = 0.8;
    for (const node of nodes) {
      ctx.beginPath();
      ctx.moveTo(center.x, center.y);
      ctx.bezierCurveTo(
        center.x + (node.x - center.x) * 0.25,
        center.y + (node.y - center.y) * 0.7,
        center.x + (node.x - center.x) * 0.7,
        center.y + (node.y - center.y) * 0.25,
        node.x,
        node.y
      );
      ctx.stroke();
    }
    for (let index = 0; index < nodes.length - 1; index += 2) {
      const first = nodes[index];
      const second = nodes[index + 1];
      ctx.beginPath();
      ctx.moveTo(first.x, first.y);
      ctx.quadraticCurveTo(center.x, center.y, second.x, second.y);
      ctx.strokeStyle = 'rgba(233, 30, 99, 0.28)';
      ctx.stroke();
    }
    for (const node of nodes) {
      ctx.beginPath();
      ctx.arc(node.x, node.y, node.cve ? 3 : 2, 0, Math.PI * 2);
      ctx.fillStyle = node.cve ? '#e91e63' : '#141414';
      ctx.fill();
    }
    ctx.beginPath();
    ctx.arc(center.x, center.y, 8, 0, Math.PI * 2);
    ctx.fillStyle = '#141414';
    ctx.fill();
    ctx.beginPath();
    ctx.arc(center.x, center.y, 11, 0, Math.PI * 2);
    ctx.strokeStyle = '#e91e63';
    ctx.stroke();
    ctx.restore();
    if (refs.vectorNodes) refs.vectorNodes.textContent = String(subdomains.length + services);
    if (refs.vectorEdges) refs.vectorEdges.textContent = String(services + cves.length);
    if (refs.vectorCves) refs.vectorCves.textContent = String(cves.length);
  }

  function renderTimeline(snapshot) {
    if (!refs.timelineMarkers) return;
    const items = timelineItems(snapshot);
    refs.timelineMarkers.replaceChildren();
    const seed = snapshot.currentScan?.id || 'timeline';
    items
      .slice()
      .sort((left, right) => Number(left.tri || 0) - Number(right.tri || 0))
      .slice(-28)
      .forEach((item, index) => {
        const marker = document.createElement('button');
        marker.type = 'button';
        marker.className = 'threat-marker is-cve';
        marker.dataset.cveId = item.cve_id;
        marker.title = `${item.cve_id} · ${severityLabel(item.severity)} · TRI ${formatNumber(item.tri, 2)}`;
        const x = 8 + pseudoRandom(seed, index * 3 + 1) * 84;
        const y = 12 + pseudoRandom(seed, index * 3 + 2) * 74;
        const tri = Number(item.tri || 0);
        marker.style.setProperty('--x', `${x}%`);
        marker.style.setProperty('--y', `${y}%`);
        marker.style.setProperty('--size', `${Math.round(12 + tri * 2.4)}px`);
        marker.style.setProperty('--opacity', `${clamp(0.5 + tri * 0.05, 0.5, 1)}`);
        marker.style.animationDelay = `${(index % 7) * 0.35}s`;
        if (item.kev) marker.classList.add('is-kev');
        if (snapshot.selection?.kind === 'cve' && snapshot.selection.key === item.cve_id) {
          marker.classList.add('is-selected');
        }
        if (snapshot.timelineFilter !== 'all') marker.classList.add('is-falling');
        refs.timelineMarkers.appendChild(marker);
      });
    if (refs.timelineEmpty) refs.timelineEmpty.classList.toggle('is-hidden', items.length > 0);
    const summary = summarizeRisk(items);
    if (refs.timelineScore) refs.timelineScore.textContent = formatNumber(summary.maxTri, 1);
    if (refs.timelineCount) refs.timelineCount.textContent = String(items.length);
    if (refs.timelineKev) refs.timelineKev.textContent = String(summary.kev);
    for (const button of $$('.key-grid-key', refs.keyGrid)) {
      button.classList.toggle('is-active', button.dataset.timelineFilter === snapshot.timelineFilter);
    }
  }

  function renderMeta(snapshot) {
    const scan = snapshot.currentScan;
    const target = scan?.target || 'NO TARGET';
    refs.deck.dataset.target = target;
    if (refs.pulseLive) {
      refs.pulseLive.textContent = scan ? statusLabel(scan.status) : 'STANDBY';
      refs.pulseLive.className = `live-badge ${scan?.status === 'running' ? 'is-live' : scan?.status === 'failed' ? 'is-error' : 'is-idle'}`;
    }
    if (refs.pulseStage) {
      refs.pulseStage.textContent = scan ? String(scan.stats?.stage || scan.status || 'IDLE').toUpperCase() : 'IDLE';
    }
    if (refs.pulseRate) {
      refs.pulseRate.textContent = formatNumber(scanRate(scan), 1);
    }
    if (refs.pulseElapsed) {
      refs.pulseElapsed.textContent = formatDuration(scanElapsed(scan));
    }
    if (refs.pianoPorts && !refs.pianoPorts.children.length) {
      const ports = servicePorts(snapshot.assets);
      refs.pianoPorts.style.gridTemplateColumns = `var(--piano-label-w) repeat(${ports.length}, minmax(var(--piano-col-w), 1fr))`;
      refs.pianoPorts.innerHTML = `<div class="piano-port-head">HOST / PORT</div>${ports
        .map((port) => `<div class="piano-port-head">:${port}</div>`)
        .join('')}`;
    }
    drawStages(snapshot);
  }

  function update(snapshot = currentState()) {
    renderMeta(snapshot);
    drawPulse(snapshot);
    renderHud(snapshot);
    renderTri(snapshot);
    renderPiano(snapshot);
    renderTimeline(snapshot);
    drawWaveform(snapshot);
    drawScope(snapshot);
    drawSpectrum(snapshot);
    drawVector(snapshot);
    if (snapshot.currentScanId !== lastScanId) {
      lastScanId = snapshot.currentScanId;
      lastMediaUrl = '';
      applyHudMedia(snapshot);
    }
  }

  function openPicker() {
    refs.hudInput?.click();
  }

  async function handleMediaFile(file) {
    if (!file) return;
    const allowed = !file.type || MEDIA_TYPES.has(file.type);
    if (!allowed) {
      notify('HUD media must be a GIF, PNG or WebP image', 'error', 'Operator HUD');
      return;
    }
    if (file.size > MAX_MEDIA_BYTES) {
      notify(`HUD media is limited to ${Math.round(MAX_MEDIA_BYTES / (1024 * 1024))} MiB`, 'error', 'Operator HUD');
      return;
    }
    state.setHudUploadState('uploading');
    renderHud(currentState());
    try {
      const result = await api.uploadHudMedia(file);
      state.setHudMedia(result);
      lastMediaUrl = '';
      applyHudMedia(currentState());
      renderHud(currentState());
      notify('Operator HUD media updated', 'success', 'SIGNAL PATCHED');
    } catch (error) {
      state.setHudError(error.message || String(error));
      renderHud(currentState());
      notify(`HUD upload failed: ${error.message || error}`, 'error', 'Operator HUD');
    }
  }

  refs.hudSet?.addEventListener('click', openPicker, { signal });
  refs.hudInput?.addEventListener(
    'change',
    () => {
      const file = refs.hudInput.files?.[0];
      refs.hudInput.value = '';
      if (file) handleMediaFile(file);
    },
    { signal }
  );
  refs.gif?.addEventListener(
    'error',
    () => {
      refs.gif.classList.add('is-missing');
      refs.hudStage?.classList.add('is-missing');
      refs.hudStage?.classList.remove('has-media');
    },
    { signal }
  );
  refs.gif?.addEventListener(
    'load',
    () => {
      refs.gif.classList.remove('is-missing');
      refs.hudStage?.classList.remove('is-missing');
      refs.hudStage?.classList.add('has-media');
    },
    { signal }
  );
  refs.hudStage?.addEventListener(
    'dragenter',
    (event) => {
      event.preventDefault();
      dragDepth += 1;
      state.setHudDragActive(true);
      refs.hudStage?.classList.add('is-dragging');
    },
    { signal }
  );
  refs.hudStage?.addEventListener(
    'dragover',
    (event) => {
      event.preventDefault();
      if (event.dataTransfer) event.dataTransfer.dropEffect = 'copy';
    },
    { signal }
  );
  refs.hudStage?.addEventListener(
    'dragleave',
    () => {
      dragDepth = Math.max(0, dragDepth - 1);
      if (dragDepth === 0) {
        state.setHudDragActive(false);
        refs.hudStage?.classList.remove('is-dragging');
      }
    },
    { signal }
  );
  refs.hudStage?.addEventListener(
    'drop',
    (event) => {
      event.preventDefault();
      dragDepth = 0;
      state.setHudDragActive(false);
      refs.hudStage?.classList.remove('is-dragging');
      const file = event.dataTransfer?.files?.[0];
      if (file) handleMediaFile(file);
    },
    { signal }
  );
  refs.pianoRoll?.addEventListener(
    'pointermove',
    (event) => {
      const grid = $('.piano-grid', refs.pianoRoll);
      const playhead = $('#piano-playhead', refs.pianoRoll);
      if (!grid || !playhead) return;
      const rect = grid.getBoundingClientRect();
      const x = clamp(event.clientX - rect.left, 0, rect.width);
      playhead.style.left = `${x}px`;
      playhead.style.opacity = '1';
    },
    { signal }
  );
  refs.pianoRoll?.addEventListener(
    'pointerleave',
    () => {
      const playhead = $('#piano-playhead', refs.pianoRoll);
      if (playhead) playhead.style.opacity = '0';
    },
    { signal }
  );
  refs.pianoRoll?.addEventListener(
    'click',
    (event) => {
      const block = event.target.closest('[data-piano-key]');
      if (!block) return;
      const entry = nodeIndex.get(block.dataset.pianoKey);
      if (entry) onSelect?.(entry.kind, entry.key, entry.item, { source: 'piano' });
    },
    { signal }
  );
  refs.pianoRoll?.addEventListener(
    'dblclick',
    (event) => {
      const block = event.target.closest('[data-piano-key]');
      if (!block) return;
      const entry = nodeIndex.get(block.dataset.pianoKey);
      if (entry) onOpen?.(entry);
    },
    { signal }
  );
  refs.timelineMarkers?.addEventListener(
    'click',
    (event) => {
      const marker = event.target.closest('[data-cve-id]');
      if (!marker) return;
      const item = (currentState().vulnerabilities?.items || []).find(
        (cve) => cve.cve_id === marker.dataset.cveId
      );
      if (item) onSelect?.('cve', item.cve_id, item, { source: 'timeline' });
    },
    { signal }
  );
  refs.timelineMarkers?.addEventListener(
    'dblclick',
    (event) => {
      const marker = event.target.closest('[data-cve-id]');
      if (!marker) return;
      const item = (currentState().vulnerabilities?.items || []).find(
        (cve) => cve.cve_id === marker.dataset.cveId
      );
      if (item) onOpen?.({ type: 'cve-detail', cve: item });
    },
    { signal }
  );
  refs.keyGrid?.addEventListener(
    'click',
    (event) => {
      const button = event.target.closest('[data-timeline-filter]');
      if (!button) return;
      state.setTimelineFilter(button.dataset.timelineFilter);
      update(currentState());
    },
    { signal }
  );

  const clockTimer = window.setInterval(() => updateHudClock(currentState()), 1000);
  const resizeObserver = new ResizeObserver(() => {
    drawWaveform(currentState());
    drawScope(currentState());
    drawSpectrum(currentState());
    drawVector(currentState());
  });
  if (refs.deck) resizeObserver.observe(refs.deck);

  update(currentState());

  return {
    update,
    destroy() {
      controller.abort();
      window.clearInterval(clockTimer);
      resizeObserver.disconnect();
    }
  };
}


