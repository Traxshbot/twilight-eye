<p align="center">
  <img src="docs/logo/twilight-eye.png" width="132" height="132" alt="Twilight Eye logo" />
</p>

<h1 align="center">TWILIGHT EYE</h1>

<p align="center"><strong>Personal EASM · CVE Intelligence · Asset Graph · AI Triage</strong></p>

<p align="center">
  <img src="https://img.shields.io/badge/STATUS-TWILIGHT-E91E63?style=for-the-badge&labelColor=141414" alt="Status: TWILIGHT" />
  <img src="https://img.shields.io/badge/release-v1.0.0-E91E63?style=for-the-badge&labelColor=141414" alt="Release v1.0.0" />
  <a href="https://github.com/Traxshbot/twilight-eye/actions/workflows/ci.yml"><img src="https://github.com/Traxshbot/twilight-eye/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <img src="https://img.shields.io/badge/Python-3.11%2B-141414?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/License-MIT-E91E63?style=for-the-badge&labelColor=141414" alt="MIT License" />
</p>

Модульная система **киберразведки и аудита внешнего периметра** (External Attack Surface
Management) для персонального/командного использования: инвентаризация внешних активов,
анализ технологического стека, сопоставление с базами CVE и приоритизация рисков
с AI-триажом.

> **Дисклеймер.** Инструмент строго **defensive-only**: предназначен для аудита *собственных*
> ресурсов и легитимного OSINT. Все проверки неинвазивные (пассивный сбор + GET-запросы
> с rate limiting). Использование против активов, которыми вы не владеете или на которые
> не имеете письменного разрешения, запрещено.

---

## Скриншоты

| Telemetry Deck | CVE Global |
|---|---|
| ![Twilight Eye — Telemetry Deck](docs/screenshots/telemetry.jpg) | ![Twilight Eye — CVE Global](docs/screenshots/cve-global.jpg) |
| **Граф зависимостей и AI-прогноз** | **AI-чат и фильтр периметра** |
| ![Twilight Eye — Dependency Graph & AI Forecast](docs/screenshots/dependency-forecast.jpg) | ![Twilight Eye — AI Chat & Perimeter Filter](docs/screenshots/ai-chat-filter.jpg) |

---

## Возможности

| Модуль | Что делает |
|---|---|
| **1. Recon Engine** | Пассивный сбор субдоменов через Certificate Transparency (`crt.sh`); асинхронный DNS-резолвинг (A/AAAA/CNAME/TXT/MX) с защитой от DNS-wildcard; неинвазивный опрос web-портов (80/443/8080/8443) с глобальным rate limit; сбор заголовков, title, favicon-hash, метаданных TLS-сертификата; fingerprinting → CPE 2.3 |
| **2. Asset Graph** | Граф `Domain → Subdomain → IP → Service → Technology/CPE → CVE` (NetworkX + SQLite), экспорт в JSON / Cytoscape.js / GraphML, **дифференциальный анализ** между сканами (новые/пропавшие хосты, порты, технологии, CVE) |
| **3. CVE & Threat Intel** | Строгий поиск по NVD REST API 2.0 (только подтверждённые CPE-совпадения, включая version-ranges — без галлюцинаций), сверка с **CISA KEV**, баллы **FIRST EPSS**; локальный кэш ответов (TTL) для экономии лимитов NVD |
| **4. AI Oracle & Reporting** | RAG-контекст из структурированного JSON (только фактические данные NVD/KEV/EPSS); LLM триажит применимость CVE (false-positive detection), генерирует план устранения и Executive Summary; Markdown/JSON отчёты |

**Формула риска (Twilight Risk Index, 0–10):**

```
TRI = 10 × (0.45·CVSSₙ + 0.25·EPSSₙ + 0.30·KEV) × exposure
       где KEV ∈ {0,1}, exposure = 1.1 (external) / 0.6 (internal)
       если CVE в CISA KEV → TRI ≥ 8.0 (floor)
       EPSSₙ — piecewise-нормализация вероятности EPSS (0.5+ → 1.0, 0.1+ → 0.8, 0.01+ → 0.5, ...)
```

Severity: ≥9 critical · ≥7 high · ≥4 medium · >0 low.

## Архитектура

```
┌────────────┐   events    ┌──────────────────────────────────────────────┐
│  CLI (twi) │────────────▶│  ScanPipeline (event-driven stages)          │
│  FastAPI   │             │  recon → dns → probe → fingerprint → intel   │
└────────────┘             └───────┬──────────────┬───────────────────────┘
                                   │              │
                    ┌──────────────▼───┐   ┌──────▼─────────────────┐
                    │ scanners/        │   │ intel/                 │
                    │ crtsh · dns ·    │   │ NVD 2.0 · CISA KEV ·   │
                    │ http · tls · cpe │   │ FIRST EPSS (+ cache)   │
                    └──────────────┬───┘   └──────┬─────────────────┘
                                   │              │
                    ┌──────────────▼──────────────▼─────────────────┐
                    │ storage: SQLite (aiosqlite + SQLAlchemy 2.0)  │
                    │ core/graph.py → NetworkX → Cytoscape JSON     │
                    └──────────────┬────────────────────────────────┘
                                   │
                    ┌──────────────▼────────────────────────────────┐
                    │ ai/oracle.py → LLM (OpenAI-compat / Ollama)   │
                    │ api/ FastAPI + dashboard (Tailwind+Cytoscape) │
                    └───────────────────────────────────────────────┘
```

## Установка

```bash
python -m venv .venv
source .venv/Scripts/activate        # Windows Git Bash (Linux: source .venv/bin/activate)
pip install -e ".[dev]"
cp .env.example .env                 # заполнить ключи (минимум: NVD_API_KEY рекомендуется)
```

## Быстрый старт (CLI)

```bash
# Полный пайплайн (passive): CT → DNS → HTTP → CPE → NVD/KEV/EPSS → риск
twi scan example.com

# С AI-триажем (нужен LLM-эндпоинт, по умолчанию Ollama на localhost:11434)
twi scan example.com --ai

# Расширенные порты + DNS-bruteforce по встроенному мини-словарю (DNS-only, безопасно)
twi scan example.com --deep --brute --rate 5

twi scans                     # список сканов
twi report <scan-id>          # Markdown/JSON/HTML-отчёт (--format html, --out report.html)
twi export-graph <scan-id> --format cytoscape --out graph.json
twi diff <scan-id>            # что изменилось с прошлого скана домена
twi ai <scan-id>              # (пере)запустить AI-оракул

# CVE Global: локальная БД + live NVD / OSV.dev / GitHub Advisory / KEV / EPSS
twi search CVE-2024-3094
twi search "nginx 1.18" --severity critical,high --kev
twi search CWE-79 --min-epss 0.1
twi search GHSA-xxxx-xxxx-xxxx --no-live   # только локальный каталог

# SBOM / lockfile: OSV + GHSA + KEV + EPSS + TRI и Top Remediation Actions
twi sbom requirements.txt
twi sbom package-lock.json --exposure external

# Предзагрузка свежих KEV и EPSS в SQLite-кэш
twi sync-feeds

# Автономный HTML-отчёт в стилистике DAW
twi report <scan-id> --format html --out twilight-report.html
```

## API + Dashboard

```bash
twi serve                     # http://127.0.0.1:8000  (dashboard на /)
```

Основные эндпоинты:

| Метод | Путь | Описание |
|---|---|---|
| GET | `/api/health` | статус |
| GET/POST | `/api/scans` | список / запуск скана `{target, use_ai, deep, brute}` |
| GET | `/api/scans/{id}` | статус + счётчики |
| GET | `/api/scans/{id}/assets` | субдомены, резолвинги, IP, сервисы и OSINT-поля |
| GET | `/api/scans/{id}/osint` | RDAP, SaaS/cloud, Wayback, passive sources, posture-аудит и обогащение IP (ASN/Shodan) |
| GET | `/api/scans/{id}/vulnerabilities` | CVE с CVSS/EPSS/KEV/TRI, CWE, PoC-ссылками и triage-статусом |
| GET | `/api/scans/{id}/graph?format=cytoscape\|json\|graphml` | граф активов, включая ASN/Org-узлы |
| GET | `/api/scans/{id}/report.md` | Markdown-отчёт |
| GET | `/api/scans/{id}/report.json` | JSON-отчёт со всеми фактами |
| GET | `/api/scans/{id}/report.html` | Автономный HTML-отчёт без внешних CDN |
| GET | `/api/scans/{id}/diff` | дифф с прошлым сканом |
| GET | `/api/cve` | локальный каталог CVE: поиск, фильтры и remediation matrix (`q`, `severity`, `kev`, `min_tri`, `min_epss`, `scan_id`, `page`) |
| GET | `/api/cve/search` | CVE Global live search (`q`, `severity`, `kev`, `min_epss`, `live`, `limit`); `q` принимает CVE, GHSA, CWE, CPE 2.3 или `product version` |
| PATCH | `/api/cve/{cve_id}/triage` | Сохранить triage-статус (`open`, `confirmed`, `false_positive`, `accepted_risk`, `patched`) для target/CPE |
| POST | `/api/sbom/scan` | Загрузить requirements.txt / package-lock.json / go.mod / Cargo.lock / CycloneDX JSON и получить findings + TRI |
| GET | `/api/search` | поиск для command palette по сканам, субдоменам, IP и CVE (`q`) |
| POST/GET | `/api/scans/{id}/ai` | запуск/статус AI-триажа |
| POST | `/api/hud/media` | загрузка GIF/PNG/WebP для Operator HUD (multipart `file`, до 16 MiB) |

Dashboard: светлая DAW-оболочка «Light Cyber DAW × Rhythm-Game Telemetry × Obsidian Workspace»
с Vault Explorer, вкладками `01_TELEMETRY_DECK` → `06_AI_ORACLE`, Split View и Context Inspector.
`01_TELEMETRY_DECK` содержит dot-matrix pulse monitor, Operator HUD с загрузкой GIF,
piano-roll матрицу сервисов/CPE, waveform/EPSS/severity/vector-виджеты, TRI rotary dial и
rhythm-game threat timeline. Также доступны интерактивный граф (Cytoscape.js), CVE Global Explorer
с переключателем `[LOCAL DB / LIVE GLOBAL SEARCH]`, Top Remediation Actions, SBOM/lockfile scanner,
досье активов/CVE с RDAP/ASN/Shodan/SaaS/Wayback, `04_OSINT_ARCHIVE` с posture-аудитом,
triage-статусы CVE, diff, AI Oracle, Markdown/JSON/HTML-отчёты, New Scan с live-прогрессом
и палитра `Ctrl+K`.

Клавиши: `Ctrl+K` — палитра, `/` — фильтр Vault, `Q W E R T Y U I` — фильтры Threat Timeline
(`ALL / KEV / CRIT / HIGH / MED / EPSS>10% / AI_CONFIRMED / DIFF`), `Ctrl+click` по вкладке —
Split View. GIF/PNG/WebP для Operator HUD можно перетащить прямо на HUD-карточку или выбрать
через `[SET GIF]`; файл сохраняется в `dashboard/assets/operator.gif`.

## Конфигурация (`.env`)

| Переменная | По умолчанию | Описание |
|---|---|---|
| `TWILIGHT_DB_PATH` | `data/twilight.db` | SQLite файл |
| `NVD_API_KEY` | — | ключ NVD (5→50 req/30s) |
| `LLM_API_BASE` | `http://localhost:11434/v1` | OpenAI-compatible эндпоинт |
| `LLM_MODEL` | `llama3.1:8b` | модель |
| `LLM_REPORT_LANGUAGE` | `ru` | язык AI-отчёта (`ru`/`en`) |
| `TWILIGHT_PROBE_RATE` | `10` | глобальный rate limit HTTP (rps) |
| `TWILIGHT_PROBE_PORTS` | `80,443,8080,8443` | порты web-зонда |
| `TWILIGHT_ALLOW_PRIVATE_TARGETS` | `false` | разрешить probing приватных/loopback/reserved IP (анти-SSRF защита включена по умолчанию) |
| `TWILIGHT_CERTSPOTTER_ENABLED` | `true` | параллельный CertSpotter рядом с crt.sh |
| `TWILIGHT_PASSIVE_OSINT_ENABLED` | `true` | OTX / HackerTarget / AnubisDB / Wayback CDX |
| `TWILIGHT_ENRICHMENT_ENABLED` | `true` | RDAP + RIPE Stat ASN/prefix + Shodan InternetDB |
| `SHODAN_API_KEY` | — | опциональный полный Shodan Host API |
| `GITHUB_TOKEN` | — | поднимает лимит GitHub Advisory до 5000 req/h |
| `TWILIGHT_LIVE_SEARCH_TIMEOUT` | `18` | таймаут live-запросов CVE Global |
| `TWILIGHT_POSTURE_ENABLED` | `true` | пассивный аудит headers/TLS/DMARC/CAA/security.txt |
| `TWILIGHT_SBOM_MAX_BYTES` | `8388608` | максимум размера lockfile для `/api/sbom/scan` |
| `TWILIGHT_EPSS_CATALOG_URL` | `epss.cyentia.com/...csv.gz` | источник полного EPSS-каталога для `twi sync-feeds` |

Полный список — в `.env.example`.

## Тестирование

```bash
pytest          # все внешние источники замоканы (respx), e2e пайплайна включён
```

Покрытие: fingerprint→CPE, риск-формула, crt.sh и CertSpotter (нормализация/границы домена),
DNS+wildcard+NS/CAA/SPF/DMARC/SaaS, passive OSINT, RDAP/RIPE/InternetDB, HTTP probe
(заголовки/title/favicon), NVD-матчинг версий и кэш, OSV/GHSA, KEV/EPSS и EPSS catalog,
CVE Global merge, remediation matrix, posture headers/TLS/security.txt/dangling CNAME,
SBOM-парсеры и сканер, triage persistence/API/stats, HTML-отчёт, миграции SQLite,
граф с ASN/Org, дифф, отчёты, AI-оракул (мок LLM), REST API, полный e2e пайплайн
на замоканных источниках.

## Структура проекта

```
twilight/
  core/       config, events, models, database, repository, risk, ratelimit, graph, diff, correlator, pipeline
  scanners/   crtsh (+CertSpotter), passive_osint, dns_resolver, enrichment, posture, http_probe, tls, fingerprint (→ CPE)
  intel/      cache, nvd, osv, ghsa, kev, epss, sbom, cve_v5, circl, cve_lookup (CVE Global + remediation)
  ai/         llm (OpenAI-compat), oracle (RAG-контекст, триаж), forecaster, chat
  reporting/  reports (Markdown/JSON/autonomous HTML)
  api/        routes (FastAPI), app (uvicorn entry)
  cli.py      typer CLI (twi)
dashboard/    index.html
  css/        daw-theme.css (light DAW / paper / magenta)
  js/         app.js · daw_widgets.js · graph.js · vault_inspector.js · api.js · state.js · i18n.js
  assets/     operator.gif (HUD upload target) + .gitkeep
  vendor/     local fallbacks for Cytoscape, Lucide and Marked
docs/         logo/twilight-eye.{svg,png} · screenshots/*.jpg
tests/        pytest + pytest-asyncio + respx
```

## CVE Global: региональные фиды, VEX, patch lookup и watchlists

Дополнительный слой CVE Global:

- **Региональные фиды** — JVN iPedia (XML/JSON) и CERT-FR (RSS/JSON) с жёстким timeout 10s, кэшем и деградацией без падения скана. `exploit_refs` (Exploit-DB, Metasploit, Nuclei) сохраняются только как метаданные.
- **Аналитика оценок** — merge alias/provenance, детект конфликта CVSS NVD vs CNA (порог 1.5), маппинг CWE → CAPEC → MITRE ATT&CK.
- **EPSS velocity** — таблица `epss_history`, поля `epss_delta` и `epss_spike`. Скачок: `delta >= 0.05` или рост не менее чем в 2 раза за 24–72 часа. Бонус TRI `+0.5`, итог ограничен 10.0.
- **VEX** — импорт OpenVEX и CSAF 2.0 (`POST /api/vex/import`), статусы `not_affected`, `affected`, `fixed`, `under_investigation`. `not_affected` исключает CVE из активного TRI, но остаётся доступным через `include_not_affected=true`.
- **Patch lookup** — `twi patch "KB5034441"`, `twi patch "nginx 1.24.0"` или `twi patch CVE-2024-3094`; поиск по локальной БД, NVD, OSV и GHSA.
- **Watchlists и fresh feed** — `GET/POST/DELETE /api/watchlists`, `GET /api/cve/fresh?period=24h|7d&watchlist_only=false`. Источники: CIRCL `/last`, NVD и локальная БД; совпадения watchlist подсвечиваются.

### Новые API endpoints

| Метод | Endpoint | Назначение |
|---|---|---|
| GET | `/api/cve/fresh` | Свежие CVE за 24 часа или 7 дней, фильтр `watchlist_only` |
| GET/POST | `/api/watchlists` | Список и создание watchlist (`vendor`, `product`, `cpe`, `cwe`, `keyword`) |
| DELETE | `/api/watchlists/{id}` | Удаление watchlist |
| GET | `/api/patches/lookup?q=...` | Поиск CVE по KB, патчу, версии продукта или CVE-ID |
| POST | `/api/vex/import` | Импорт OpenVEX / CSAF 2.0 (до 8 MiB) |
| GET | `/api/vex/rules` | Активные VEX-правила |

### Производительность и локализация

- `TWILIGHT_MAX_SUBDOMAINS=120`, `TWILIGHT_OSINT_TIMEOUT=12`, `TWILIGHT_SCAN_TIMEOUT=180`, `TWILIGHT_CONCURRENCY=20`.
- Приоритет при обрезке периметра: целевой домен, имена из Certificate Transparency, затем короткие имена.
- Бюджет скана 180 секунд: по истечении оставшиеся стадии пропускаются с предупреждением, частичные результаты сохраняются.
- Dashboard: RU по умолчанию, переключатель `[RU / EN]` в верхней панели, файл `dashboard/js/i18n.js`; технические идентификаторы (`CVE-*`, `CPE 2.3`, `CVSS`, `EPSS`, `CISA KEV`, `RDAP`, `ASN`) не переводятся.
- CVE Global: scatter CVSS × EPSS, клиентская пагинация 25/50/100, режимы «Скан»/«База», свежие 24ч/7д, watchlist, patch/KB, импорт VEX, бейджи источников, score conflict, EPSS spike и неподтверждённых версий.
- Vault-дерево ограничено 50 дочерними узлами на уровень с кнопкой «Показать ещё (+50)», поиск с debounce 150 ms.
- Граф: Obsidian-стиль (круги, semantic zoom < 0.85, локальный режим при > 60 узлах, подсветка соседей и пути к домену, настройки размера/отталкивания/порога подписей/глубины).

## CVE JSON 5.0 / CIRCL Vulnerability-Lookup

- `twilight/intel/cve_v5.py` — клиент официального CVE Services API `https://cveawg.mitre.org/api/cve/{cve_id}` с кэшем `intel/cache.py`. Из CNA-контейнера извлекаются описание, CVSS v4.0/v3.1, затронутые продукты, точные диапазоны версий (`lessThan`, `lessThanOrEqual`), CWE и официальные ссылки.
- `twilight/intel/circl.py` — клиент CIRCL Vulnerability-Lookup: `GET /api/cve/{cve_id}` и `GET /api/last/{limit}`. Поддерживаются CVE JSON 5.x, OSV-совместимые записи и CSAF-бюллетени; извлекаются `EUVD-*`, `GCVE-*`, алиасы и связанные бюллетени.
- Оба клиента вызываются параллельно с NVD / OSV.dev / GHSA при поиске по CVE-ID, а также обогащают результаты CveLookupService и fresh feed. CNA-описание и CNA-CVSS появляются даже при отсутствии разметки NVD.
- Настройки: `TWILIGHT_CVE_SERVICES_ENABLED`, `TWILIGHT_CVE_SERVICES_BASE`, `TWILIGHT_CVE_SERVICES_TIMEOUT`, `TWILIGHT_CVE_SERVICES_CACHE_TTL`, `TWILIGHT_CIRCL_VULNERABILITY_ENABLED`, `TWILIGHT_CIRCL_VULNERABILITY_BASE`, `TWILIGHT_CIRCL_VULNERABILITY_TIMEOUT`, `TWILIGHT_CIRCL_VULNERABILITY_CACHE_TTL`.

## Корреляция зависимостей и AI-прогноз рисков

- `twilight/core/correlator.py` — `shared_ip`, `shared_asn`, `san_cert_link`, `cname_chain`, `saas_dependency`; choke points по связности, TRI и posture.
- `twilight/ai/forecaster.py` — компактный JSON-снимок поверхности, Pydantic v2-валидация 3–6 сценариев, точные `node_ids` из графа, сохранение в `risk_forecasts`.
- DeepSeek V4.1 / OpenAI-compatible JSON-клиент: `response_format=json_object`, схема и слово `json` в промте, чтение только `choices[0].message.content`, игнорирование `reasoning_content`, лимит не ниже 4096 токенов и retry при пустом/невалидном ответе.
- API: `POST /api/scans/{id}/forecast`, `GET /api/scans/{id}/forecast`, `GET /api/scans/{id}/graph?include_forecast=true`.
- CLI: `twi forecast <scan-id>`.
- UI: режим «Зависимости и AI-прогноз», панель сценариев на графе, подсветка цепочек, карточки трендов 30/90 дней, choke points и кнопка «Показать на графе» во вкладке AI Oracle.

## AI-чат периметра и большие объёмы данных

- `Repository.get_compact_scan_summary()` — компактный паспорт скана: counts, ASN/провайдеры, SaaS, технологии, порты, severity, KEV и top-10 CVE по TRI.
- `Repository.filter_perimeter()` — SQL-фильтрация по домену, ASN/провайдеру, портам, технологиям, CVE, severity, KEV, подтверждённым версиям, TRI/EPSS и posture; возвращает точные counts и `matched_node_ids`.
- `twilight/ai/chat.py` — двухэтапный copilot: LLM возвращает строгий JSON-фильтр, Python выполняет SQL и формирует точный ответ. История — последние 8 сообщений, промт не содержит весь инвентарь.
- `chat_messages` — история диалога в SQLite; `GET/POST/DELETE /api/scans/{id}/chat`, глобальный режим через `scan_id=0`.
- UI: вкладка `ИИ-ЧАТ` в инспекторе, кнопка `AI-ЧАТ`, `Ctrl+I`, пресеты, авто-фильтр, розовый баннер статуса, подсветка графа и фильтрация Vault/CVE.
- Для DeepSeek V4.1 сохранены строгий JSON mode, schema prompt, `max_tokens >= 4096`, очистка markdown и игнорирование `reasoning_content`.

## Лицензия и безопасность

- Лицензия: **MIT** (`LICENSE`).
- Политика безопасности: `SECURITY.md`.
- Правила контрибуции: `CONTRIBUTING.md`.
- История релиза: `CHANGELOG.md`.
- CI: `.github/workflows/ci.yml` (Python 3.11/3.12, `ruff`, `pytest`, `pip check`).
- Секреты хранятся только в `.env`; он исключён из git. Используйте `.env.example`.

## Roadmap

- Расширенный port-scan (TCP connect, настраиваемый) — остаёмся в рамках неинвазивности
- Memgraph/Neo4j backend для графа (сейчас NetworkX)
- Scheduler: периодические сканы + алерты на диффы (webhook/Telegram)
- Экспорт OSINT-досье в JSON/STIX 2.1
