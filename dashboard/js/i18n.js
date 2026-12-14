/* Twilight Eye i18n — RU by default, EN available from the top bar. */

const STORAGE_KEY = 'twilight-locale';
const SUPPORTED = new Set(['ru', 'en']);

const DICT = {
  /* Shell */
  'PERSONAL EASM / DEFENSIVE': 'ПЕРСОНАЛЬНЫЙ EASM / ЗАЩИТА',
  'DAW TELEMETRY / DEFENSIVE EASM': 'DAW ТЕЛЕМЕТРИЯ / ЗАЩИТНЫЙ EASM',
  'PASSIVE PERIMETER / DEFENSIVE ONLY': 'ПАССИВНЫЙ ПЕРИМЕТР / ТОЛЬКО ЗАЩИТА',
  'DEFENSIVE PERIMETER / PASSIVE ONLY': 'ЗАЩИТНЫЙ ПЕРИМЕТР / ТОЛЬКО ПАССИВНО',
  'NO SCAN SELECTED': 'СКАН НЕ ВЫБРАН',
  'Choose a scan or start a new passive perimeter run.':
    'Выберите скан или запустите новый пассивный обход периметра.',
  'Start a passive scan to construct the domain → IP → CPE → CVE matrix.':
    'Запустите пассивный скан, чтобы построить матрицу домен → IP → CPE → CVE.',
  'Select an asset, CVE or graph node': 'Выберите актив, CVE или узел графа',
  'SELECT AN ASSET, CVE OR GRAPH NODE': 'ВЫБЕРИТЕ АКТИВ, CVE ИЛИ УЗЕЛ ГРАФА',
  'NO SCAN': 'НЕТ СКАНА',
  'IDLE': 'ОЖИДАНИЕ',
  'PROPERTIES': 'СВОЙСТВА',
  'BACKLINKS': 'ОБРАТНЫЕ СВЯЗИ',
  'Select an entity to inspect.': 'Выберите сущность для просмотра.',
  'COPY REF': 'КОПИРОВАТЬ ССЫЛКУ',
  'SEARCH DOMAINS, IPs, CVE, CPE OR RUN A COMMAND:':
    'ПОИСК ДОМЕНОВ, IP, CVE, CPE ИЛИ КОМАНДА:',
  'Command palette': 'Командная палитра',
  'OPEN': 'ОТКРЫТЬ',
  'COPY': 'КОПИРОВАТЬ',
  'CLOSE': 'ЗАКРЫТЬ',
  'REFRESH': 'ОБНОВИТЬ',
  'RESET': 'СБРОС',
  'CLEAR': 'ОЧИСТИТЬ',
  'APPLY': 'ПРИМЕНИТЬ',
  'CANCEL': 'ОТМЕНА',
  'SAVE': 'СОХРАНИТЬ',
  'DELETE': 'УДАЛИТЬ',
  'SEARCH': 'ПОИСК',
  'FILTER': 'ФИЛЬТР',
  'STATUS': 'СТАТУС',
  'TARGET': 'ЦЕЛЬ',
  'SEVERITY': 'КРИТИЧНОСТЬ',
  'SOURCES': 'ИСТОЧНИКИ',
  'SOURCE': 'ИСТОЧНИК',
  'VERSION': 'ВЕРСИЯ',
  'PRODUCT': 'ПРОДУКТ',
  'VENDOR': 'ПРОИЗВОДИТЕЛЬ',
  'PACKAGE': 'ПАКЕТ',
  'DESCRIPTION': 'ОПИСАНИЕ',
  'REFERENCES': 'ССЫЛКИ',
  'PUBLISHED': 'ОПУБЛИКОВАНО',
  'MODIFIED': 'ИЗМЕНЕНО',
  'FINDINGS': 'НАХОДКИ',
  'PACKAGES': 'ПАКЕТЫ',
  'MAX TRI': 'МАКС. TRI',
  'max TRI': 'макс. TRI',
  'ACTIONS': 'ДЕЙСТВИЯ',
  'DETAILS': 'ДЕТАЛИ',
  'OVERVIEW': 'ОБЗОР',
  'TIMELINE': 'ХРОНОЛОГИЯ',
  'SCANS': 'СКАНЫ',
  'ASSETS': 'АКТИВЫ',
  'SERVICES': 'СЕРВИСЫ',
  'TECHNOLOGIES': 'ТЕХНОЛОГИИ',
  'VULNERABILITIES': 'УЯЗВИМОСТИ',
  'WATCHLISTS': 'СПИСКИ НАБЛЮДЕНИЯ',
  'FRESH': 'СВЕЖИЕ',
  'PATCH / KB': 'ПАТЧ / KB',
  'IMPORT VEX': 'ИМПОРТ VEX',
  'REPORT': 'ОТЧЁТ',
  'GRAPH': 'ГРАФ',
  'TABLE': 'ТАБЛИЦА',
  'CARDS': 'КАРТОЧКИ',
  'SCATTER': 'ДИАГРАММА',
  'THIS SCAN': 'ЭТОТ СКАН',
  'ALL SCANS': 'ВСЕ СКАНЫ',
  'LOCAL DB': 'ЛОКАЛЬНАЯ БД',
  'LIVE GLOBAL': 'ГЛОБАЛЬНЫЙ ПОИСК',
  'CISA KEV': 'CISA KEV',
  'AI CONFIRMED': 'ПОДТВЕРЖДЕНО AI',
  'AI TRIAGE': 'AI-ТРИАЖ',
  'AI TRIAGE AFTER SCAN': 'AI-ТРИАЖ ПОСЛЕ СКАНА',
  'MIN TRI': 'МИН. TRI',
  'SORT': 'СОРТИРОВКА',
  'CVE ID': 'CVE ID',
  'KEV FIRST': 'СНАЧАЛА KEV',
  'ALL CONFIRMED MATCHES': 'ВСЕ ПОДТВЕРЖДЁННЫЕ СОВПАДЕНИЯ',
  'CONFIRMED CVE MATCHES': 'ПОДТВЕРЖДЁННЫЕ СОВПАДЕНИЯ CVE',
  'SCAN SBOM / LOCKFILE': 'СКАН SBOM / LOCKFILE',
  'TOP REMEDIATION ACTIONS': 'ГЛАВНЫЕ ДЕЙСТВИЯ ПО УСТРАНЕНИЮ',
  'estimated TRI reduction': 'ожидаемое снижение TRI',
  'advisory required': 'требуется рекомендация',
  'No package vulnerabilities matched OSV/GHSA.':
    'Уязвимости пакетов в OSV/GHSA не найдены.',
  'degraded:': 'деградация:',
  'LOADING': 'ЗАГРУЗКА',
  'DECRYPTING VAULT INDEX': 'РАСШИФРОВКА ИНДЕКСА ХРАНИЛИЩА',
  'DAW TELEMETRY DECK': 'DAW ПАНЕЛЬ ТЕЛЕМЕТРИИ',
  'ASSET VECTOR': 'ВЕКТОР АКТИВОВ',
  'CVE GLOBAL': 'CVE ГЛОБАЛЬНО',
  'OSINT ARCHIVE': 'АРХИВ OSINT',
  'SCAN DIFF': 'РАЗНИЦА СКАНОВ',
  'AI ORACLE': 'AI ОРАКУЛ',
  'TELEMETRY_DECK': 'ТЕЛЕМЕТРИЯ',
  'ASSET_VECTOR': 'ВЕКТОР_АКТИВОВ',
  'CVE_GLOBAL': 'CVE_ГЛОБАЛЬНО',
  'OSINT_ARCHIVE': 'АРХИВ_OSINT',
  'SCAN_DIFF': 'РАЗНИЦА_СКАНОВ',
  'AI_ORACLE': 'AI_ОРАКУЛ',
  'NEW PERIMETER SCAN': 'НОВЫЙ СКАН ПЕРИМЕТРА',
  'Only scan domains you own or have written authorization to assess.':
    'Сканируйте только домены, которыми владеете или на оценку которых есть письменное разрешение.',
  'STANDARD': 'СТАНДАРТНЫЙ',
  'DEEP PORTS': 'ГЛУБОКИЕ ПОРТЫ',
  'DEEP PORT SET': 'НАБОР ГЛУБОКИХ ПОРТОВ',
  'DNS WORDLIST': 'СЛОВАРЬ DNS',
  'Safe, low-volume DNS-only enumeration of common labels.':
    'Безопасный низкообъёмный перебор частых имён только через DNS.',
  'Requires the Ollama or OpenAI-compatible endpoint configured in .env.':
    'Требуется endpoint Ollama или OpenAI-совместимый, настроенный в .env.',
  'Token-bucket rate limiting, private-IP guard, no redirects, no exploit payloads. Defensive use only.':
    'Ограничение скорости token-bucket, защита частных IP, без редиректов и эксплойтов. Только защитное использование.',
  'Certificate Transparency, DNS and non-invasive HTTP/TLS only.':
    'Только Certificate Transparency, DNS и неинвазивные HTTP/TLS.',
  'RUNNING': 'ВЫПОЛНЯЕТСЯ',
  'COMPLETED': 'ЗАВЕРШЁН',
  'FAILED': 'ОШИБКА',
  'PENDING': 'В ОЧЕРЕДИ',
  'CANCELLED': 'ОТМЕНЁН',
  'START SCAN': 'ЗАПУСТИТЬ СКАН',
  'START': 'СТАРТ',
  'STOP': 'СТОП',
  'DOMAIN': 'ДОМЕН',
  'SUBDOMAIN': 'ПОДДОМЕН',
  'IP': 'IP',
  'ASN': 'ASN',
  'SERVICE': 'СЕРВИС',
  'TECHNOLOGY': 'ТЕХНОЛОГИЯ',
  'CVE': 'CVE',
  'SAFE': 'БЕЗОПАСНО',
  'KEV': 'KEV',
  'CRIT': 'КРИТ',
  'HIGH': 'ВЫСОКИЙ',
  'MED': 'СРЕДН.',
  'LOW': 'НИЗКИЙ',
  'CRITICAL': 'КРИТИЧЕСКИЙ',
  'MEDIUM': 'СРЕДНИЙ',
  'NONE': 'НЕТ',
  'NORMAL': 'ОБЫЧНЫЙ',
  'UNKNOWN': 'НЕИЗВЕСТНО',
  'OPEN': 'ОТКРЫТО',
  'FALSE POSITIVE': 'ЛОЖНОЕ СРАБАТЫВАНИЕ',
  'PATCHED': 'ИСПРАВЛЕНО',
  'ACCEPTED': 'ПРИНЯТО',
  'IN REVIEW': 'НА ПРОВЕРКЕ',
  'PUBLIC POC': 'ПУБЛИЧНЫЙ POC',
  'TRI INDEX': 'ИНДЕКС TRI',
  'SPECTRUM': 'СПЕКТР',
  'RECON ENGINE / PIANO-ROLL ASSET MATRIX': 'RECON-ДВИЖОК / МАТРИЦА АКТИВОВ',
  'THREAT HORIZON': 'ГОРИЗОНТ УГРОЗ',
  'OPERATOR HUD': 'HUD ОПЕРАТОРА',
  'Choose an operator HUD image': 'Выберите изображение HUD оператора',
  'API documentation': 'Документация API',
  'Open command palette': 'Открыть командную палитру',
  'LATEST': 'ПОСЛЕДНИЙ',
  'LIVE': 'LIVE',
  'LOCAL': 'ЛОКАЛЬНО',
  'ERROR': 'ОШИБКА',
  'WARNING': 'ПРЕДУПРЕЖДЕНИЕ',
  'SUCCESS': 'УСПЕХ',
  'INFO': 'ИНФО',
  'LANGUAGE': 'ЯЗЫК',

  /* CVE explorer */
  'VULNERABILITY INTELLIGENCE': 'РАЗВЕДКА УЯЗВИМОСТЕЙ',
  'CVE Global Explorer': 'CVE Global Explorer',
  'Confirmed CPE matches enriched with NVD, CISA KEV and FIRST EPSS. TRI is calculated from verified CVSS, EPSS and KEV facts.':
    'Подтверждённые совпадения CPE, обогащённые NVD, CISA KEV и FIRST EPSS. TRI рассчитывается по проверенным CVSS, EPSS и KEV.',
  'CVE / PRODUCT / VECTOR / CPE…': 'CVE / ПРОДУКТ / ВЕКТОР / CPE…',
  'Search CVE': 'Поиск CVE',
  'CVE search mode': 'Режим поиска CVE',
  'Querying confirmed CVE matches…': 'Запрос подтверждённых совпадений CVE…',
  'Querying NVD / OSV.dev / GitHub Advisory / KEV / EPSS…':
    'Запрос NVD / OSV.dev / GitHub Advisory / KEV / EPSS…',
  'Loading catalogue…': 'Загрузка каталога…',
  'PAGE': 'СТРАНИЦА',
  'PREV': 'НАЗАД',
  'NEXT': 'ВПЕРЁД',
  'LIVE GLOBAL SEARCH': 'ГЛОБАЛЬНЫЙ ПОИСК',
  'NO LIVE MATCHES': 'СОВПАДЕНИЙ НЕТ',
  'NO CONFIRMED CVE MATCHES': 'НЕТ ПОДТВЕРЖДЁННЫХ CVE',
  'CVE QUERY FAILED': 'ОШИБКА ЗАПРОСА CVE',
  'SBOM SCAN FAILED': 'ОШИБКА СКАНА SBOM',
  'SBOM / LOCKFILE AUDIT': 'АУДИТ SBOM / LOCKFILE',
  'RESET FILTERS': 'СБРОСИТЬ ФИЛЬТРЫ',
  'REQUIRES VERSION CHECK': 'ТРЕБУЕТ ПРОВЕРКИ ВЕРСИИ',
  'VERSION UNCONFIRMED': 'ВЕРСИЯ НЕ ПОДТВЕРЖДЕНА',
  'SHOW UNCONFIRMED': 'ПОКАЗАТЬ БЕЗ ВЕРСИИ',
  'EPSS SPIKE': 'СКАЧОК EPSS',
  'SCORE CONFLICT': 'КОНФЛИКТ ОЦЕНОК',
  'EXPLOIT REFS': 'ССЫЛКИ НА ЭКСПЛОЙТ',
  'ATT&CK': 'ATT&CK',
  'CAPEC': 'CAPEC',
  'VEX': 'VEX',
  'NOT AFFECTED': 'НЕ ЗАТРОНУТО',
  'AFFECTED': 'ЗАТРОНУТО',
  'FIXED': 'ИСПРАВЛЕНО',
  'UNDER INVESTIGATION': 'ИДЁТ РАССЛЕДОВАНИЕ',
  'WATCHLIST ONLY': 'ТОЛЬКО WATCHLIST',
  'FRESH CVES · 24H': 'СВЕЖИЕ CVE · 24Ч',
  'FRESH CVES · 7D': 'СВЕЖИЕ CVE · 7Д',
  'SEARCH WATCHLIST': 'ПОИСК WATCHLIST',
  'PATCH LOOKUP': 'ПОИСК ПАТЧА',
  'PATCH / KB / PRODUCT VERSION / CVE': 'ПАТЧ / KB / ВЕРСИЯ ПРОДУКТА / CVE',
  'LOOKUP': 'НАЙТИ',
  'WATCHLIST NAME': 'НАЗВАНИЕ WATCHLIST',
  'WATCHLIST VALUE': 'ЗНАЧЕНИЕ WATCHLIST',
  'ADD WATCHLIST': 'ДОБАВИТЬ WATCHLIST',
  'NO WATCHLISTS': 'СПИСКИ НАБЛЮДЕНИЯ ОТСУТСТВУЮТ',
  'KEYWORD': 'КЛЮЧЕВОЕ СЛОВО',
  'SIGNALS': 'СИГНАЛЫ',
  'ACTIVE': 'АКТИВНО',
  'Create a watchlist for a vendor, product, CPE, CWE or keyword. Matching fresh CVEs will appear here.':
    'Создайте watchlist для производителя, продукта, CPE, CWE или ключевого слова. Подходящие свежие CVE появятся здесь.',
  'No fresh CVEs matched this period. Try 7 days or relax the filters.':
    'За этот период свежих CVE нет. Попробуйте 7 дней или ослабьте фильтры.',
  'Enter a CVE or GHSA ID, CWE, CPE 2.3, or a product with version (for example nginx 1.18) to query NVD, OSV, GHSA, KEV and EPSS in real time.':
    'Введите CVE или GHSA ID, CWE, CPE 2.3 либо продукт с версией (например nginx 1.18), чтобы запросить NVD, OSV, GHSA, KEV и EPSS в реальном времени.',
  'Enter a KB, patch ID, product version or CVE-ID (for example KB5034441, nginx 1.24.0 or CVE-2024-1234).':
    'Введите KB, ID патча, версию продукта или CVE-ID (например KB5034441, nginx 1.24.0 или CVE-2024-1234).',
  'Try a CVE/GHSA ID, CWE, CPE or a product name with version. External sources can be rate-limited.':
    'Попробуйте CVE/GHSA ID, CWE, CPE или продукт с версией. Внешние источники могут ограничивать частоту.',
  'Relax the filters, enable unconfirmed versions, or switch the scope.':
    'Ослабьте фильтры, включите неподтверждённые версии или смените область.',
  'Watchlist name and value are required': 'Нужны название и значение watchlist',
  'Watchlist saved': 'Watchlist сохранён',
  'Watchlist save failed': 'Не удалось сохранить watchlist',
  'Watchlist deleted': 'Watchlist удалён',
  'Watchlist delete failed': 'Не удалось удалить watchlist',
  'VEX imported': 'VEX импортирован',
  'VEX import failed': 'Не удалось импортировать VEX',
  'rules': 'правил',
  'PATCH LOOKUP': 'ПОИСК ПАТЧА',
  'FRESH': 'СВЕЖИЕ',
  'CVSS': 'CVSS',
  'EPSS': 'EPSS',
  'CVSS vs EPSS': 'CVSS против EPSS',
  'SCAN MODE': 'СКАН',
  'CATALOG MODE': 'БАЗА',
  'MATCHES': 'СОВПАДЕНИЯ',
  'ASSET': 'АКТИВ',
  'SCOPE': 'ОБЛАСТЬ',
  'PERIOD': 'ПЕРИОД',
  'IMPORT': 'ИМПОРТ',
  'IMPORTED': 'ИМПОРТИРОВАНО',
  'DOCUMENT': 'ДОКУМЕНТ',
  'FIXED IN': 'ИСПРАВЛЕНО В',
  'SUMMARY': 'КРАТКО',
  'AFFECTED / MATCHES': 'ЗАТРОНУТО / СОВПАДЕНИЯ',
  'AI / POC': 'AI / POC',
  'CVE / ADVISORY': 'CVE / РЕКОМЕНДАЦИЯ',
  'No CVE selected': 'CVE не выбран',
  'CVE DETAIL': 'ДЕТАЛИ CVE',
  'CVSS VECTOR': 'ВЕКТОР CVSS',
  'EPSS PERCENTILE': 'ПЕРЦЕНТИЛЬ EPSS',
  'RISK SCORE': 'ОЦЕНКА РИСКА',
  'MITRE ATT&CK': 'MITRE ATT&CK',
  'WEAKNESSES': 'СЛАБОСТИ',
  'REGIONAL SOURCES': 'РЕГИОНАЛЬНЫЕ ИСТОЧНИКИ',
  'EXPLOIT REFERENCES': 'ССЫЛКИ НА ЭКСПЛОЙТЫ',
  'VEX STATUS': 'СТАТУС VEX',
  'VEX JUSTIFICATION': 'ОБОСНОВАНИЕ VEX',
  'VEX DOCUMENT': 'ДОКУМЕНТ VEX',
  'SCORE CONFLICT NVD VS CNA': 'КОНФЛИКТ ОЦЕНОК NVD И CNA',
  'NO DESCRIPTION': 'НЕТ ОПИСАНИЯ',
  'NVD SCORE': 'ОЦЕНКА NVD',
  'CNA SCORE': 'ОЦЕНКА CNA',
  'PUBLISHED DATE': 'ДАТА ПУБЛИКАЦИИ',
  'LAST MODIFIED': 'ПОСЛЕДНЕЕ ИЗМЕНЕНИЕ',
  'MATCH CONFIDENCE': 'ДОСТОВЕРНОСТЬ СОВПАДЕНИЯ',
  'CONFIRMED': 'ПОДТВЕРЖДЕНО',
  'UNVERSIONED': 'БЕЗ ВЕРСИИ',
  'TRIAGE': 'ТРИАЖ',
  'NOTES': 'ЗАМЕТКИ',
  'Severity': 'Критичность',
  'CVSS vector': 'Вектор CVSS',
  'EPSS percentile': 'Перцентиль EPSS',
  'EPSS delta': 'Дельта EPSS',
  'KEV due': 'Срок KEV',
  'Triage status': 'Статус триажа',
  'Triage note': 'Заметка триажа',
  'TRI decomposition': 'Разложение TRI',
  'Match confidence': 'Достоверность совпадения',
  'Aliases': 'Синонимы',
  'Score conflict': 'Конфликт оценок',
  'ATT&CK / CAPEC': 'ATT&CK / CAPEC',
  'Exploit refs': 'Ссылки на эксплойты',
  'Regional refs': 'Региональные ссылки',
  'No affected assets.': 'Нет затронутых активов.',
  'OPEN FULL DOSSIER': 'ОТКРЫТЬ ПОЛНОЕ ДОСЬЕ',
  'NO CONFIRMED CVE': 'НЕТ ПОДТВЕРЖДЁННЫХ CVE',

  /* Graph */
  'GRAPH SETTINGS': 'НАСТРОЙКИ ГРАФА',
  'DEPENDENCIES AND AI FORECAST': 'ЗАВИСИМОСТИ И AI-ПРОГНОЗ',
  'BUILD AI FORECAST': 'ПОСТРОИТЬ AI-ПРОГНОЗ',
  'BUILDING AI FORECAST': 'СТРОИМ AI-ПРОГНОЗ',
  'AI FORECAST SCENARIOS': 'СЦЕНАРИИ AI-ПРОГНОЗА',
  'AI PERIMETER CHAT': 'AI-ЧАТ ПЕРИМЕТРА',
  'AI CHAT': 'ИИ-ЧАТ',
  'RESET ×': 'СБРОСИТЬ ×',
  'AI IS FILTERING THE PERIMETER': 'AI ФИЛЬТРУЕТ ПЕРИМЕТР',
  'AUTO-FILTER': 'АВТО-ФИЛЬТР',
  'APPLY FILTER': 'ПРИМЕНИТЬ ФИЛЬТР',
  'CLEAR HISTORY': 'ОЧИСТИТЬ ИСТОРИЮ',
  'GLOBAL CVE BASE': 'ГЛОБАЛЬНАЯ БАЗА CVE',
  'ACTIVE SCAN': 'АКТИВНЫЙ СКАН',
  'Ask in natural language…': 'Спросите на естественном языке…',
  'Ask about assets, technologies, KEV, CVE severity, TLS/HSTS/DNS posture or dependencies.':
    'Спросите про активы, технологии, KEV, критичность CVE, TLS/HSTS/DNS или зависимости.',
  'Top critical with KEV': 'Топ критических с KEV',
  'Only confirmed versions': 'Только подтверждённые версии',
  'TLS / HSTS / DNS issues': 'Проблемы TLS / HSTS / DNS',
  'Reset all filters': 'Сбросить все фильтры',
  'AI FILTER ACTIVE': 'AI-ФИЛЬТР АКТИВЕН',
  'FOUND': 'НАЙДЕНО',
  'AI filters cleared': 'AI-фильтры сброшены',
  'Chat history cleared': 'История чата очищена',
  'Chat clear failed': 'Не удалось очистить историю чата',
  'Auto-filter enabled': 'Авто-фильтр включён',
  'Auto-filter disabled': 'Авто-фильтр выключен',
  'YOU': 'ВЫ',
  'СБРОСИТЬ ×': 'СБРОСИТЬ ×',
  'AI RISK FORECAST': 'AI-ПРОГНОЗ РИСКОВ',
  'FORECAST RUNNING': 'ПРОГНОЗ ВЫПОЛНЯЕТСЯ',
  'No AI forecast yet. The correlator will link shared IP, ASN, TLS SAN, CNAME and SaaS dependencies first.':
    'AI-прогноза пока нет. Коррелятор сначала свяжет общий IP, ASN, TLS SAN, CNAME и SaaS-зависимости.',
  'Build a correlated dependency map and an AI forecast of cascading attack paths.':
    'Постройте коррелированную карту зависимостей и AI-прогноз каскадных цепочек риска.',
  '30-DAY TREND': 'ТРЕНД 30 ДНЕЙ',
  '90-DAY TREND': 'ТРЕНД 90 ДНЕЙ',
  'DEPENDENCIES': 'ЗАВИСИМОСТИ',
  'AI PATHS': 'AI-ЦЕПОЧКИ',
  'Correlated cascade scenarios': 'Коррелированные каскадные сценарии',
  'ATTACK PATHS': 'ЦЕПОЧКИ РИСКА',
  'CHOKE POINTS': 'ТОЧКИ КОНЦЕНТРАЦИИ',
  'SHOW ON GRAPH': 'ПОКАЗАТЬ НА ГРАФЕ',
  'No choke points identified': 'Точки концентрации не найдены',
  'No attack paths generated': 'Цепочки риска не сформированы',
  'No attack paths': 'Нет цепочек риска',
  'AI forecast built': 'AI-прогноз построен',
  'AI forecast failed': 'AI-прогноз недоступен',
  'AI forecast built with deterministic fallback':
    'AI-прогноз построен (детерминированный fallback)',
  'HOVER = BLAST RADIUS · CLICK LEGEND = MUTE LAYER':
    'НАВЕДЕНИЕ = РАДИУС ПОРАЖЕНИЯ · КЛИК ПО ЛЕГЕНДЕ = СКРЫТЬ СЛОЙ',
  'SHOW ALL GRAPH': 'ПОКАЗАТЬ ВЕСЬ ГРАФ',
  'NODE SIZE': 'РАЗМЕР УЗЛОВ',
  'REPULSION': 'СИЛА ОТТАЛКИВАНИЯ',
  'LABEL THRESHOLD': 'ПОРОГ ПОДПИСЕЙ',
  'LINK DEPTH': 'ГЛУБИНА СВЯЗЕЙ',
  'LINK LENGTH': 'ДЛИНА СВЯЗЕЙ',
  'GRAVITY': 'ГРАВИТАЦИЯ',
  'ПОКАЗАТЬ ВЕСЬ ГРАФ': 'ПОКАЗАТЬ ВЕСЬ ГРАФ',
  'GLOBAL': 'ГЛОБАЛЬНЫЙ',
  'LOCAL': 'ЛОКАЛЬНЫЙ',
  'HIERARCHY': 'ИЕРАРХИЯ',
  'PATCHBAY': 'ПАТЧ-БЕЙ',
  'ORBIT': 'ОРБИТА',
  'FIT': 'ВПИСАТЬ',
  'FREEZE LAYOUT': 'ЗАФИКСИРОВАТЬ РАСКЛАДКУ',
  'HIGHLIGHT NEIGHBOURS': 'ПОДСВЕТИТЬ СОСЕДЕЙ',
  'РАЗМЕР УЗЛОВ': 'РАЗМЕР УЗЛОВ',
  'СИЛА ОТТАЛКИВАНИЯ': 'СИЛА ОТТАЛКИВАНИЯ',
  'ПОРОГ ПОДПИСЕЙ': 'ПОРОГ ПОДПИСЕЙ',
  'ГЛУБИНА СВЯЗЕЙ': 'ГЛУБИНА СВЯЗЕЙ',
  'ДЛИНА СВЯЗЕЙ': 'ДЛИНА СВЯЗЕЙ',
  'ГРАВИТАЦИЯ': 'ГРАВИТАЦИЯ',
  'GRAPH EMPTY': 'ГРАФ ПУСТ',
  'GRAPH EXPORT': 'ЭКСПОРТ ГРАФА',
  'EXPORT PNG': 'ЭКСПОРТ PNG',
  'EXPORT JSON': 'ЭКСПОРТ JSON',
  'EXPORT GRAPHML': 'ЭКСПОРТ GRAPHML',
  'SEARCH GRAPH': 'ПОИСК ПО ГРАФУ',
  'NODES': 'УЗЛЫ',
  'EDGES': 'СВЯЗИ',

  /* Vault */
  'VAULT': 'ХРАНИЛИЩЕ',
  'SHOW MORE': 'ПОКАЗАТЬ ЕЩЁ',
  '+50': '+50',
  'NO SCANS YET': 'СКАНОВ ПОКА НЕТ',
  'VAULT SEARCH': 'ПОИСК ПО ХРАНИЛИЩУ',
  'COLLAPSE': 'СВЕРНУТЬ',
  'EXPAND': 'РАЗВЕРНУТЬ',
  'DOMAIN INTELLIGENCE': 'РАЗВЕДКА ДОМЕНА',
  'ASSET INTELLIGENCE': 'РАЗВЕДКА АКТИВА',
  'NO SELECTION': 'НЕТ ВЫБОРА',
  'DONE': 'ГОТОВО',
  'YES': 'ДА',
  'NO': 'НЕТ',
  'SAVE TRIAGE': 'СОХРАНИТЬ ТРИАЖ',
  'REMEDIATION': 'УСТРАНЕНИЕ',
  'RECOMMENDATION': 'РЕКОМЕНДАЦИЯ',
  'CONFIDENCE': 'ДОСТОВЕРНОСТЬ',
  'APPLICABLE': 'ПРИМЕНИМО',
  'NOT APPLICABLE': 'НЕ ПРИМЕНИМО',
  'REVIEW': 'ПРОВЕРИТЬ',
  'COPY LINK': 'КОПИРОВАТЬ ССЫЛКУ',
  'OPEN IN CVE': 'ОТКРЫТЬ В CVE',
  'OPEN IN GRAPH': 'ОТКРЫТЬ В ГРАФЕ',
  'RAW JSON': 'ИСХОДНЫЙ JSON',

  /* Reports / AI */
  'GROUNDED AI TRIAGE': 'ОБОСНОВАННЫЙ AI-ТРИАЖ',
  'No AI report yet': 'AI-отчёта пока нет',
  'EXECUTIVE SUMMARY': 'КРАТКОЕ РЕЗЮМЕ',
  'REMEDIATION PLAN': 'ПЛАН УСТРАНЕНИЯ',
  'REPORT': 'ОТЧЁТ',
  'DOWNLOAD': 'СКАЧАТЬ',
  'MARKDOWN': 'MARKDOWN',
  'JSON': 'JSON',
  'HTML': 'HTML',
  'RE-RUN': 'ПЕРЕЗАПУСК',
  'RUN AI': 'ЗАПУСТИТЬ AI',
  'NO AI REPORT': 'НЕТ AI-ОТЧЁТА',
  'AI ORACLE': 'AI ОРАКУЛ',
  'TRIAGE VERDICTS': 'ВЕРДИКТЫ ТРИАЖА',

  /* OSINT / diff */
  'OSINT': 'OSINT',
  'ARCHIVE': 'АРХИВ',
  'SCAN DIFF': 'РАЗНИЦА СКАНОВ',
  'ADDED': 'ДОБАВЛЕНО',
  'REMOVED': 'УДАЛЕНО',
  'UNCHANGED': 'БЕЗ ИЗМЕНЕНИЙ',
  'NO DIFF': 'РАЗЛИЧИЙ НЕТ',
  'CHANGES': 'ИЗМЕНЕНИЯ',
  'POSTURE': 'ПОЗИЦИЯ ЗАЩИТЫ',
  'SECURITY POSTURE': 'ПОЗИЦИЯ БЕЗОПАСНОСТИ',
  'SBOM': 'SBOM',
  'REMEDIATION MATRIX': 'МАТРИЦА УСТРАНЕНИЯ',
  'PATCH PLAN': 'ПЛАН ПАТЧЕЙ',

  /* Static shell labels */
  'Twilight Eye — Telemetry Deck': 'Twilight Eye — Панель телеметрии',
  'ACTIVE TARGET': 'АКТИВНАЯ ЦЕЛЬ',
  'QUICK SEARCH': 'БЫСТРЫЙ ПОИСК',
  'CVE / ASSETS / COMMANDS': 'CVE / АКТИВЫ / КОМАНДЫ',
  'CONNECTING': 'ПОДКЛЮЧЕНИЕ',
  'VAULT / 01': 'ХРАНИЛИЩЕ / 01',
  'ASSET EXPLORER': 'ПРОВОДНИК АКТИВОВ',
  'ACTIVE SCAN': 'АКТИВНЫЙ СКАН',
  'SYNCING SCANS…': 'СИНХРОНИЗАЦИЯ СКАНОВ…',
  'NO CONFIRMED CVE': 'НЕТ ПОДТВЕРЖДЁННЫХ CVE',
  'RECON': 'РАЗВЕДКА',
  '+ NEW SCAN': '+ НОВЫЙ СКАН',
  'FILTER TREE': 'ФИЛЬТР ДЕРЕВА',
  'STORAGE / SIGNAL': 'ХРАНИЛИЩЕ / СИГНАЛ',
  'EXPAND': 'РАЗВЕРНУТЬ',
  'COLLAPSE': 'СВЕРНУТЬ',
  'NO ACTIVE VECTOR': 'НЕТ АКТИВНОГО ВЕКТОРА',
  'HOSTS': 'ХОСТЫ',
  'STANDBY': 'ОЖИДАНИЕ',
  'DOT-MATRIX / PULSE MONITOR': 'ТОЧЕЧНАЯ МАТРИЦА / ПУЛЬС',
  'SIGNAL / 0.0': 'СИГНАЛ / 0.0',
  'GRID 16×10': 'СЕТКА 16×10',
  'RATE': 'ЧАСТОТА',
  'STAGE': 'ЭТАП',
  'ELAPSED': 'ВРЕМЯ',
  'PROBE': 'ЗОНД',
  'FINGERPRINT': 'ОТПЕЧАТОК',
  'POSTURE': 'ПОЗИЦИЯ',
  'INTEL': 'РАЗВЕДКА',
  'NVD/KEV': 'NVD/KEV',
  'OPERATOR': 'ОПЕРАТОР',
  'NO SIGNAL': 'НЕТ СИГНАЛА',
  'DROP GIF / WEBP / PNG': 'ПЕРЕТАЩИТЕ GIF / WEBP / PNG',
  'UPTIME': 'ВРЕМЯ РАБОТЫ',
  'DROP .GIF / .WEBP / .PNG': 'ПЕРЕТАЩИТЕ .GIF / .WEBP / .PNG',
  '[ SET GIF ]': '[ ЗАДАТЬ GIF ]',
  'DEFAULT FEED': 'СТАНДАРТНЫЙ ФИД',
  'MAX 16 MiB': 'МАКС. 16 MiB',
  'TWILIGHT RISK': 'РИСК TWILIGHT',
  'ROTARY / 0—10': 'ШКАЛА / 0—10',
  'AVG TRI': 'СРЕДН. TRI',
  'FORMULA': 'ФОРМУЛА',
  'AWAITING RECON TELEMETRY': 'ОЖИДАНИЕ ТЕЛЕМЕТРИИ РАЗВЕДКИ',
  'Subdomains become lanes; ports become keys; CPE blocks become notes.':
    'Поддомены становятся дорожками; порты — клавишами; блоки CPE — нотами.',
  'ROW / HOST': 'СТРОКА / ХОСТ',
  'COL / PORT + SERVICE': 'СТОЛБЕЦ / ПОРТ + СЕРВИС',
  '0 LANES / 0 BLOCKS': '0 ДОРОЖЕК / 0 БЛОКОВ',
  'WAVEFORM': 'ФОРМА ВОЛНЫ',
  'DNS / HTTP RTT': 'DNS / HTTP RTT',
  'SCOPE': 'ОБЛАСТЬ',
  'EPSS DISTRIBUTION': 'РАСПРЕДЕЛЕНИЕ EPSS',
  'CVSS SEVERITY': 'КРИТИЧНОСТЬ CVSS',
  'VECTOR': 'ВЕКТОР',
  'ASSET GRAPH RADAR': 'РАДАР ГРАФА АКТИВОВ',
  'THREAT TIMELINE / RHYTHM-GAME TRACK': 'ХРОНОЛОГИЯ УГРОЗ / РИТМ-ТРЕК',
  'TRI SCORE': 'ОЦЕНКА TRI',
  'MARKERS': 'МАРКЕРЫ',
  'NO MARKERS ON DECK': 'МАРКЕРОВ НЕТ',
  'Confirmed CVEs fall here; TRI controls size and brightness.':
    'Подтверждённые CVE попадают сюда; TRI управляет размером и яркостью.',
  'SPLIT VIEW': 'РАЗДЕЛЁННЫЙ ВИД',
  'CONTEXT / DOSSIER': 'КОНТЕКСТ / ДОСЬЕ',
  'NOTHING SELECTED': 'НИЧЕГО НЕ ВЫБРАНО',
  'CONTEXT FOLLOWS SELECTION': 'КОНТЕКСТ СЛЕДУЕТ ЗА ВЫБОРОМ',
  'Click a graph node, a piano-roll block or a CVE row. Properties, DNS/TLS facts, TRI decomposition, backlinks and AI triage appear here.':
    'Нажмите узел графа, блок пиано-ролла или строку CVE. Здесь появятся свойства, DNS/TLS-факты, разложение TRI, обратные связи и AI-триаж.',
  'MAP ANOTHER OWNED SURFACE': 'НАЙТИ ЕЩЁ ОДИН СВОЙ ПЕРИМЕТР',
  'TARGET DOMAIN': 'ЦЕЛЕВОЙ ДОМЕН',
  'EXPOSURE MODEL': 'МОДЕЛЬ ЭКСПОЗИЦИИ',
  'EXTERNAL · ×1.1': 'ВНЕШНЯЯ · ×1.1',
  'INTERNAL · ×0.6': 'ВНУТРЕННЯЯ · ×0.6',
  'MAX SUBDOMAINS': 'МАКС. ПОДДОМЕНОВ',
  'Short and Certificate Transparency names are prioritised.':
    'Короткие имена и имена из Certificate Transparency имеют приоритет.',
  'Adds 8000, 8888, 3000, 5000 and 9000 to standard web ports.':
    'Добавляет 8000, 8888, 3000, 5000 и 9000 к стандартным веб-портам.',
  'Preparing passive discovery…': 'Подготовка пассивного обнаружения…',
  'EVERYTHING': 'ВСЁ',
  'TYPE TO QUERY THE WORKSPACE': 'ВВЕДИТЕ ЗАПРОС ПО РАБОЧЕЙ ОБЛАСТИ',
  'Try a CVE ID, hostname, product or a quick action.':
    'Попробуйте CVE ID, имя хоста, продукт или быстрое действие.',
  'NAVIGATE': 'НАВИГАЦИЯ',
  'DEFENSIVE WORKSPACE /': 'ЗАЩИЩЁННАЯ РАБОЧАЯ ОБЛАСТЬ /',
  'Twilight Eye dashboard requires JavaScript. The REST API remains available at':
    'Панель Twilight Eye требует JavaScript. REST API доступен по адресу',
};

const ATTRS = ['placeholder', 'title', 'aria-label', 'alt'];

const textRecords = new WeakMap();
const attrRecords = new WeakMap();
let locale = 'ru';
let observer = null;
let applying = false;

function normalize(value) {
  return String(value || '').replace(/\s+/g, ' ').trim();
}

function translateString(source) {
  const key = normalize(source);
  if (!key || locale !== 'ru') return source;
  if (DICT[key]) {
    const leading = source.match(/^\s*/)?.[0] || '';
    const trailing = source.match(/\s*$/)?.[0] || '';
    return `${leading}${DICT[key]}${trailing}`;
  }
  const countCve = key.match(/^(\d+) CVE$/);
  if (countCve) return source.replace(key, `${countCve[1]} CVE`);
  const countScans = key.match(/^(\d+) SCANS?$/);
  if (countScans) return source.replace(key, `${countScans[1]} СКАНОВ`);
  const page = key.match(/^PAGE (\d+) \/ (\d+)$/);
  if (page) return source.replace(key, `СТРАНИЦА ${page[1]} / ${page[2]}`);
  const maxTri = key.match(/^max TRI (.+)$/);
  if (maxTri) return source.replace(key, `макс. TRI ${maxTri[1]}`);
  const graphStats = key.match(/^NODES (\d+) \/ (\d+) · EDGES (\d+) \/ (\d+)$/);
  if (graphStats) {
    return source.replace(
      key,
      `УЗЛЫ ${graphStats[1]} / ${graphStats[2]} · СВЯЗИ ${graphStats[3]} / ${graphStats[4]}`
    );
  }
  const scopeText = key.match(/^scope (.+)$/);
  if (scopeText) return source.replace(key, `область: ${scopeText[1]}`);
  return source;
}

function translateTextNode(node) {
  if (!node || node.nodeType !== Node.TEXT_NODE) return;
  const current = node.nodeValue;
  const record = textRecords.get(node);
  if (record && current === record.output) return;
  const source = current;
  if (!source || !source.trim()) return;
  const output = translateString(source);
  textRecords.set(node, { source, output });
  if (output !== source) {
    applying = true;
    node.nodeValue = output;
    applying = false;
  }
}

function translateAttributes(element) {
  if (!element?.getAttribute) return;
  let records = attrRecords.get(element);
  if (!records) {
    records = {};
    attrRecords.set(element, records);
  }
  for (const attr of ATTRS) {
    if (!element.hasAttribute(attr)) continue;
    const current = element.getAttribute(attr);
    const record = records[attr];
    if (record && current === record.output) continue;
    const source = current;
    if (!source || !source.trim()) continue;
    const output = translateString(source);
    records[attr] = { source, output };
    if (output !== source) {
      applying = true;
      element.setAttribute(attr, output);
      applying = false;
    }
  }
}

function walk(root) {
  if (!root) return;
  if (root.nodeType === Node.TEXT_NODE) {
    translateTextNode(root);
    return;
  }
  if (root.nodeType !== Node.ELEMENT_NODE && root.nodeType !== Node.DOCUMENT_NODE) return;
  if (root.nodeType === Node.ELEMENT_NODE) translateAttributes(root);
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  const nodes = [];
  while (walker.nextNode()) nodes.push(walker.currentNode);
  for (const node of nodes) translateTextNode(node);
  if (root.querySelectorAll) {
    for (const element of root.querySelectorAll('*')) translateAttributes(element);
  }
}

function restore(root) {
  if (!root) return;
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  const nodes = [];
  while (walker.nextNode()) nodes.push(walker.currentNode);
  for (const node of nodes) {
    const record = textRecords.get(node);
    if (record && node.nodeValue === record.output) node.nodeValue = record.source;
  }
  if (root.querySelectorAll) {
    for (const element of root.querySelectorAll('*')) {
      const records = attrRecords.get(element);
      if (!records) continue;
      for (const [attr, record] of Object.entries(records)) {
        if (element.getAttribute(attr) === record.output) {
          element.setAttribute(attr, record.source);
        }
      }
    }
  }
}

export function t(source) {
  return translateString(String(source ?? ''));
}

export function getLocale() {
  return locale;
}

export function setLocale(next, { persist = true } = {}) {
  const value = SUPPORTED.has(next) ? next : 'ru';
  if (value === locale) {
    updateToggle();
    return;
  }
  locale = value;
  if (persist) {
    try {
      localStorage.setItem(STORAGE_KEY, locale);
    } catch {
      /* private mode */
    }
  }
  if (locale === 'en') {
    restore(document.body);
  } else {
    walk(document.body);
  }
  updateToggle();
  document.documentElement.lang = locale;
  window.dispatchEvent(new CustomEvent('twilight:locale', { detail: { locale } }));
}

export function toggleLocale() {
  setLocale(locale === 'ru' ? 'en' : 'ru');
}

function updateToggle() {
  const button = document.getElementById('locale-toggle');
  if (!button) return;
  button.dataset.locale = locale;
  button.setAttribute('aria-label', locale === 'ru' ? 'Язык: русский' : 'Language: English');
  button.innerHTML = `<span data-locale-value="ru" class="${locale === 'ru' ? 'is-active' : ''}">RU</span><span class="locale-sep">/</span><span data-locale-value="en" class="${locale === 'en' ? 'is-active' : ''}">EN</span>`;
}

export function initI18n() {
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (SUPPORTED.has(saved)) locale = saved;
  } catch {
    locale = 'ru';
  }
  if (!SUPPORTED.has(locale)) locale = 'ru';
  document.documentElement.lang = locale;
  updateToggle();
  const button = document.getElementById('locale-toggle');
  button?.addEventListener('click', toggleLocale);
  if (locale === 'ru') walk(document.body);
  observer = new MutationObserver((mutations) => {
    if (applying || locale !== 'ru') return;
    for (const mutation of mutations) {
      if (mutation.type === 'characterData') {
        translateTextNode(mutation.target);
        continue;
      }
      if (mutation.type === 'attributes') {
        translateAttributes(mutation.target);
        continue;
      }
      for (const node of mutation.addedNodes) walk(node);
    }
  });
  observer.observe(document.body, {
    subtree: true,
    childList: true,
    characterData: true,
    attributes: true,
    attributeFilter: ATTRS
  });
}
