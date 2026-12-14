# Contributing to Twilight Eye

Спасибо за интерес к проекту. Изменения должны сохранять defensive-only
характер платформы и не ломать существующую SQLite-базу.

## Локальная проверка

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
ruff check twilight tests
pytest -q
pip check
```

## Правила

- Новые поля и таблицы SQLite добавляйте только через безопасные миграции
  (`ALTER TABLE` / `create_all`), без пересоздания `data/twilight.db`.
- Сетевые клиенты должны иметь timeout, кэш и деградировать без падения скана.
- Не добавляйте реальные API-ключи, домены клиентов и дампы баз в репозиторий.
- UI сохраняет светлую DAW × Obsidian тему: `#EAEAEA / #F3F3F3 / #141414 /
  #E91E63`, границы 1px, без теней.
- Новые функции должны сопровождаться тестами `pytest` + `respx`.
- Перед PR обновите README и `.env.example`, если добавлены настройки.
- Не используйте `TODO`, заглушки и фиктивные обработчики в релизном коде.

## Коммиты

Используйте короткие осмысленные сообщения в стиле Conventional Commits:
`feat:`, `fix:`, `docs:`, `test:`, `chore:`.
