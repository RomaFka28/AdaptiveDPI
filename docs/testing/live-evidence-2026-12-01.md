# Live evidence — 2026-12-01 (историческое)

> Исторический снимок. Актуальные живые результаты 2026-12-05 (YouTube, x.com,
> discord.com) и текущее состояние — в [docs/status.md](../status.md).

Сводка живых проверок data path. Полные логи и JSON-evidence остаются
машинно-локальными и в репозиторий не коммитятся; здесь — проверяемые факты,
на которые ссылаются README, security review и release checklist.

## Окно обслуживания

- Идентификатор: `live-20261201200724`.
- Кандидат: commit `3c74a12` (live-mode сборка контроллера).
- Шаги: install → start → status `pipeline=attached`, `applied=true` → probe
  `https://www.gstatic.com/generate_204` (exit 0) → stop → uninstall.
- Преобразование подтверждено счётчиками: `pipeline.packets`/`pipeline.direct`
  выросли за время probe.
- Очистка: службы `AdaptiveDPI` и `WinDivert` отсутствуют, product-корни
  удалены, restore не потребовался.

## Обход DPI

Проверен отдельно, ручной переустановкой пакета на `7f02527` и smoke-тестом
через фильтр:

| Домен | Код |
|-------|-----|
| discord.com | 200 |
| www.youtube.com | 200 |
| x.com | 200 |

`github.com` тоже отвечает 200, но доступен и без обхода, поэтому
доказательством преобразования не считается.

Рабочая формула: `tls_fake_sni`, decoy `www.google.com`, `ttl = 8`,
`repeats = 6 (на тот момент; с 2026-12-08 — 2)`, `seq_offset = 1000`, `split_offset = 1`.

## Что эти проверки не покрывают

- Browser baseline и A/B: не снимались, 200 получены через curl.
- Soak/performance и аварийный stop/kill (C4): не выполнялись.
- Cross-user ACL и второй пользователь: не проверялись.
- Пакет текущего коммита orchestrator-ом не прогонялся: окно выполнено на
  `3c74a12`, обход проверен на `7f02527`.
