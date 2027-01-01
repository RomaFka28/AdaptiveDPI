# Мастер-план AdaptiveDPI v1.3

Актуализировано по результатам аудита `research/competitive-analysis/`, сверенного с кодом `main` (`a35d002`) и уже влитыми изменениями Волны 1 (`36f556e`, `768a135`). Базовый релиз на момент старта — `v1.2.1` (см. [status.md](status.md) и [release-notes.md](release-notes.md)).

Документ фиксирует триаж задач, архитектурные инварианты, фактический статус Волны 1, план Волн 2–3 и релизные гейты.

---

## 1. Контекст и ключевые поправки к анализу Codex

14 из 16 исходных карточек Codex сфокусированы на объяснимости, отчётности и диагностике («эффект уличного фонаря»): без живых прогонов и чтения горячего пути обхода DPI в анализ попали в первую очередь заметные интерфейсные и текстовые поверхности.

При прямой проверке кода `main` (`a35d002`) выявлены более существенные пробелы в ядре, безопасности и UX, которые скорректировали приоритеты:

- **ML-KEM held fail-open** — удержание фрагментации для PQ/ML-KEM ClientHello могло падать в fail-open вместо корректного held-релиза.
- **Слабый TLS fake и `MAX_TTL = 8`** — минималистичный шаблон fake ClientHello и жёсткий потолок TTL 8 ограничивали пробитие современных DPI-фильтр-правил. (В Волне 1B добавлен профиль `BrowserTls13` / `tls13_browser` и потолок `FAKE_TLS_MAX_TTL = 16`.)
- **Мёртвый груз Phase-2** — нереализованные/неиспользуемые ветки и остатки фазы 2 в конфигурации и конвейере создают шум и ложные ожидания при аудите.
- **Отсутствие QUIC v2** — классификатор и стратегии ориентированы на QUIC v1 без поддержки версии v2 (RFC 9369).
- **IPv6 data-path** — неполное покрытие пути данных IPv6 в перехвате и стратегиях.
- **Спавн `adpi-cli.exe` в `adpi-gui`** — фоновые опросы и операции GUI через дочерние процессы CLI вместо чистого IPC (`TransportIpcClient`) дают лишнюю нагрузку, мерцание и хрупкость прав доступа.
- **3 канала утечки приватных данных (`B03`)** — расхождение редактирования между `adpi-gui`, `adpi-cli` и `scripts/collect-diag.ps1` допускало утечку IP/доменов/путей при публичном экспорте. (В Волне 1A сведено к единому редактору `crates/adpi-model/src/redact.rs`.)
- **Мёртвый статус `"blocked"` в GUI** — UI-состояние блокировки не было связано с реальным гранулярным вердиктом диагностики.
- **Stage-2 cap 24 KiB вместо 16 KiB** — завышенный лимит буфера Stage-2 относительно целевого бюджета 16 KiB.

---

## 2. Таблица триажа

### 2.1. В плане (`P0 / P1 / P2`)

| ID | Приоритет | Волна | Краткое содержание | Основные зоны |
| :--- | :--- | :--- | :--- | :--- |
| `B01` | P0 | 1A | Гранулярный `diagnose` v1 (`schema_version: 1`), предпросмотр в GUI и проверка одного домена | `adpi-cli`, `adpi-gui` |
| `B03` | P0 | 1A | Единый `SanitizeMode::Public` allowlist на всех 3 каналах экспорта (CLI, GUI, `collect-diag.ps1`) | `adpi-model`, `adpi-cli`, `adpi-gui`, `scripts/` |
| `D01` | P0 | 1B | Held-релиз `HostFakeSplit` / `seqovl_pattern`, `FAKE_TLS_MAX_TTL = 16`, профиль `BrowserTls13`, сохранение `PSH` при `disorder` MSS split | `adpi-core`, `adpi-strategies`, `adpi-config`, `adpi-win`, `adpi-macos-packet` |
| `D02` | P0 | 1B | `calibrate --extended`, расширение кандидатов `youtube` / `discord` / `x` в `config/domains.toml` | `adpi-cli`, `config/domains.toml` |
| `U01` | P0 | 1C | Allowlist `command_requires_admin`, `SingleInstanceGuard`, `TransportIpcClient` для тихого опроса GUI, ресайз `840x560`, `ActionSlot`, `Escape` | `adpi-ipc`, `adpi-service`, `adpi-gui` |
| `B02` | P1 | 2 | Единая диагностическая схема `schema_version: 1` для `calibrate` и `doctor` + согласование с `diagnose` | `adpi-cli`, `adpi-model` |
| `B06` | P1 | 2 | Оживление/нормализация статуса `"blocked"` и причин деградации в GUI, связка с `diagnose` | `adpi-gui`, `adpi-model` |
| `B04` | P1 | 2 | Очистка мёртвого груза Phase-2 и унификация Stage-2 cap (16 KiB вместо 24 KiB) | `adpi-core`, `adpi-config`, `adpi-service` |
| `B05` | P1 | 2 | Снижение остаточных спавнов `adpi-cli.exe` в GUI, доведение IPC-покрытия и обработки ошибок | `adpi-gui`, `adpi-ipc` |
| `B07` | P1 | 2 | Согласование политики обновления и безопасный 2-шаговый rollout новых ключей в shipped TOML | `adpi-config`, `adpi-service`, `config/` |
| `D04` | P1 | 2 | Поддержка QUIC v2 (RFC 9369) в парсинге, классификаторе и стратегиях | `adpi-core`, `adpi-strategies`, `adpi-config` |
| `U02` | P1 | 2 | Полировка UX диагностики и отказоустойчивости GUI (индикация режимов, отклик на смену состояния службы) | `adpi-gui` |
| `D03` | P2 | 3 | IPv6 data-path в перехвате, классификации и стратегиях | `adpi-core`, `adpi-win`, `adpi-strategies` |
| `D05` | P2 | 3 | Дополнительная настройка/валидация PQ/ML-KEM held-пути и регрессионные фикстуры | `adpi-core`, `adpi-strategies`, `tests/` |
| `B13` | P2 | 3 | Улучшение воспроизводимости и машиночитаемости отчётов `doctor` / `calibrate` | `adpi-cli`, `tools/` |
| `B14` | P2 | 3 | Уточнение политики fail-safe / диагностических сообщений для `passive_failover` | `adpi-service`, `adpi-win`, `adpi-gui` |
| `B12-lite` | P2 | 3 | Облегчённые профили/подсказки по стратегиям без визуального редактора и DSL | `adpi-cli`, `adpi-gui`, `config/` |
| `macOS sync + a11y` | P2 | 3 | Синхронизация изменений ядра/стратегий с `adpi-macos-packet` и базовый проход доступности (a11y) в GUI | `adpi-macos`, `adpi-macos-packet`, `adpi-gui`, `macos/` |

### 2.2. Отложено (вне рамок v1.3)

| ID | Причина отложения |
| :--- | :--- |
| `B08` | Низкое влияние относительно активных пробелов data-path и приватности |
| `B09` | Не блокирует стабильность и проверяемость v1.3 |
| `B11` | Требует накопленной живой телеметрии после Волн 1–2 |
| `B12-full` | Избыточна по объёму; в v1.3 заменяется на `B12-lite` |
| `B15` | Отдельный цикл после стабилизации основных диагностических контрактов |
| `B16` (Linux) | Новая платформа вне текущего фокуса Windows/macOS |
| `D06` | Спекулятивные техники обхода без подтверждённого запроса живыми прогонами |

### 2.3. Отклонено (Do Not Adopt)

- `B10`
- First-Run Wizard (мастер первого запуска)
- Визуальный diff-редактор конфигураций
- Lua / система плагинов внутри службы (`adpi-service`)
- Собственный TUN/SOCKS-стек на Windows
- Kill-switch
- Автоматическая отправка телеметрии и дампы трафика
- `taskkill /IM` для управления процессами
- Копирование кода под GPL / CC-BY-SA
- VM / Hyper-V тесты жизненного цикла (запрещены решением владельца от 2026-12-22)

---

## 3. Жёсткие архитектурные инварианты

Любые изменения в v1.3 обязаны соблюдать следующие ограничения:

1. **2-шаговый rollout новых ключей в shipped TOML.** В `crates/adpi-config/src/schema.rs`, `crates/adpi-config/src/store.rs` и `crates/adpi-service/src/update.rs` включён `#[serde(deny_unknown_fields)]`, а семантика проверяется в `crates/adpi-config/src/validate.rs`. Поэтому:
   - *Шаг 1*: добавить поддержку нового ключа с `Option`/значением по умолчанию и валидацией в бинарнике, **не** записывая его в `config/*.toml`.
   - *Шаг 2*: включать ключ в поставляемые TOML только после того, как обновлённый бинарник гарантированно раскатан.
2. **`PROTOCOL_VERSION = 2`.** Контракт IPC (`crates/adpi-ipc/src/proto.rs`) остаётся на версии `2`: допускаются только аддитивные совместимые поля и строгий allowlist `command_requires_admin`. Ломающие изменения протокола запрещены.
3. **Единая `schema_version: 1` в диагностических JSON.** Все машиночитаемые отчёты `diagnose`, `calibrate` и `doctor` используют единое поле `schema_version: 1` и совместимый каркас секций.
4. **Единый `SanitizeMode::Public` allowlist.** Все 3 канала экспорта (`adpi-cli`, `adpi-gui`, `scripts/collect-diag.ps1`) проходят через общий редактор `crates/adpi-model/src/redact.rs` (`SanitizeMode::Public` / `sanitize_public_report`), исключающий утечку IP, частных доменов и локальных/UNC-путей.

---

## 4. Статус Волны 1 (P0)

| Поток | Ветка | Статус | Что вошло |
| :--- | :--- | :--- | :--- |
| **1A** | `feat/w1a-diag-privacy` | Влита (`36f556e`) | `B01` + `B03` + единый JSON-каркас: `crates/adpi-model/src/redact.rs` (общий редактор), гранулярный `diagnose` v1 и `doctor`, предпросмотр и проверка одного домена в `adpi-gui`, синхронизация `scripts/collect-diag.ps1` и тестов. |
| **1B** | `feat/w1b-dpi-engine` | Влита (`768a135`) | `D01` + `D02`: held-релиз `HostFakeSplit` / `seqovl_pattern`, `FAKE_TLS_MAX_TTL = 16`, профиль `BrowserTls13` (`tls13_browser`), сохранение `PSH` при `disorder` MSS split (`adpi-core`, `adpi-strategies`, `adpi-win`, `adpi-macos-packet`), `calibrate --extended`, расширение кандидатов `youtube` / `discord` / `x` в `config/domains.toml`. |
| **1C** | `feat/w1c-ipc-gui-hygiene` | В работе | `U01`: allowlist `command_requires_admin`, `SingleInstanceGuard`, `TransportIpcClient` для тихого опроса GUI, минимальный ресайз `840x560`, `ActionSlot`, закрытие/отмена по `Escape`. |

---

## 5. План Волны 2 (P1) и Волны 3 (P2)

### Волна 2 (P1)

1. **`B02` (`adpi-cli`, `adpi-model`)** — довести `calibrate` и `doctor` до полной консистентности с `schema_version: 1` из Волны 1A. *Зависимость*: 1A (`36f556e`).
2. **`B06` (`adpi-gui`, `adpi-model`)** — убрать мёртвый статус `"blocked"` в GUI и привязать отображение к реальным вердиктам `diagnose`. *Зависимость*: 1A (`36f556e`), желательно после 1C.
3. **`B05` (`adpi-gui`, `adpi-ipc`)** — закрыть оставшиеся спавны `adpi-cli.exe` в GUI в пользу `TransportIpcClient`. *Зависимость*: 1C (`feat/w1c-ipc-gui-hygiene`).
4. **`B04` (`adpi-core`, `adpi-config`, `adpi-service`)** — удалить мёртвый груз Phase-2 и привести Stage-2 cap к 16 KiB вместо 24 KiB. *Зависимость*: 1B (`768a135`).
5. **`B07` (`adpi-config`, `adpi-service`, `config/`)** — закрепить регрессионными тестами 2-шаговый rollout новых ключей при `#[serde(deny_unknown_fields)]` и пути восстановления конфига. *Зависимость*: нет (можно параллельно с `B04`).
6. **`D04` (`adpi-core`, `adpi-strategies`, `adpi-config`)** — добавить поддержку QUIC v2 в разбор пакетов, классификатор и стратегии. *Зависимость*: 1B (`768a135`).
7. **`U02` (`adpi-gui`)** — доработать UX-состояния и обратную связь GUI после перехода на тихий IPC-опрос. *Зависимость*: 1C, `B05`, `B06`.

### Волна 3 (P2)

1. **`D03` (`adpi-core`, `adpi-win`, `adpi-strategies`)** — полноценный IPv6 data-path (разбор, фильтрация, стратегии, тесты). *Зависимость*: `B04`, `D04`.
2. **`D05` (`adpi-core`, `adpi-strategies`, `tests/`)** — целевые тесты и укрепление PQ/ML-KEM held-пути (без fail-open). *Зависимость*: `B04`.
3. **`B13` (`adpi-cli`, `tools/`)** — полировка машиночитаемого вывода и совместимости с локальными диагностическими утилитами. *Зависимость*: `B02`.
4. **`B14` (`adpi-service`, `adpi-win`, `adpi-gui`)** — уточнение диагностики и поведения `passive_failover` по итогам soak-прогона. *Зависимость*: `B05`, `B06`.
5. **`B12-lite` (`adpi-cli`, `adpi-gui`, `config/`)** — компактные рекомендации по выбору профиля без редактора diff и DSL. *Зависимость*: `D02`, `B02`.
6. **`macOS sync + a11y` (`adpi-macos`, `adpi-macos-packet`, `adpi-gui`, `macos/`)** — синхронизация обновлений стратегий/контрактов с macOS-движком и базовый аудит клавиатурной навигации/доступности GUI. *Зависимость*: стабилизация Волны 2.

---

## 6. Релизные гейты и открытые блокеры владельца

### Обязательные гейты перед выпуском

- **Ревью по классам A/B/C** согласно `AGENTS.md` и [development-workflow.md](development-workflow.md):
  - `A` (тесты, документация, комментарии) и `B` (конфиг без изменения поведения) — один чистый дельта-проход независимого ревьюера;
  - `C` (рантайм-конфиг и Rust-код) — чистый дельта-проход независимого ревьюера по финальному коммиту мини-задачи + директорский гейт на фазу/релиз;
  - критерий чистоты: `SPEC_COMPLIANT: yes`, `CRITICAL: 0`, `IMPORTANT: 0`.
- **Локальные проверки готовности**: `python tools/adaptive-verification/check.py run` (IPC/update/rollback readiness) и автономные тесты инструментария (`Test-LifecycleChecks.ps1`, `Test-Doctor.ps1`, `tools/release-verification/test_verify.py`).
- **Сверка с [release-checklist.md](release-checklist.md)** перед публикацией тега.

### Открытые блокеры владельца

1. **Живое maintenance-window на основной машине (без VM)** — требуется явное подтверждение владельца, свежий preflight против текущего `HEAD`, сохранённый журнал и план отката (см. `docs/testing/maintenance-window.md`).
2. **P-256 подпись `release.json` и снятие `release-blocked.txt`** — сейчас в релизных ассетах остаётся placeholder-подпись, из-за чего встроенный updater может отклонять манифест.
3. **8 advisories `zip 7.3.0` в `deny.toml`** — в `deny.toml` внесены 8 исключений `RUSTSEC-2026-*` с обоснованием безопасного использования в `adpi-setup/src/payload.rs`; нужно решение по обновлению `zip` при выходе совместимой версии.
4. **24-часовой soak `passive_failover`** — длительная проверка устойчивости на основной машине.
5. **Решение по Apple Developer Program** — определяет возможность официальной подписи и нотаризации macOS-артефактов.
