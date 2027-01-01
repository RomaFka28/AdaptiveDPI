# Мастер-план AdaptiveDPI v1.3

Актуализировано по результатам аудита `research/competitive-analysis/`, сверенного с кодом `main` (`a35d002`) и влитыми изменениями Волны 1 (`36f556e`, `768a135`, `2b16387`, `4634db5`, `5faec58`, `5569b3e`), Волны 2 (`65d4156`, `1f94233`, `ca6f296`, `b74fc90`, `9356091`) и Волны 3 (`e927228`, `2b8beda`, `c0f3b80`, `2c42892`, `d76eceb`, `fa72005`). Базовый релиз на момент старта — `v1.2.1` (см. [status.md](status.md) и [release-notes.md](release-notes.md)).

> **Примечание о локальных путях.** Каталог `research/competitive-analysis/` и скрипт `tools/adaptive-verification/check.py` пока являются локальными untracked-файлами в основном рабочем каталоге и не отслеживаются git-ветками.

Документ фиксирует триаж задач, архитектурные инварианты, фактический статус Волны 1, Волны 2 и Волны 3 и релизные гейты.

---

## 1. Контекст и ключевые поправки к анализу Codex

14 из 16 исходных карточек Codex сфокусированы на объяснимости, отчётности и диагностике («эффект уличного фонаря»): без живых прогонов и чтения горячего пути обхода DPI в анализ попали в первую очередь заметные интерфейсные и текстовые поверхности.

При прямой проверке кода `main` (`a35d002`) выявлены более существенные пробелы в ядре, безопасности и UX, которые скорректировали приоритеты:

- **ML-KEM held fail-open** — удержание фрагментации для PQ/ML-KEM ClientHello могло падать в fail-open вместо корректного held-релиза.
- **Слабый TLS fake и `FAKE_TLS_MAX_TTL = 8`** — минималистичный шаблон fake ClientHello и жёсткий потолок TTL 8 (отдельно от `QUIC_FAKE_MAX_TTL = 8` в `crates/adpi-config/src/schema.rs:298`) ограничивали пробитие современных DPI-фильтр-правил. (В Волне 1B добавлен профиль `BrowserTls13` / `tls13_browser` и поднят `FAKE_TLS_MAX_TTL = 8 -> 16`, при сохранении `QUIC_FAKE_MAX_TTL = 8`.)
- **Мёртвый груз Phase-2** — нереализованные/неиспользуемые ветки и остатки фазы 2 в конфигурации и конвейере создают шум и ложные ожидания при аудите.
- **Отсутствие QUIC v2** — классификатор и стратегии ориентированы на QUIC v1 без поддержки версии v2 (RFC 9369).
- **IPv6 data-path** — неполное покрытие TCP data-path для IPv6 в перехвате и стратегиях.
- **Спавн `adpi-cli.exe` в `adpi-gui`** — фоновые опросы и операции GUI через дочерние процессы CLI вместо чистого IPC (`TransportIpcClient`) дают лишнюю нагрузку, мерцание и хрупкость прав доступа.
- **3 канала утечки приватных данных (`B03`)** — расхождение редактирования между `adpi-gui`, `adpi-cli` и `scripts/collect-diag.ps1` допускало утечку IP/доменов/путей при публичном экспорте. (В Волне 1A сведено к единому редактору `crates/adpi-model/src/redact.rs`.)
- **Мёртвый статус `"blocked"` в GUI** — UI-состояние блокировки не было связано с реальным гранулярным вердиктом диагностики.
- **Локальный лимит чтения Stage-2 `24 KiB` (`B06`)** — `STAGE2_MAX_BODY_BYTES = 24 * 1024` в `crates/adpi-cli/src/commands/calibrate/probe.rs:25` (не 16 KiB) необходимо отделять от сетевого сбоя при классификации результатов калибровки.

---

## 2. Таблица триажа

ID `B01–B16` приведены в точное соответствие с `research/competitive-analysis/09-IMPROVEMENT-BACKLOG.md`. ID `D01–D06` и `U01–U02` — собственные задачи команды вне бэклога Codex.

### 2.1. В плане (`P0 / P1 / P2`)

| ID | Приоритет | Волна | Краткое содержание | Основные зоны |
| :--- | :--- | :--- | :--- | :--- |
| `B01` | P0 | 1A | Честная уверенность диагноза (отказ порта / тайм-аут / ошибка TLS ≠ внешняя блокировка) + фикс мёртвого `"blocked"` в GUI | `adpi-cli`, `adpi-gui` |
| `B03` | P0 | 1A | Единый обезличенный публичный allowlist-экспорт (`SanitizeMode::Public` в `adpi-model`, GUI с предпросмотром, `doctor --issue`, `scripts/collect-diag.ps1`) | `adpi-model`, `adpi-cli`, `adpi-gui`, `scripts/` |
| `D01` | P0 | 1B | ML-KEM held-релиз (`HostFakeSplit` / `seqovl_pattern`), `FAKE_TLS_MAX_TTL = 8 -> 16` (отдельно от `QUIC_FAKE_MAX_TTL = 8`), профиль `BrowserTls13`, сохранение `PSH` при `disorder` MSS split | `adpi-core`, `adpi-strategies`, `adpi-config`, `adpi-win`, `adpi-macos-packet` |
| `D02` | P0 | 1B | `calibrate --extended`, расширение кандидатов `youtube` / `discord` / `x` в `config/domains.toml` | `adpi-cli`, `config/domains.toml` |
| `U01` | P0 | 1C | Allowlist `command_requires_admin`, `SingleInstanceGuard`, `TransportIpcClient` для тихого опроса GUI, ресайз `840x560`, `ActionSlot`, `Escape` | `adpi-ipc`, `adpi-service`, `adpi-gui` |
| `B02` | P1 | 2 | Детализация фаз TCP / HTTPS / результата сервиса (`doh::probe_tls_detailed`, Win32-коды ошибок, HTTP-статус, `endpoint_matched`) | `adpi-cli`, `adpi-model` |
| `B04` | P1 | 2 | Парное сравнение до/после калибровки (`current_configured vs winner`, 6 исходов включая регрессии, блок применения при регрессии/неполноте) + кнопка «Применить» в GUI (вызов через `adpi-cli`) | `adpi-cli`, `adpi-gui` |
| `B05` | P1 | 2 | Объяснение последнего решения селектора и ожидания (`SwitchHoldReason`, карантин, остаток бюджета, `dwell`, раскрытие строки Verdict Board в «Эксперт») | `adpi-core`, `adpi-service`, `adpi-gui` |
| `B06` | P1 | 2 | Отделение локального лимита чтения Stage-2 (`STAGE2_MAX_BODY_BYTES = 24 * 1024`, `local_read_limit` в `crates/adpi-cli/src/commands/calibrate/probe.rs:25`) от сетевого сбоя без ослабления apply-gate | `adpi-cli` |
| `B07` | P1 | 2 | Единый контракт состояния службы и владельца паузы (`pause_origin`, `driver_handle`, `state_seq`, честная Hero-карточка в GUI) | `adpi-service`, `adpi-ipc`, `adpi-gui` |
| `D04` | P1 | 2 | QUIC v2 (RFC 9369) + per-domain `quic_action` + `UdpLen` / `IpFrag` | `adpi-core`, `adpi-strategies`, `adpi-config` |
| `U02` | P1 | 2 | Паритет GUI с `adpi-setup`: свои домены (Win32-трей и тумблер `[voice]` удалены в `v1.2.2`) | `adpi-gui`, `adpi-setup` |
| `D03` | P2 | 3 | IPv6 TCP data-path в перехвате, классификации и стратегиях | `adpi-core`, `adpi-win`, `adpi-strategies` |
| `D05` | P2 | 3 | Поддержка TLS ECH (`0xfe0d`) | `adpi-core`, `adpi-strategies`, `tests/` |
| `B12-lite` | P2 | 3 | Проброс `ClassificationEvidence::label()` | `adpi-core`, `adpi-cli`, `adpi-gui` |
| `B13` | P2 | 3 | Семантический diff профилей в `ConfigCommand::Preview` + `invalidates_learned_state` | `adpi-ipc`, `adpi-service`, `adpi-config`, `adpi-gui` |
| `B14` | P2 | 3 | Локальные/предрелизные `[[bench]]` (`ReplayScenario`, `DnsCache`, `status`) без шумного PR CI | `adpi-core`, `adpi-service`, `benches/` |
| `macOS sync + a11y` | P2 | 3 | Синхронизация изменений ядра/стратегий с `adpi-macos-packet` и базовый проход доступности (a11y) в GUI | `adpi-macos`, `adpi-macos-packet`, `adpi-gui`, `macos/` |

### 2.2. Отложено (вне рамок v1.3)

| ID | Название | Причина отложения |
| :--- | :--- | :--- |
| `B08` | Тренд задержки без потери неудач (графики в GUI) | Не блокирует корректность диагностики и обхода в v1.3 |
| `B09` | Воспроизводимый event-level replay-пакет сбоя | Высокая цена поддержки формата до стабилизации `B02`/`B05`/`B07` |
| `B11` | Владелец сокета / PID (ETW отклонено) | Необязательно для v1.3; реализация через ETW явно отклонена |
| `B12-full` | Multi-domain DNS-кэш | Отложено до появления prod-вызова `observe_dns`; в v1.3 входит только `B12-lite` |
| `B15` | Per-network таблица профилей | Отдельный цикл после стабилизации основных диагностических контрактов |
| `B16` | Linux | Новая платформа вне текущего фокуса Windows/macOS |
| `D06` | Закрытие WinDivert handle на VPN-паузе | Отложено до сбора живой статистики поведения VPN-паузы |
| `D03-config` | Активация IPv6-перехвата (`filter.ipv6 = true` + совместимость с QUIC/`[voice]`) | Отложено на будущее по решению владельца (2027-01-02): мало пользователей на IPv6; TCP data-path `D03` в ядре и детектор `ipv6_bypass_leak` уже реализованы |

### 2.3. Отклонено (Do Not Adopt)

- `B10` — инкрементальные дельты IPC
- ETW-трекинг владельца сокета (в рамках `B11`)
- First-Run Wizard (мастер первого запуска)
- Визуальный diff-редактор конфигураций
- Lua / система плагинов внутри службы (`adpi-service`)
- Собственный TUN/SOCKS-стек на Windows
- Kill-switch
- Автоматическая отправка телеметрии и дампы трафика
- `taskkill /IM` для управления процессами
- Копирование кода под GPL / CC-BY-SA
- VM / Hyper-V тесты жизненного цикла (запрещены решением владельца от 2026-12-22)
- Переключатель включения/выключения `[voice]` в GUI (противоречит принципу «включил и забыл»; удалён в `v1.2.2`)
- Модальное окно подтверждения при закрытии GUI (окно закрывается сразу, служба продолжает работать в фоне; удалено в `v1.2.2`)
- Системный трей Windows (`NativeTray` / системный трей Win32 — противоречит принципу «включил и забыл»; удалён в `v1.2.2`)

---

## 3. Жёсткие архитектурные инварианты

Любые изменения в v1.3 обязаны соблюдать следующие ограничения:

1. **2-шаговый rollout новых ключей в shipped TOML.** В `crates/adpi-config/src/schema.rs`, `crates/adpi-config/src/store.rs` и `crates/adpi-service/src/update.rs` включён `#[serde(deny_unknown_fields)]`, а семантика проверяется в `crates/adpi-config/src/validate.rs`. Поэтому:
   - *Шаг 1*: добавить поддержку нового ключа с `Option`/значением по умолчанию и валидацией в бинарнике, **не** записывая его в `config/*.toml`.
   - *Шаг 2*: включать ключ в поставляемые TOML только после того, как обновлённый бинарник гарантированно раскатан.
2. **`PROTOCOL_VERSION = 2`.** Контракт IPC (`crates/adpi-ipc/src/proto.rs`) остаётся на версии `2`: допускаются только аддитивные совместимые поля и строгий allowlist `command_requires_admin`. Ломающие изменения протокола запрещены.
3. **Целевой контракт `schema_version: 1` в диагностических JSON.** Поле `schema_version: 1` уже внедрено в `crates/adpi-cli/src/commands/diagnose.rs` (`DIAGNOSE_SCHEMA_VERSION = 1`), `crates/adpi-cli/src/commands/doctor.rs` и `crates/adpi-cli/src/commands/calibrate/` (`CALIBRATE_SCHEMA_VERSION = 1`, влито в Волне 2B, `1f94233`).
4. **Единый `SanitizeMode::Public` allowlist.** Все 3 канала экспорта (`adpi-cli`, `adpi-gui`, `scripts/collect-diag.ps1`) проходят через общий редактор `crates/adpi-model/src/redact.rs` (`SanitizeMode::Public` / `sanitize_public_report`), исключающий утечку IP, частных доменов и локальных/UNC-путей.
5. **Заметки по фактическим ограничениям Волны 2:**
   - **Диапазон `udplen_increment`:** фактический допустимый диапазон — `2..=64` (по константам `adpi_packet::UDP_PADDING_MIN..=UDP_PADDING_MAX` в `crates/adpi-packet/src/udp.rs:17-20`, используется в `crates/adpi-strategies/src/udplen.rs:46`).
   - **Зависимости Win32-трея:** в `crates/adpi-win/Cargo.toml` включена feature `Win32_Graphics_Gdi` (0 новых крейтов).

---

## 4. Статус Волны 1 (P0)

| Поток | Ветка | Статус | Что вошло |
| :--- | :--- | :--- | :--- |
| **1A** | `feat/w1a-diag-privacy` | Влита (`36f556e`) | `B01` + `B03`: честная уверенность диагноза и фикс мёртвого `"blocked"` в GUI; общий редактор `crates/adpi-model/src/redact.rs` (`SanitizeMode::Public`), `schema_version: 1` в `diagnose.rs` и `doctor.rs` (`doctor --issue`), предпросмотр в `adpi-gui`, синхронизация `scripts/collect-diag.ps1` и тестов. |
| **1B** | `feat/w1b-dpi-engine` | Влита (`768a135`) | `D01` + `D02`: ML-KEM held-релиз `HostFakeSplit` / `seqovl_pattern`, `FAKE_TLS_MAX_TTL = 8 -> 16` (отдельно от `QUIC_FAKE_MAX_TTL = 8`), профиль `BrowserTls13` (`tls13_browser`), сохранение `PSH` при `disorder` MSS split (`adpi-core`, `adpi-strategies`, `adpi-win`, `adpi-macos-packet`), `calibrate --extended`, расширение кандидатов `youtube` / `discord` / `x` в `config/domains.toml`. |
| **1C** | `feat/w1c-ipc-gui-hygiene` | Влита (`4634db5`) | `U01`: allowlist `command_requires_admin`, `SingleInstanceGuard`, `TransportIpcClient` для тихого опроса GUI, минимальный ресайз `840x560`, `ActionSlot`, закрытие/отмена по `Escape`. |

---

## 5. Статус Волны 2 (P1) и план Волны 3 (P2)

### Статус Волны 2 (P1)

| Поток | Ветка | Статус | Что вошло |
| :--- | :--- | :--- | :--- |
| **2A** | `feat/w2a-quic-udp` | Влита (`65d4156`) | `D04`: QUIC v2 (RFC 9369), per-domain `quic_action`, `udplen`/`ipfrag`, 2-шаговый rollout без правки `config/*.toml`. |
| **2B** | `feat/w2b-diag-calibrate` | Влита (`1f94233`) | `B02` + `B06` + `B04` backend/CLI: детализация фаз TLS, локальный лимит чтения Stage-2, парное сравнение до/после калибровки, `CALIBRATE_SCHEMA_VERSION = 1`. |
| **2C** | `feat/w2c-selector-tray` | Влита (`ca6f296`) | `B05` + `B07` backend + нативный Win32-трей в `crates/adpi-win/src/tray.rs` (позднее удалён в `v1.2.2` по принципу «включил и забыл»). |
| **2D** | `feat/w2d-gui-wave2` | Влита (`9356091`) | Потребитель `B02`/`B04`/`B05`/`B06`/`B07` в GUI + `U02` (свои домены; системный трей и модалка подтверждения закрытия позднее удалены в `v1.2.2`). |

### Задачи Волны 2 (P1)

1. **`B02` (`adpi-cli`, `adpi-model`)** — детализация фаз TCP / HTTPS / результата сервиса (`doh::probe_tls_detailed`, Win32-коды ошибок, HTTP-статус, `endpoint_matched`). *Зависимость*: 1A (`36f556e`).
2. **`B06` (`adpi-cli`)** — отделение локального лимита чтения Stage-2 (`STAGE2_MAX_BODY_BYTES = 24 * 1024`, `local_read_limit` в `crates/adpi-cli/src/commands/calibrate/probe.rs:25`) от сетевого сбоя без ослабления apply-gate + доведение `schema_version: 1` в `calibrate/`. *Зависимость*: 1A (`36f556e`), 1B (`768a135`).
3. **`B04` (`adpi-cli`, `adpi-gui`)** — парное сравнение до/после калибровки (`current_configured vs winner`, 6 исходов включая регрессии, блок применения при регрессии/неполноте) + кнопка «Применить» в GUI (вызов через `adpi-cli`). *Зависимость*: `B06`.
4. **`B05` (`adpi-core`, `adpi-service`, `adpi-gui`)** — объяснение последнего решения селектора и ожидания (`SwitchHoldReason`, карантин, остаток бюджета, `dwell`, раскрытие строки Verdict Board в «Эксперт»). *Зависимость*: 1C (`4634db5`).
5. **`B07` (`adpi-service`, `adpi-ipc`, `adpi-gui`)** — единый контракт состояния службы и владельца паузы (`pause_origin`, `driver_handle`, `state_seq`, честная Hero-карточка в GUI). *Зависимость*: 1C (`4634db5`).
6. **`D04` (`adpi-core`, `adpi-strategies`, `adpi-config`)** — поддержка QUIC v2 (RFC 9369), per-domain `quic_action` и `UdpLen` / `IpFrag`. *Зависимость*: 1B (`768a135`).
7. **`U02` (`adpi-gui`, `adpi-setup`)** — паритет GUI с `adpi-setup`: свои домены (тумблер `[voice]` и системный трей удалены в `v1.2.2`). *Зависимость*: 1C (`4634db5`), `B07`.

### Статус Волны 3 (P2)

| Поток | Ветка | Статус | Что входит |
| :--- | :--- | :--- | :--- |
| **3A** | `feat/w3a-ipv6-tcp` | Влита (`2c42892`) | `D03`: IPv6 TCP data-path (`adpi-packet`, `adpi-strategies`, `adpi-core`). |
| **3B** | `feat/w3b-ech-evidence` | Влита (`c0f3b80`) | `D05` + `B12-lite`: TLS ECH (`0xfe0d`), `CounterId::TlsEchSeen`, `name_source`. |
| **3C** | `feat/w3c-config-preview-diff` | Влита (`d76eceb`) | `B13`: семантический diff `ConfigCommand::Preview` + `invalidates_learned_state`. |
| **3D** | `feat/w3d-benches` | Влита (`2b8beda`) | `B14`: локальные `harness = false` бенчмарки (`pipeline_bench`, `win_bench`). |
| **3E** | `feat/w3e-macos-sync` | Влита (`e927228`) | синхронизация `B01`/`B03` в `macos/Sources/AdaptiveCore/DiagnosticsService.swift` и `macos/Tests/FlowLabTests/AdaptiveCoreTests.swift` (`swift test` проверяется на `macos-15` в GitHub Actions). |
| **3F** | `feat/w3f-voice-gui-a11y-docs` | Влита (`fa72005`) | `adpi-cli voice enable\|disable`, аддитивный `voice_enabled` в IPC `status`, базовый a11y в GUI (без `accesskit`); переключатель `[voice]` и модалка закрытия окна в GUI затем удалены по принципу «включил и забыл» в `v1.2.2`. |

### Задачи Волны 3 (P2)

1. **`D03` (`adpi-core`, `adpi-win`, `adpi-strategies`)** — IPv6 TCP data-path (разбор, фильтрация, стратегии, тесты). *Зависимость*: `D04`.
2. **`D05` (`adpi-core`, `adpi-strategies`, `tests/`)** — поддержка TLS ECH (`0xfe0d`). *Зависимость*: 1B (`768a135`).
3. **`B12-lite` (`adpi-core`, `adpi-cli`, `adpi-gui`)** — проброс `ClassificationEvidence::label()`. *Зависимость*: `B02`.
4. **`B13` (`adpi-ipc`, `adpi-service`, `adpi-config`, `adpi-gui`)** — семантический diff профилей в `ConfigCommand::Preview` + `invalidates_learned_state`. *Зависимость*: `B07`.
5. **`B14` (`adpi-core`, `adpi-service`, `benches/`)** — локальные/предрелизные `[[bench]]` (`ReplayScenario`, `DnsCache`, `status`) без шумного PR CI. *Зависимость*: стабилизация Волны 2.
6. **`macOS sync + a11y` (`adpi-macos`, `adpi-macos-packet`, `adpi-gui`, `macos/`)** — синхронизация обновлений стратегий/контрактов с macOS-движком и базовый аудит клавиатурной навигации/доступности GUI. *Зависимость*: стабилизация Волны 2.

---

## 6. Релизные гейты и открытые блокеры владельца

### Обязательные гейты перед выпуском

- **Ревью по классам A/B/C** согласно `AGENTS.md` и [development-workflow.md](development-workflow.md):
  - `A` (тесты, документация, комментарии) и `B` (конфиг без изменения поведения) — один чистый дельта-проход независимого ревьюера;
  - `C` (рантайм-конфиг и Rust-код) — чистый дельта-проход независимого ревьюера по финальному коммиту мини-задачи + директорский гейт на фазу/релиз;
  - критерий чистоты: `SPEC_COMPLIANT: yes`, `CRITICAL: 0`, `IMPORTANT: 0`.
- **Локальные проверки готовности**: `python tools/adaptive-verification/check.py run` (локальный untracked-инструмент в основном каталоге; IPC/update/rollback readiness) и автономные тесты инструментария (`Test-LifecycleChecks.ps1`, `Test-Doctor.ps1`, `tools/release-verification/test_verify.py`).
- **Сверка с [release-checklist.md](release-checklist.md)** перед публикацией тега.

### Открытые блокеры владельца

1. **Живое maintenance-window на основной машине (без VM)** — требуется явное подтверждение владельца, свежий preflight против текущего `HEAD`, сохранённый журнал и план отката (см. `docs/testing/maintenance-window.md`). Наблюдение `passive_failover` soak допустимо в режиме естественного повседневного использования владельцем.
2. **P-256 подпись `release.json` и снятие `release-blocked.txt`** — подпись `release.json` автоматизирована в `.github/workflows/release.yml` через GitHub Secret `ADPI_RELEASE_SIGNING_KEY` (при релизе по тегу `v*.*.*` или `workflow_dispatch` ручная локальная подпись не требуется); `release-blocked.txt` снимается после закрытия релизных гейтов.
3. **Исключения `zip` в `deny.toml` и `.cargo/audit.toml` — закрыто** — все 8 устаревших `RUSTSEC-2026-*` (`0367`, `0368`, `0369`, `0429`, `0545`, `0546`, `0547`, `0548`) удалены из `deny.toml` и `.cargo/audit.toml`; в `crates/adpi-setup/Cargo.toml:17` и `Cargo.lock` используется `zip = "9.10.1"`, закрывающий все 8 уязвимостей (исправлено в `zip >= 9.0.5`).
4. **macOS без Apple Developer Program ($99)** — бесплатный режим поддерживается через `.github/workflows/macos-release.yml` и `.github/workflows/release.yml` (раннер `macos-15` гоняет `swift test` и собирает неподписанный `AdaptiveDPI-macOS-arm64.zip` для Уровня 0 PAC/прокси и Уровня 1 `adpi-macos-packet`; запуск на Mac после `xattr -dr com.apple.quarantine AdaptiveDPI.app`). Платный Developer ID нужен только для `.systemextension` (`NetworkExtension`) и нотаризации.
