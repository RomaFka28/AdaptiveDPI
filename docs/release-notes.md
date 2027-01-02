# Release notes — 1.2.2

## 1.2.2 (2027-01-02)

- **Движок DPI и стратегии:** исправлен ML-KEM held-релиз (`HostFakeSplit` / `seqovl_pattern`), добавлен профиль `BrowserTls13` (`tls13_browser`), потолок `FAKE_TLS_MAX_TTL` поднят до `16` (отдельно от `QUIC_FAKE_MAX_TTL = 8`), сохраняется флаг `PSH` при `disorder` MSS split. Добавлены поддержка QUIC v2 (RFC 9369), per-domain `quic_action`, `udplen` (`2..=64`) и `ipfrag`, детект TLS ECH (`0xfe0d`) и счётчик `CounterId::TlsEchSeen`. Реализован IPv6 TCP data-path в `adpi-packet` / `adpi-strategies` / `adpi-core` (`filter.ipv6` в валидаторе конфига пока остаётся выключенным до полной интеграции). Добавлен режим `calibrate --extended` и 20 расширенных кандидатов в `config/domains.toml`.
- **Диагностика, калибровка и приватность:** единый allowlist-редактор `SanitizeMode::Public` (`adpi-model/src/redact.rs`) подключён в `adpi-gui`, `adpi-cli` (`doctor --issue`), `scripts/collect-diag.ps1` и macOS `DiagnosticsService.swift`. Внедрено поле `schema_version: 1` в `diagnose` / `doctor` / `calibrate`, детализированы фазы TLS/WinHTTP и отделён локальный лимит чтения Stage-2 (`24 KiB`, `local_read_limit`). Добавлено парное сравнение до/после калибровки с блокировкой применения при регрессии, объяснимость селектора (`SwitchHoldReason`, `name_source`, `pause_origin`, `driver_handle`, `state_seq`), а также семантический diff в `ConfigCommand::Preview` с флагом `invalidates_learned_state`.
- **Windows GUI и UX («включил и забыл»):** полностью переведён на новый лёгкий программный рендерер **Aurora Silk** (`winit` + `egui` + Win32 GDI `SetDIBitsToDevice` + Windows Mica вместо `eframe`: ~32 МиБ ОЗУ, 0% GPU, универсальная совместимость без OpenGL/DirectX-драйверов, синхронная цветовая тема по состоянию защиты, сворачиваемая боковая панель с неподвижными иконками и уведомления-тосты снизу по центру). Прямой опрос службы по IPC (`TransportIpcClient` / `WindowsDirectPipePoller`) вместо спавна `adpi-cli`, строгий allowlist `command_requires_admin`, `SingleInstanceGuard`, минимальный размер окна `820×580`, `ActionSlot` и отмена/закрытие по `Escape`. Кнопка **«Скопировать отчёт»** сразу копирует в буфер обмена отчёт, очищенный через `SanitizeMode::Public`, и показывает уведомление-тост (без лишнего окна предпросмотра). Добавлены вкладка «Свои домены» в «Настройках», применение калибровки из GUI, раскрываемые строки Verdict Board в «Для профи» и исправлены отсутствующие глифы (`□`). В соответствии с принципом «включил и забыл» убраны системный трей Windows, тумблер `[voice]` и модальное окно подтверждения закрытия (окно закрывается сразу, служба продолжает работать в фоне).
- **Сборка, безопасность и CI:** добавлены локальные бенчмарки `harness = false` (`pipeline_bench`, `win_bench`), удалены 8 устаревших `zip`-исключений `RUSTSEC-2026-*` в `deny.toml` и `.cargo/audit.toml` (`zip 9.10.1`), автоматизирована ECDSA P-256 подпись релизов в CI через `ADPI_RELEASE_SIGNING_KEY`, а сборка и тесты macOS (`swift test`) выполняются бесплатно в неподписанном режиме на раннере `macos-15`.
- **Обновление без 2-шагового TOML-rollout (начиная с 1.2.2):** добавлена защищённая передача эстафеты `update --apply-staged`: старый `adpi-cli` скачивает и криптографически проверяет (P-256 + SHA-256) новый релиз, после чего запускает новый `staged\adpi-cli.exe` для повторной проверки, валидации/слияния TOML новым парсером и атомарной замены файлов с откатом. Начиная с `v1.2.2`, будущие поля и схемы TOML можно выкатывать за один релиз.
- **Совместимость:** `SCHEMA_VERSION = 1` и `PROTOCOL_VERSION = 2` сохранены (только аддитивные поля); для перехода с `v1.2.1` на `v1.2.2` 2-шаговый TOML-rollout соблюдён (`config/strategies.toml` и `config/service.toml` без изменений).

### English summary

- **DPI engine & strategies:** fixed ML-KEM held release (`HostFakeSplit` / `seqovl_pattern`), added the `BrowserTls13` (`tls13_browser`) profile, raised `FAKE_TLS_MAX_TTL` to `16` (separate from `QUIC_FAKE_MAX_TTL = 8`), and preserved `PSH` during `disorder` MSS split. Added QUIC v2 (RFC 9369) support, per-domain `quic_action`, `udplen` (`2..=64`) and `ipfrag`, TLS ECH (`0xfe0d`) detection with `CounterId::TlsEchSeen`, and IPv6 TCP data-path in `adpi-packet` / `adpi-strategies` / `adpi-core` (`filter.ipv6` remains disabled in config validation pending full integration). Added `calibrate --extended` and 20 extended candidates in `config/domains.toml`.
- **Diagnostics, calibration & privacy:** unified `SanitizeMode::Public` allowlist redaction (`adpi-model/src/redact.rs`) across `adpi-gui`, `adpi-cli` (`doctor --issue`), `scripts/collect-diag.ps1`, and macOS `DiagnosticsService.swift`. Added `schema_version: 1` to `diagnose` / `doctor` / `calibrate`, detailed TLS/WinHTTP phases, separated the local Stage-2 read limit (`24 KiB`, `local_read_limit`), added paired before/after calibration comparison blocking apply on regression, selector explainability (`SwitchHoldReason`, `name_source`, `pause_origin`, `driver_handle`, `state_seq`), and semantic diff in `ConfigCommand::Preview` with `invalidates_learned_state`.
- **Windows GUI & UX (set-and-forget):** migrated to the lightweight **Aurora Silk** CPU software renderer (`winit` + `egui` + Win32 GDI `SetDIBitsToDevice` + Windows Mica replacing `eframe`: ~32 MiB RAM, 0% GPU, universal compatibility without OpenGL/DirectX drivers, mood-synced theme colors, collapsible sidebar with stationary icons, and bottom-center toast notifications). Switched background polling to direct IPC (`TransportIpcClient` / `WindowsDirectPipePoller`) instead of spawning `adpi-cli`, added strict `command_requires_admin` allowlist, `SingleInstanceGuard`, `820×580` minimum window size, `ActionSlot`, and `Escape` handling. The **Copy Report** button now copies the `SanitizeMode::Public`-redacted report directly to the clipboard with a toast notification instead of opening a preview modal. Added a Custom Domains tab in Settings, one-click calibration apply from GUI, expandable Verdict Board rows in Pro, and fixed missing glyphs (`□`). Following the set-and-forget principle, the Windows system tray, `[voice]` toggle, and close confirmation modal are removed (the window closes immediately while the service keeps running in the background).
- **Build, security & CI:** added local `harness = false` benchmarks (`pipeline_bench`, `win_bench`), removed 8 obsolete `RUSTSEC-2026-*` `zip` advisories from `deny.toml` and `.cargo/audit.toml` (`zip 9.10.1`), automated ECDSA P-256 release signing in CI via `ADPI_RELEASE_SIGNING_KEY`, and run unsigned macOS builds/tests (`swift test`) on `macos-15`.
- **Forward-compatible updates (from 1.2.2 onward):** added verified staged CLI handoff (`update --apply-staged`): the running `adpi-cli` verifies the release signature (P-256) and SHA-256 digests, then delegates config validation/merging and atomic replacement with rollback to the newly staged `adpi-cli.exe`. From `v1.2.2` onward, future TOML fields and schema updates can ship in a single release without a 2-step rollout.
- **Compatibility:** `SCHEMA_VERSION = 1` and `PROTOCOL_VERSION = 2` are unchanged (additive fields only); 2-step TOML rollout preserved for `v1.2.1 → v1.2.2` (`config/strategies.toml` and `config/service.toml` untouched).

## 1.2.1 (2026-12-30)

- **Windows GUI и UX:** скрыты всплывающие окна CMD/Windows Terminal (headless UAC trampoline `--elevated-action`), добавлена кнопка запуска остановленной службы на вкладке «Обзор» и переключатель «Автозапуск с Windows» (`Delayed Auto-Start`). Добавлена новая вкладка «Настройки» (служба, автозапуск, обновления, папка настроек, 2-шаговое удаление), всегда видимая версия приложения и живое автообновление вкладки «Для профи» (Verdict Board/Ladder). Исправлена обработка булевого `"fatal": true` и `"detached"`, устранены артефакты чекбоксов, отсутствующие глифы эмодзи и вертикальные скроллбары в окне `1040×680`. Добавлены таймауты на фоновые CLI-вызовы (без принудительного обрыва `UpdateApply`).
- **Обновление приложения в один клик и компактный установщик:** `AdaptiveDPI-Setup.exe` уменьшен с ~51 МБ до ~7.5 МБ (`static EMBEDDED_PAYLOAD`, `opt-level = "s"`, `lto = "thin"`, `adpi-service` оставлен на `opt-level = 3`), убраны лишние установочные файлы из `service\`, добавлен корневой ярлык `Удалить AdaptiveDPI.lnk`. Добавлен подписанный P-256 манифест `setup-release.json` (без нарушения совместимости с `release.json`), кнопка обновления в сайдбаре при выходе новой версии (`adpi-cli update --setup`). Исправлены откат `reinstall`/`uninstall`, анти-даунгрейд и лимит WinHTTP 64 MiB.
- **Clash Verge:** YouTube исключён из правил по умолчанию, добавлен выбор сервисов (`--services`) и автоматическая группа `AdaptiveDPI` (`type: fallback`) с авторезервом на основной прокси. Закрыты баги парсера YAML (UTF-8 BOM, апострофы в plain-скалярах, многострочные flow-mapping с комментариями, block scalars, дубликаты групп, `rules: null`/`~`, override-логика `domains.user.toml`).
- **Стабильность, безопасность и CI:** устранён AB-BA deadlock в `ServiceApp` (`config apply` vs `pause`/`vpn-watch`), исправлен `doctor` для новой структуры `service\`, расширена валидация `adpi-ipc` (`SetLeasedTestOverride`/`SetSessionTestOverride`) и `dns_pin` (`static_hosts`), добавлена очистка `plan_wide_failures` при смене сети.
- **Совместимость:** `SCHEMA_VERSION = 1` и `PROTOCOL_VERSION = 2` не менялись; `release.json` обратно совместим со старыми версиями.

### English summary

- **Windows GUI & UX:** eliminated popping CMD/Windows Terminal windows via a headless UAC trampoline (`--elevated-action`), added a start-service button on Overview and an "Autostart with Windows" toggle (`Delayed Auto-Start`), introduced the Settings tab (service control, autostart, updates, config folder, 2-step uninstall), made the app version always visible, and enabled live auto-refresh on the Pro tab (Verdict Board/Ladder). Fixed boolean `"fatal": true` and `"detached"` handling, checkbox artifacts, missing emoji glyphs, and vertical scrollbars at `1040×680`, and added timeouts for background CLI calls (excluding `UpdateApply`).
- **One-click app updates & compact installer:** reduced `AdaptiveDPI-Setup.exe` from ~51 MB to ~7.5 MB (`static EMBEDDED_PAYLOAD`, `opt-level = "s"`, `lto = "thin"`, keeping `adpi-service` at `opt-level = 3`), cleaned redundant installer files out of `service\`, and added the root uninstall shortcut. Added signed P-256 `setup-release.json` alongside backwards-compatible `release.json`, a sidebar update button (`adpi-cli update --setup`), and fixes for `reinstall`/`uninstall` rollback, anti-downgrade checks, and the 64 MiB WinHTTP limit.
- **Clash Verge:** excluded YouTube from default rules, added service selection (`--services`) and an automatic fallback proxy group (`type: fallback`) to the main proxy, and fixed YAML parser edge cases (UTF-8 BOM, apostrophes in plain scalars, multiline flow mappings with comments, block scalars, duplicate groups, `rules: null`/`~`, and `domains.user.toml` override handling).
- **Stability, security & CI:** eliminated an AB-BA deadlock in `ServiceApp` (`config apply` vs `pause`/`vpn-watch`), updated `doctor` for the new `service\` layout, strengthened `adpi-ipc` (`SetLeasedTestOverride`/`SetSessionTestOverride`) and `dns_pin` (`static_hosts`) validation, and cleared `plan_wide_failures` on network change.
- **Compatibility:** `SCHEMA_VERSION = 1` and `PROTOCOL_VERSION = 2` are unchanged; `release.json` remains backwards compatible with older versions.

## 1.2.0 (2026-12-29)

- **Windows.** Установщик запускает графическое приложение после старта службы. Ярлыки на рабочем столе и в меню «Пуск» открывают вкладку «Обзор». Здесь можно приостановить и возобновить защиту, а также проверить доступность сайтов.
- **Подбор и диагностика.** Вкладка «Подбор» проверяет стратегии для одного или всех сервисов без записи в конфигурацию. Раздел «Для профи» показывает активные стратегии и причины их смены. Отчёт для Issue можно скопировать из приложения или получить через `adpi-cli doctor --issue`.
- **Clash Verge.** Приложение находит активный профиль, добавляет правила `DIRECT` по запросу и позволяет отменить правку. Перед первой записью создаётся резервная копия.
- **Служба Windows.** Улучшено восстановление после пробуждения и смены сети. Добавлена опциональная пауза при подключении VPN с полным туннелем.
- **macOS.** Версия приложения и пакетов Rust синхронизирована с Windows. Новый графический интерфейс относится к Windows. На Mac используется приложение в строке меню.

[Инструкция и снимок окна](../README.md#приложение-для-windows) · [Изменения в PR №32](https://github.com/RomaFka28/AdaptiveDPI/pull/32)

### English summary

The upcoming 1.2.0 Windows installer opens a desktop app with connectivity checks, strategy trials, Clash Verge profile management and a diagnostic report for issues. Users can pause and resume protection from the Overview tab. The macOS menu bar app shares the new version number.

## 1.1.4 (2026-12-26)

- **Единый релиз Windows и macOS:** тег `v1.1.4` содержит Windows-ассеты (`AdaptiveDPI-Setup.exe`, `checksums.txt`, `adpi-cli.exe`, `adpi-service.exe`, `domains.toml`, `service.toml`, `strategies.toml`, `verify-windivert-package.ps1`, `release.json`, `release-blocked.txt`) и macOS-ассеты (`AdaptiveDPI-macOS-arm64.zip`, `AdaptiveDPI-macOS-SHA256SUMS.txt`). Для Windows контрольные суммы — в `checksums.txt`; файла `SHA256SUMS.txt` в Windows-ассетах нет.
- **macOS (Apple Silicon, macOS 14.0+):** нативное SwiftUI + Menu Bar приложение `AdaptiveDPI.app` на Rust-крейтах Tier 0 (`adpi-macos`) и Tier 1 (`adpi-macos-packet`); установщик в одну строку `macos/scripts/install.sh`, проверяющий `AdaptiveDPI-macOS-SHA256SUMS.txt`, снимающий карантин (`xattr -cr`) и сохраняющий настройки в `~/Library/Application Support/AdaptiveDPI`; режимы «Самостоятельно» (системный прокси `127.0.0.1:10808` + Tier 1 `10810`) и «С Clash Verge» (локальный авто-патчер `.yaml`). Сборка не подписана; `NETransparentProxyProvider`, `.systemextension`, `.dmg` и нотаризация заблокированы без Apple Developer Program Team.
- **Встроенная диагностика macOS:** `DiagnosticsService.swift` в матрице сервисов показывает YouTube как direct/passthrough (QUIC/UDP не модифицируется), Discord Web/TLS — direct и голосовой UDP — не поддерживается, Roblox Web/API — direct и игровой UDP — не поддерживается, GitHub — direct. Экспериментальные live-прогоны Tier 1 (`--proxy-fake`, passive BPF `voice_fake`) описаны в [docs/macos/STATUS.md](macos/STATUS.md) как журнал прототипа.
- **Clash Verge:** `adpi-cli clash patch <input.yaml> -o <output.yaml> [--domains <domains.toml>]` — локальный идемпотентный патчер, добавляющий `DIRECT`-правила для доменов AdaptiveDPI в начало `rules:`.
- **Надёжность релиза и сборки:** инструментарий lifecycle/doctor/observation workflow; синхронизация `DisplayVersion` после успешного обновления службы; MSRV поднят до Rust 1.89; исправлена загрузка macOS-ассетов в CI (`--repo`).
- **Известные ограничения выпуска:** в ассетах присутствует `release-blocked.txt` с незакрытыми гейтами (placeholder-подпись attestation в `release.json`, ручная подпись `scripts/release-sign.ps1`, clean-machine admin/live driver, loopback/soak) — встроенный updater может отклонить неподписанный `release.json` v1.1.4; установка выполняется через `AdaptiveDPI-Setup.exe`.
- **Совместимость:** `SCHEMA_VERSION = 1`, `PROTOCOL_VERSION = 2` не менялись.

### English summary

- **Unified Windows and macOS v1.1.4 release:** Windows assets (`AdaptiveDPI-Setup.exe`, `checksums.txt`, CLI/service binaries, configs, verifier, `release.json`, `release-blocked.txt`) and macOS assets (`AdaptiveDPI-macOS-arm64.zip`, `AdaptiveDPI-macOS-SHA256SUMS.txt`). There is no Windows `SHA256SUMS.txt`; use `checksums.txt`.
- **macOS (Apple Silicon, macOS 14.0+):** native SwiftUI/Menu Bar app on Rust Tier 0 (`adpi-macos`) and Tier 1 (`adpi-macos-packet`) crates; one-line `macos/scripts/install.sh` verifying `AdaptiveDPI-macOS-SHA256SUMS.txt`, clearing quarantine and preserving settings in `~/Library/Application Support/AdaptiveDPI`; Standalone local proxy (`127.0.0.1:10808` → Tier 1 `10810`) and Clash Verge YAML patcher modes. Unsigned build; `NETransparentProxyProvider`, `.systemextension`, `.dmg` and notarization remain blocked without an Apple Developer Program Team.
- **Built-in macOS diagnostics:** `DiagnosticsService.swift` reports YouTube direct/passthrough (QUIC/UDP not modified), Discord Web/TLS direct with voice UDP unsupported, Roblox Web/API direct with game UDP unsupported, and GitHub direct. Experimental Tier 1 live runs are kept in [docs/macos/STATUS.md](macos/STATUS.md) as prototype evidence.
- **Clash Verge:** `adpi-cli clash patch <input.yaml> -o <output.yaml> [--domains <domains.toml>]` idempotently inserts `DIRECT` rules for AdaptiveDPI domains at the top of `rules:`.
- **Release reliability and build:** lifecycle/doctor/observation tooling, service `DisplayVersion` sync after updates, MSRV raised to Rust 1.89, macOS CI asset upload fix.
- **Known release limits:** the assets include `release-blocked.txt` listing open gates (placeholder attestation signature in `release.json`, manual signing via `scripts/release-sign.ps1`, clean-machine admin/live driver, loopback/soak); the built-in updater may reject the unsigned `release.json` for v1.1.4 — use `AdaptiveDPI-Setup.exe`.
- **Compatibility:** `SCHEMA_VERSION = 1`, `PROTOCOL_VERSION = 2` unchanged.

## 1.1.3 (2026-12-22)

- **Единые правила версии и подтверждение готовности службы (`adpi-setup` и `adpi-cli update`):** `UpToDate` теперь требует подтверждения версии запущенной службы; `Setup` раздельно отображает состояние SCM и IPC; добавлен общий модуль готовности `adpi-ipc::readiness`.
- **Восстановление обновлений (`adpi-cli update --recover`) и блокировки:** автоматическое восстановление при прерывании до файловой стадии и сохранение журнала для ручного разбора при прерывании после начала замены файлов; усилены блокировка обновлений (`adpi-win::update_lock`), резервирование и проверки отката.
- **Калибровка, диагностика и стабильность IPC:** добавлена эксклюзивная аренда калибровки; диагностика явно различает сетевой ответ и прикладной результат (`not_checked`), а также отсутствие источника DNS-наблюдений; усилены общий сигнал остановки и IPC-транспорт.
- **Тестовая инфраструктура Windows:** ZIP-фикстура WinDivert переведена на закреплённый крейт `zip` (без зависимости от политики PowerShell для `Archive`), уточнены тесты IPC, Doctor, SCM и ACL. На обычной Windows 11 пройдены все 111 ранее падавших в AppContainer тестов (`2771 passed, 0 failed, 18 ignored`).
- **Совместимость:** `SCHEMA_VERSION = 1` и `PROTOCOL_VERSION = 2` не менялись.

### English summary

- **Unified version & readiness checks (`adpi-setup` and `adpi-cli update`):** `UpToDate` now requires confirmation of the running service version; Setup reports SCM and IPC states separately; introduced shared `adpi-ipc::readiness`.
- **Update recovery (`adpi-cli update --recover`) & locking:** automatic recovery for interruptions prior to the file-replacement stage, journal preservation for manual recovery once file replacement may have started, hardened `adpi-win::update_lock`, backups, and rollback verification.
- **Calibration, diagnostics & IPC reliability:** exclusive calibration lease; diagnostics distinguish network responses from unverified application results (`not_checked`) and report missing DNS observation sources; strengthened shared shutdown signaling and IPC transport.
- **Windows test suite reliability:** switched the WinDivert test ZIP fixture to the pinned `zip` crate (avoiding PowerShell `Archive` execution-policy failures) and tightened IPC/Doctor/SCM/ACL tests. All 111 previously AppContainer-blocked tests pass on standard Windows 11 (`2771 passed, 0 failed, 18 ignored`). `SCHEMA_VERSION = 1` and `PROTOCOL_VERSION = 2` unchanged.

## 1.1.2 (2026-12-19)

- **Автозапуск службы (`adpi-cli autostart status|enable|disable [--json]`):** opt-in переключение режима запуска через Windows SCM (`Delayed Auto-Start` ↔ `Demand`). В `service.toml` / `active.toml` сохраняется `limits.start_mode = "demand"`, поэтому откат на `v1.1.1` полностью безопасен; `reinstall` сохраняет текущий SCM start type, а `doctor` отображает реальный режим запуска без ложного `UnsafeStartMode`.
- **Пользовательские домены (`domains.user.toml`) и offline `config apply`:** опциональный `domains.user.toml` в `%ProgramData%\AdaptiveDPI` имеет приоритет над релизным `domains.toml`, не затирается при OTA-обновлениях и учитывается в лимите 2 МиБ, pre-validation апдейтера, `calibrate` и `uninstall`. Команда `adpi-cli config apply <data_root>` работает и при остановленной службе через локальный offline fallback.
- **Калибровка Stage 2 (16 КБ TSPU probe) и декомпозиция `calibrate`:** файл `calibrate.rs` разбит на модули `calibrate/{mod,probe,apply,report,tests}.rs`; команда `probe <domain>` скрыта из основного `--help` с сохранением `probe_unavailable`. Добавлена Stage 2 проверка тела ответа через WinHTTP (`NO_PROXY`, потолок 24 КБ, `SetTestOverride` на точный хост Stage 2 URL) с критерием отказа только на `2xx` mid-body `RST`/`timeout` до `min(content_length, 20 КБ)`, трактовкой `3xx`/коротких `>=400`/`204`/`bytes_read == 0` как `inconclusive`, fail-open `stage2_schannel_inconclusive` и явной меткой `"Stage 2 отказ"` в текстовом отчёте.
- **Расширенная диагностика (`diagnose` и `doctor`):** добавлен детектор `ipv6_bypass_leak` (allow-правило + `filter.ipv6 = false` + глобально маршрутизируемый AAAA). В `doctor` расширен `ConflictReport` (`winws2.exe`, `goodbyedpi.exe`, `ciadpi.exe`, `spoofdpi.exe`) и добавлена проверка службы `BFE` (включая IPC `ServiceApp::doctor()`); все новые поля обратно совместимы (`#[serde(default)]`).
- **DoH IP bootstrap:** цепочка fallback расширена до `dns.google` → `cloudflare-dns.com` → `1.1.1.1` → `1.0.0.1` (без `8.8.8.8`) с нарезкой `RequestBudget` и приоритетом пустого `NOERROR` поверх последующих ненулевых пустых ответов (`SERVFAIL`).
- **Подменю `[S] Настройки` в `adpi-setup` и тесты ML-KEM / GREASE ECH:** добавлено меню `[S]` (автозапуск SCM, переключение `[voice]` с 4-сторонним инвариантом `adpi-config`, границами `ttl 0..=255`/`repeats 1..=8`, атомарной записью `{file_name}.tmp-{pid}`, откатом при ошибке `config apply` и автоперезапуском службы, а также применение `domains.user.toml`). Добавлен регрессионный тест многосегментного TLS 1.3 `ClientHello` >1460 байт (`X25519MLKEM768` + `GREASE ECH`) на всех 6 композитных профилях.
- **Совместимость:** `SCHEMA_VERSION = 1` и `PROTOCOL_VERSION = 2` не менялись; зависимости `Cargo.toml`/`Cargo.lock` не добавлялись.

### English summary

- **Opt-in SCM autostart (`adpi-cli autostart status|enable|disable [--json]`):** toggles Windows SCM `Delayed Auto-Start` vs `Demand` while keeping `limits.start_mode = "demand"` in TOML for seamless `v1.1.1` rollback; preserved across `reinstall` and reported accurately by `doctor`.
- **User domains (`domains.user.toml`) & offline `config apply`:** optional `domains.user.toml` overrides release rules, survives OTA updates, respects the 2 MiB source cap, and is cleaned up on uninstall; `adpi-cli config apply <data_root>` supports stopped-service offline updates under `DirectoryLock`.
- **Calibration Stage 2 (16 KiB TSPU probe) & refactor:** split `calibrate.rs` into focused modules and hid `probe` from `--help` (retaining `probe_unavailable`). Added WinHTTP Stage 2 probing (`NO_PROXY`, 24 KiB cap, exact Stage 2 host override), demoting only on `2xx` mid-body `RST`/timeout, treating redirects/short errors/empty bodies as `inconclusive`, preserving Stage 1 winner on all-inconclusive SChannel errors (`stage2_schannel_inconclusive`), and showing `"Stage 2 отказ"` in text reports.
- **Extended diagnostics:** added `ipv6_bypass_leak` in `diagnose`; added `winws2.exe`, `goodbyedpi.exe`, `ciadpi.exe`, `spoofdpi.exe`, and `BFE` checks in `doctor` (including IPC `ServiceApp::doctor()`) with `#[serde(default)]` compatibility.
- **DoH IP bootstrap:** added `1.1.1.1` / `1.0.0.1` fallback tier with `RequestBudget` per-attempt slicing and preserved empty `NOERROR` over subsequent non-zero empty responses.
- **`[S] Settings` submenu & ML-KEM/GREASE ECH tests:** added `adpi-setup` settings submenu (autostart, `[voice]` 4-way invariant toggle with rollback and restart, apply user domains) and multi-segment >1460-byte `X25519MLKEM768` + `GREASE ECH` regression tests across all 6 composite profiles. `SCHEMA_VERSION = 1` and `PROTOCOL_VERSION = 2` unchanged.

## 1.1.1 (2026-12-19)

- В поставляемом `strategies.toml` включён `tls_fake_autottl`. Для прямого перехода с v1.0.6 используйте новый `AdaptiveDPI-Setup.exe`: старый updater отклоняет новые поля `auto_ttl_*`. Переустановка сохраняет существующие TOML и только заполняет недостающие. Встроенное обновление с v1.1.0 поддерживает новые поля. Версии схемы и IPC остались прежними (`SCHEMA_VERSION = 1`, `PROTOCOL_VERSION = 2`).
- Повторный `config apply` повторяет отклонённую публикацию policy без увеличения версии store и удерживает блокировку каталога на чтение исходных файлов и активацию. Уже опубликованный snapshot, включая ожидающий установки пакетным потоком, повторно не публикуется. Калибровка защищает запись блокировкой, при откате после отказа до сохранения проверяет неизменность `active.toml` и `domains.toml`, отменяя откат при конкурентной активации или параллельных правках (с сохранением резервной копии), и поясняет `applied=false`.
- TLS и QUIC собирают расширенные повторные передачи ClientHello. QUIC изолирует состояние по соединению и отклоняет конфликтующие данные CRYPTO до классификации, в том числе внутри одного Initial.
- Исправлена обработка файла hosts и обновление вердиктов по SNI. Окно отсчитывается от первого наблюдения имени и не продлевается последующими событиями.
- Ожидание статуса службы в установщике ограничено общим дедлайном. Ротация журнала аудита проверяет владение блокировкой и восстанавливается после оставшейся блокировки.

### English summary

- The shipped configuration enables `tls_fake_autottl`. Upgrade directly from v1.0.6 using the new setup executable, which preserves existing TOML files. The built-in updater supports the new profile fields starting from v1.1.0.
- Retrying a failed policy publication keeps the same configuration version, and `config apply` holds the directory lock across reading source files and activation. Calibration protects concurrent `domains.toml` edits and guards pre-persist rollback against concurrent activation by verifying `active.toml` is unchanged (preserving the backup on conflict), and clarifies `applied=false`.
- TLS and QUIC handle longer ClientHello retransmissions. QUIC isolates connection state and rejects conflicting CRYPTO data before classification.
- Fixed hosts-file handling, SNI verdict tracking, setup status deadlines, and audit-log rotation locking.

## 1.1.0 (2026-12-18)

- **Ортогональные профили стратегий и задел `auto_ttl`:**
  - В `config/strategies.toml` добавлены профили `tls_fake_badsum` (`badsum = true`), `tls_fake_md5` (`tcp_md5 = true`) и `tls_split_wssize` (`window_size = 2` + `disorder = true`), совместимые со схемой `v1.0.6` (`SCHEMA_VERSION = 1`).
  - Реализован адаптивный расчёт TTL (`AutoTtl` в `adpi-strategies`, поля `auto_ttl_delta`/`auto_ttl_min`/`auto_ttl_max` в `adpi-config`, проброс оценки дистанции в `adpi-core` и `adpi-win`); профиль `tls_fake_autottl` поставляется в `config/strategies.toml` закомментированным и запланирован к включению в `v1.1.1+`.
  - Приоритеты `#1`/`#2` в поставляемом `config/domains.toml` сохранены без изменений.
- **Пакетная диагностика `adpi-cli diagnose --suite`:**
  - Добавлен режим `--suite` (поддерживает `--json`): read-only проверка контрольного `example.com` и ключевых сервисов (`youtube.com`, `discord.com`, `roblox.com`, `x.com`) с best-effort опросом статуса службы и выбранной стратегии по доменам через IPC.
- **Активная автокалибровка `adpi-cli calibrate` и изолированный `TestOverride`:**
  - В `adpi-ipc` (`PROTOCOL_VERSION = 2` сохранён) добавлены аддитивные admin-only команды `set-test-override` (`ttl_secs` `1..=15`) и `clear-test-override`; в ответ `status` добавлено поле `enabled_strategies`.
  - В `adpi-core::SelectorController` тестовые потоки отслеживаются в `override_flows` и полностью изолированы от `DomainState`, глобального breaker, `ConnectionVerdicts` и `learned-state.json`.
  - Команда `adpi-cli calibrate [--service youtube|discord|roblox|x|all] [--domain <host>] [--apply|--ask-apply] [--json]` перебирает активные стратегии под RAII-гардом `OverrideGuard` (победителем выбирается только стратегия, подтвердившаяся на повторной перепроверке), а с `--apply` или однопроходным интерактивным `--ask-apply` точечно обновляет `domains.toml` (сохраняя формат массивов и комментарии, включая многострочные комментарии внутри `strategy_candidates`), проверяет бандл через `validate_bundle`, записывает атомарно и откатывает файл при ошибке `ConfigCommand::Apply`.
- **Обновление `domains.toml` и меню `adpi-setup`:**
  - В `adpi-service::update` (`merge_release_domain_priorities`) при обновлении `domains.toml` сохраняется пользовательский приоритет `strategy_candidates[0]` из `active.toml` / `domains.toml` (если стратегия включена в эффективном `strategies.toml`), без ослабления `validate_config_assets`.
  - В главное меню `adpi-setup` добавлены пункты `[8] Диагностика сервисов` (`diagnose --suite`) и `[9] Подобрать стратегии (калибровка)` (`calibrate --ask-apply`: однопроходный интерактивный режим с запросом `[y/N]` и применением тех же найденных результатов без повторного сканирования).

### English Summary

- **Orthogonal strategy profiles & `auto_ttl` foundation:** added `tls_fake_badsum`, `tls_fake_md5`, and `tls_split_wssize` to `config/strategies.toml` within the `v1.0.6` schema (`SCHEMA_VERSION = 1`); implemented `AutoTtl` across `adpi-strategies`/`adpi-config`/`adpi-core`/`adpi-win` with `tls_fake_autottl` shipped commented out until `v1.1.1+`; preserved existing `#1`/`#2` priorities in `config/domains.toml`.
- **Suite diagnostics (`adpi-cli diagnose --suite`):** read-only probe across `example.com`, `youtube.com`, `discord.com`, `roblox.com`, and `x.com` with best-effort IPC service status and active per-domain strategies (`--json` supported).
- **Active calibration (`adpi-cli calibrate`) & isolated `TestOverride`:** added additive admin-only IPC commands `set-test-override` (`1..=15` s TTL) and `clear-test-override` (keeping `PROTOCOL_VERSION = 2`) plus `status.enabled_strategies`; isolated calibration flows via `override_flows` from `DomainState`, global breaker, `ConnectionVerdicts`, and `learned-state.json`; winner selection requires confirmation on a second verification probe, and `--apply` / interactive `--ask-apply` surgically patches `domains.toml` (preserving comments, including multiline comments inside `strategy_candidates`), runs `validate_bundle`, writes atomically, and rolls back on `ConfigCommand::Apply` failure.
- **Updater & `adpi-setup` menu:** `adpi-service::update` preserves user `strategy_candidates[0]` from `active.toml`/`domains.toml` when updating `domains.toml`; `adpi-setup` adds `[8]` (`diagnose --suite`) and single-pass `[9]` (`calibrate --ask-apply`: one calibration run, `[y/N]` prompt, and applying the same discovered results without re-scanning).

## 1.0.6 (2026-12-18)

- **Безопасность, блокировки и атомарность I/O:**
  - Взаимная OS-level блокировка `.update.lock` через RAII `UninstallUpdateLock` (`share_mode(0)`) между `adpi-win::installer` и `adpi-service::update` с fail-closed обработкой `ERROR_SHARING_VIOLATION`/`ERROR_LOCK_VIOLATION`.
  - Устранена гонка пустого `learned.lock` в `adpi-service::learned` (атомарная публикация через `hard_link` с fallback на `create_new(true)`).
  - Валидация `install_root` и `staging_root` на отсутствие `.`/`..` компонентов и reparse points (`adpi-service::update`, в т.ч. до `acquire_update_lock`/`enter_maintenance`).
  - Атомарный rollback `restore_backup` и уникальные временные файлы с `create_new(true)` + RAII-очисткой в `hosts_pin` и `update`.
  - Ранняя проверка `MAX_FRAME_SIZE` до буферизации в `adpi-ipc::framing`; сохранение `GetLastError()` до `cancel_overlapped` в `ipc_server`; лимит потоков `adpi-dns-lookup` (`MAX_ACTIVE_SYSTEM_LOOKUPS = 8`); RAII `CoTaskMemStr` и лимит длины пути в `adpi-setup::shortcuts`; `PoisonError::into_inner` в `installer_windows::host`.
- **Сеть, стратегии и горячий путь ядра:**
  - Исправлена порча TCP-опций (например, Window Scale со значением `1`) в `fake_tls::append_md5_option` за счёт разбора `option_spans`.
  - Единый `RequestBudget` (с `checked_add`, без переполнения на `Duration::MAX`) в `adpi-win::doh` с обновлением WinHTTP-таймаутов перед отправкой, ответом и на каждой итерации чтения тела, а также передачей остатка бюджета в Cloudflare fallback.
  - Защита `QuicKind::IcmpUnreachable` через `deliver_parts` и объединение `deliver_udp_fakes`; O(1) lookup стратегий в `verdicts.rs` и O(1) `domain_counts` в `health.rs`; очистка просроченных `quic_flows` и `direct_flows` в `pipeline::prune_at`.
  - Fallback на доступных `Closed`-кандидатов при исчерпанном `probe_budget` в `domain_state.rs`; снятие вложенного лока `runtime.traffic` внутри `selector` в `selection.rs`; zero-clone `mss::split_outputs` и `fake_tls::build_fakes` для `composite`; ошибка `QuicError::CryptoTooLarge` при суммарном переполнении `MAX_CRYPTO_BYTES`; дедупликация `publish_pass`/`publish_dryrun` в `adpi-window::evidence`.
- **Установщик `adpi-setup`:**
  - Обновление бинарей меню `sync_root_binaries` переведено на общий `replace_binary_in_dir` с возвратом ошибок; в `reinstall` проверка `not_installed` выполняется до файловых мутаций; `stage_payload` отклоняет reparse points; удаление из установленного образа планирует `schedule_delete_on_reboot` и для каталога `parking`; добавлен лимит распаковки `128 MiB` и потоковый `hash_file`.

### English Summary

- **Security, locking & atomic I/O:** mutual `.update.lock` enforcement (`share_mode(0)` RAII `UninstallUpdateLock`), race-free `learned.lock` publication via `hard_link`, `.`/`..` and reparse-point checks on `install_root`/`staging_root`, atomic `restore_backup` and `create_new(true)` temporary files, pre-buffering `MAX_FRAME_SIZE` rejection in `adpi-ipc`, preserved `GetLastError()` before `cancel_overlapped`, bounded `adpi-dns-lookup` threads (`8`), RAII `CoTaskMemStr` in `adpi-setup`, and `PoisonError::into_inner`.
- **Networking, strategies & core hot-path:** fixed TCP option corruption in `fake_tls::append_md5_option` via `option_spans`, unified `RequestBudget` across all WinHTTP phases and DoH fallback, protected `IcmpUnreachable` sink delivery, O(1) `EndpointId` lookup in `verdicts` and `domain_counts` in `health`, `quic_flows`/`direct_flows` pruning in `prune_at`, `Closed` candidate fallback when `probe_budget` is exhausted, unnested `selector`/`traffic` locks in `selection`, zero-clone `mss::split_outputs` + `fake_tls::build_fakes`, `QuicError::CryptoTooLarge`, and unified `publish_artifact` in `adpi-window`.
- **`adpi-setup` hardening:** error-propagating `sync_root_binaries`, pre-mutation `not_installed` check in `reinstall`, reparse-point guard in `stage_payload`, reboot cleanup for `parking` directory, `128 MiB` extraction cap, and streaming `hash_file`.

## 1.0.5 (2026-12-16)

- **Исправлена загрузка аватарок и профиля Roblox (`tr.rbxcdn.com`):**
  - В DoH-резолвере (`adpi-win::doh`) к запросам `dns.google` добавлен параметр `edns_client_subnet=0.0.0.0/0` (без утечки клиентской подсети, из-за которой GeoDNS Roblox возвращал `CNAME` без A-записей) и автоматический fallback на `cloudflare-dns.com` (`/dns-query`) при ошибке транспорта или пустом `Status: 0` ответе.
- **Подмешивание новых дефолтных `[dns_pin] hosts` при обновлении:**
  - В обновляторе (`adpi-service::update`) при обновлении со старых версий новые домены по умолчанию из `[dns_pin].hosts` релиза (например, `tr.rbxcdn.com`) аккуратно добавляются в существующий `service.toml` при включённом `dns_pin.enabled = true`, сохраняя пользовательские настройки и поддерживая откат. При `dns_pin.enabled = false` или при достижении лимита `service.toml` не изменяется.

### English Summary

- **Fixed Roblox thumbnails & profile loading (`tr.rbxcdn.com`):** added `&edns_client_subnet=0.0.0.0/0` to `dns.google` DoH lookups (preventing GeoDNS from returning a `CNAME` with zero A records) plus an automatic fallback to `cloudflare-dns.com` (`/dns-query`) on transport errors or empty `Status: 0` answers.
- **Updater `[dns_pin].hosts` merge:** upgrades now safely append new release default `dns_pin.hosts` (such as `tr.rbxcdn.com`) into an existing `service.toml` when `dns_pin.enabled = true` while preserving user settings and full rollback support.

## 1.0.4 (2026-12-15)

- **Полная поддержка Roblox:**
  - В `[dns_pin]` добавлен `tr.rbxcdn.com` (обход DNS-блокировки CDN-картинок и миниатюр через DoH).
  - В `domains.toml` добавлены 6 allow-правил: `roblox.com`, `*.roblox.com`, `*.rbxcdn.com`, `rbx.com`, `*.rbx.com`, `roblox-api.arkoselabs.com` (`tls_fake_sni`, запасная `tls_multidisorder`).
  - Расширен высокий UDP-диапазон `voice_fake` / WinDivert-фильтра до `49152-65535` и добавлено распознавание оффлайн-рукопожатий RakNet (`OpenConnectionRequest1/2` `0x05`/`0x07` и `UnconnectedPing` `0x01`/`0x02` по `RAKNET_OFFLINE_MAGIC`) без изменения обычных игровых пакетов.
- **Качество кода и безопасность (`unsafe_op_in_unsafe_fn`):** в `Cargo.toml` включён workspace-линт `unsafe_op_in_unsafe_fn = "warn"` и закрыты все 8 мест в `adpi-win` (`windivert_loader::resolve_binding`).
- **Надёжность `adpi-core` и `adpi-setup`:** убрана избыточная проверка `self.config.quic` в `pipeline::quic_outcome`; в `adpi-setup` добавлена очистка остаточного `.adpi-setup-staging`, исправлена утечка parking-каталога при сбое `park_setup_copy` и добавлены тесты на `rename-aside` и откат.
- **Документация и поиск:** обновлены `README.md` (двуязычное оформление, таблицы «Что работает из коробки» и сравнения, перенесённый вверх `English Summary`), `docs/spec.md`, `docs/status.md` и заметки релизов.

### English Summary

- **Full Roblox support:** added `tr.rbxcdn.com` to `[dns_pin]`, 6 Roblox/CDN/Arkose domain rules in `domains.toml`, widened UDP decoy capture to `49152-65535`, and added RakNet offline handshake recognition (`0x05`/`0x07`/`0x01`/`0x02`) while keeping gameplay packets untouched.
- **Code & safety:** enabled `unsafe_op_in_unsafe_fn = "warn"` across the workspace and wrapped all `adpi-win` sites in explicit `unsafe` blocks.
- **Core & setup fixes:** simplified `adpi-core::pipeline::quic_outcome`, cleaned leftover `.adpi-setup-staging`, fixed `park_setup_copy` parking directory cleanup on error, and added `rename-aside` and restore tests.
- **Docs:** upgraded bilingual `README.md` (moved `English Summary` to the top, added worked-out-of-the-box and comparison tables) and synced `docs/spec.md` and `docs/status.md`.

## 1.0.3 (2026-12-14)

- **`adpi-cli diagnose <domain>`** — read-only диагностика DPI без изменения состояния системы или конвейера: сравнение системного DNS с DoH (таймаут 5 с), TCP-подключение на порт 443 (таймаут 3 с) и TLS/SNI-проба (таймаут 5 с). Классифицирует вердикты `ok`, `nxdomain`, `dns_blocked`, `ip_blocked`, `sni_blocked`, `inconclusive` (поддерживает `--json`).
- **QUIC fast-reject (`[quic] mode`)** — в `service.toml` добавлены opt-in режимы обработки allowlisted QUIC Initial: `drop` (тихий сброс для быстрого фолбэка браузера на TCP) и `icmp_unreachable` (сброс с инъекцией входящего ICMPv4 Port Unreachable) в дополнение к `fake` (по умолчанию); счётчик `pipeline.udp.rejected`.
- **Opt-in защита от инжектируемых TCP RST (`[filter] drop_injected_rst`)** — по умолчанию выключена (`false`). При включении отбрасывает входящие TCP RST на портах `80`/`443` для классифицированного IPv4-потока (после `ClientHello`), если TTL доказывает промежуточный инжектор (`RstOrigin::Injector`, минимум на 5 хопов ближе сервера по TTL `SYN-ACK` и не локальный); счётчик `pipeline.tcp.rst_dropped`.
- **TCP Window Size clamping (`wssize`)** — опциональное поле `window_size` (`1..=65535`) в профиле стратегии (`strategies.toml`) ограничивает поле TCP Window Size на реальных исходящих IPv4 TCP-пакетах стратегии с пересчётом TCP-контрольной суммы (`impostor`-пакеты и пакеты с `preserve_tcp_checksum` не изменяются; `0` отклоняется валидацией).
- **Исправления `adpi-setup`** — при переустановке обновляется поле `product_version` в `install.json`; путь к встроенному скрипту-верификатору передаётся через `ADPI_WINDIVERT_VERIFIER` для корректной проверки WinDivert.

### English Summary

- **`adpi-cli diagnose <domain>`** — read-only DPI diagnostics without modifying system or pipeline state: compares system DNS against DoH (5 s timeout), tests TCP/443 connect (3 s timeout), and runs a TLS/SNI probe (5 s timeout). Reports `ok`, `nxdomain`, `dns_blocked`, `ip_blocked`, `sni_blocked`, or `inconclusive` (supports `--json`).
- **QUIC fast-reject (`[quic] mode`)** — added opt-in `service.toml` modes for allowlisted QUIC Initial packets: `drop` (silent drop for fast browser fallback to TCP) and `icmp_unreachable` (drop plus inbound ICMPv4 Port Unreachable injection), alongside default `fake`; tracked via `pipeline.udp.rejected`.
- **Opt-in injected TCP RST protection (`[filter] drop_injected_rst`)** — disabled by default (`false`). When enabled, drops inbound TCP RST on ports `80`/`443` for a classified IPv4 flow (after `ClientHello`) when TTL indicates an intermediate injector (`RstOrigin::Injector`, at least 5 hops closer than the server's `SYN-ACK` TTL and non-local); tracked via `pipeline.tcp.rst_dropped`.
- **TCP Window Size clamping (`wssize`)** — optional `window_size` (`1..=65535`) in a `strategies.toml` profile clamps the TCP Window Size on real outbound IPv4 TCP strategy packets with TCP checksum recalculation (`impostor` and `preserve_tcp_checksum` packets are left untouched; `0` is rejected by validation).
- **`adpi-setup` fixes** — reinstall updates `product_version` in `install.json`; the embedded verifier script path is passed via `ADPI_WINDIVERT_VERIFIER` for WinDivert verification.

## 1.0.2

- **Версии в меню `adpi-setup`** — в статусе главного меню отображаются запущенная версия службы и установленная версия из `install.json` (`product_version`).
- **Исправление IPC** — исправлена обработка `WAIT_TIMEOUT` в серверной петле именованного канала (`adpi-win`).

## 1.0.1

- **Аудит безопасности и производительности (T1–T12):** закрыты найденные `unsafe` UB в парсерах ACL и `doctor` (`read_unaligned`), `hosts_pin` переведён на `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32)`, `adpi-setup` переведён на защищённый ACL-staging вместо `%TEMP%`, в IPC добавлены RAII-гард `RevertToSelf` и `CreateEventW` вместо busy-polling, `config apply` и `read_document` отклоняют UNC/reparse-points и файлы >2 МиБ, локи обновлений переведены на OS-level `share_mode(0)`, ускорен горячий путь (zero-rechecksum passthrough, батчевый `WinDivertRecvEx`, неблокирующий фоновый поток аудита/EventLog, стриминговый `sha2::Sha256`).
- **Документация кода** — исправления rustdoc (`missing_docs`).
- **Автоматизированная публикация релизов** — в `.github/workflows/release.yml` добавлены сборка, криптографическая подпись P-256 (`ADPI_RELEASE_SIGNING_KEY`) и публикация GitHub Release по тегам `v*.*.*`.

## 1.0.0 (2026-12-13)

- **Установщик в один клик** — `AdaptiveDPI-Setup.exe` со встроенным
  проверенным payload (официальный WinDivert сверяется при сборке с
  `installer/windivert-trust.json`). После установки ярлык «AdaptiveDPI» на
  рабочем столе открывает главное меню программы. Сборка установщика не
  подписана: при первом запуске SmartScreen попросит подтверждение («Подробнее»
  → «Выполнить в любом случае»).
- **Discord voice по умолчанию.** Голосовой контур Discord включён сразу после
  установки: UDP-фейки перед discovery/STUN, включая порты `19294-19344`
  и `50000-65535` наравне с остальными поставными правилами.
- **Подписанное обновление с GitHub.** Пункт «Обновить с GitHub» главного меню
  (и команда `adpi-cli update`) проверяет подпись релиза, устанавливает его,
  при ошибке выполняет откат к предыдущей версии и отказывается от понижения
  версии.
- **Версия 1.0.0** — первая публичная версия программы.

## Откат

См. [docs/rollback.md](https://github.com/RomaFka28/AdaptiveDPI/blob/main/docs/rollback.md).