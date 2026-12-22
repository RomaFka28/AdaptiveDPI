# Состояние проекта — v1.1.3

Релиз v1.1.3 подготовлен к выпуску (2026-12-22); отдельное живое WinDivert-окно
для v1.1.3 не выполнялось. Изменения описаны в
[заметках к релизу](release-notes.md#113-2026-12-22).

AdaptiveDPI выпускается как готовый продукт с установкой в один клик:
пользователь скачивает `AdaptiveDPI-Setup.exe`, запускает его и подтверждает
запрос администратора. Отдельная ручная установка через `adpi-cli` остаётся
доступна для опытных.

## Установка в один клик

- `AdaptiveDPI-Setup.exe` содержит встроенный payload: бинарники, конфиги и
  официальный WinDivert, сверенный при сборке по `installer/windivert-trust.json`.
- Установка: двойной щелчок → «Да» в запросе UAC → при остановке SmartScreen
  (сборка не подписана) — «Подробнее» → «Выполнить в любом случае».
- Служба автоматически устанавливается и запускается. Ярлык «AdaptiveDPI» на
  рабочем столе и в меню «Пуск» открывает главное меню: включение, выключение
  и перезапуск службы, обновление с GitHub, переустановка из встроенного
  пакета, папка настроек, удаление.
- Пункт меню «Обновить с GitHub» проверяет подпись релиза, откатывает
  обновление при сбое и отклоняет понижение версии. Новый
  `AdaptiveDPI-Setup.exe` обновляет установленную копию из встроенного пакета.

## Проверено живьём

На машине разработчика проверены в рабочем окружении:

- свежая установка из `AdaptiveDPI-Setup.exe` (установщик запускает службу после установки);
- переустановка из встроенного пакета;
- главное меню программы, включая все пункты действий;
- удаление программы, включая исправление работы удаления из произвольного
  текущего каталога (CWD).

Пункт меню «Обновить с GitHub» и `adpi-cli update` проверены живьём на
подписанных релизах (обновление 1.0.1 → 1.0.2).

## Известные ограничения

- Обновление с GitHub атомарно обновляет `domains.toml` и `strategies.toml` в
  `%ProgramData%\AdaptiveDPI` (с резервной копией в `.update-backup` и полным
  откатом при сбое), сохраняя пользовательский `service.toml` (при включённом
  `[dns_pin]` безопасно добавляя только новые хосты по умолчанию из релиза в
  пределах лимита) и пользовательский приоритет `strategy_candidates[0]` из
  `active.toml` / `domains.toml` для совпадающих allow-правил.
- Профиль `tls_fake_autottl` включён в поставляемом `config/strategies.toml`
  v1.1.1. Updater v1.0.6 отклоняет поля `auto_ttl_*` даже при прежнем
  `SCHEMA_VERSION = 1`. Для прямого перехода с v1.0.6 нужен новый
  `AdaptiveDPI-Setup.exe`, который сохраняет существующие TOML. Встроенный
  updater поддерживает переход с v1.1.0.
- Установленную копию `adpi-setup.exe` обновлятор с GitHub не заменяет;
  обновляется она только повторным запуском нового `AdaptiveDPI-Setup.exe`
  (при переустановке поле `product_version` в `install.json` теперь также
  актуализируется).
- Команда `probe <domain>` помечена как `[experimental]` и возвращает
  `probe_unavailable`; для read-only диагностики DPI используется
  `adpi-cli diagnose <domain>` или `adpi-cli diagnose --suite`, а для активного
  подбора стратегий — `adpi-cli calibrate [--apply|--ask-apply]`.

## Новое в 1.1.3

- **Единые правила версии и готовности службы:** `UpToDate` требует подтверждения версии запущенной службы (`adpi-ipc::readiness`); Setup раздельно показывает состояние SCM и IPC.
- **`adpi-cli update --recover` и блокировки:** автоматическое восстановление до файловой стадии, сохранение журнала при прерывании во время замены файлов, усиление `adpi-win::update_lock`, резервирования и проверок отката.
- **Калибровка, диагностика и IPC:** эксклюзивная аренда калибровки, явный признак `not_checked` для прикладной HTTP-проверки, статус отсутствия источника DNS-наблюдений, усиленный общий сигнал остановки и IPC-транспорт.
- **Тесты Windows:** ZIP-фикстура WinDivert переведена на закреплённый крейт `zip`; уточнены тесты IPC, Doctor, SCM и ACL.

## Новое в 1.1.2

- **Автозапуск службы (`adpi-cli autostart status|enable|disable [--json]`):** управление режимом запуска Windows SCM (`Delayed Auto-Start` ↔ `Demand`).
- **Пользовательские домены (`domains.user.toml`):** сохраняются при обновлениях конфигурации; `adpi-cli config apply` работает и при остановленной службе через offline fallback (привязка к `%ProgramData%\AdaptiveDPI`).
- **Калибровка Stage 2 (16 КБ TSPU probe):** дополнительная проба тела ответа объёмом 16 КБ с WinHTTP fail-open; редиректы, короткие не-2xx и пустые тела считаются `inconclusive`.
- **Расширенная диагностика:** детектор `ipv6_bypass_leak`, расширенный `ConflictReport` и проверка службы `BFE`.
- **DoH IP bootstrap:** резервные IP-адреса `1.1.1.1` / `1.0.0.1` с распределением `RequestBudget` и сохранением пустого `NOERROR` поверх последующих ненулевых пустых ответов.
- **Подменю `[S] Настройки` в `adpi-setup`:** переключение автозапуска, безопасное переключение `[voice]` с соблюдением 4-стороннего инварианта `adpi-config` (атомарная запись, `config apply`, автоперезапуск при запущенной службе) и применение пользовательских доменов.
- **Регрессионные тесты ML-KEM / GREASE ECH:** проверка многосегментного TLS 1.3 `ClientHello` (>1460 байт с `X25519MLKEM768` `0x11ec` и `GREASE ECH` `0xfe0d`) через `SegmentedClientHello` на всех композитных профилях (`tls_fake_sni`, `tls_multidisorder`, `tls_fake_badsum`, `tls_fake_md5`, `tls_split_wssize`, `tls_fake_autottl`).

## Новое в 1.1.0

Релиз 1.1.0 прошёл итоговые проверки (cargo fmt --all -- --check, cargo clippy --workspace --all-targets --locked -- -D warnings, полный нативный cargo test --workspace --locked) и финальный директорский гейт Carbon Checkpoint 2 (APPROVED); отдельное живое WinDivert-окно для v1.1.0 не выполнялось:

- **Ортогональные профили и задел `auto_ttl`:** в `config/strategies.toml` добавлены `tls_fake_badsum`, `tls_fake_md5` и `tls_split_wssize` строго на схеме `v1.0.6`; логика `auto_ttl` реализована в `adpi-strategies`/`adpi-config`/`adpi-core`/`adpi-win`, а профиль `tls_fake_autottl` в v1.1.0 поставлялся закомментированным; приоритеты `#1`/`#2` в `config/domains.toml` сохранены.
- **Пакетная диагностика (`adpi-cli diagnose --suite`):** read-only проверка контрольного `example.com` и ключевых сервисов (`youtube.com`, `discord.com`, `roblox.com`, `x.com`) с best-effort IPC-статусом и текущей стратегией по доменам (`--json` поддерживается).
- **Активная калибровка (`adpi-cli calibrate`):** перебор стратегий через изолированный `Command::SetTestOverride` (`1..=15` с, только Administrator) и RAII-сброс `Command::ClearTestOverride` без загрязнения `DomainState`, глобального breaker, `ConnectionVerdicts` и `learned-state.json`; в `status` добавлено `"enabled_strategies"`; победителем выбирается только стратегия, подтвердившаяся на повторной перепроверке; `--apply` и однопроходный интерактивный `--ask-apply` выполняют точечное обновление `domains.toml` (с сохранением многострочных комментариев внутри `strategy_candidates`), `validate_bundle`, атомарную запись и откат при сбое `ConfigCommand::Apply`.
- **Обновлятор и меню `adpi-setup`:** `adpi-service::update` сохраняет пользовательский `strategy_candidates[0]` из `active.toml` / `domains.toml` при обновлении `domains.toml`; главное меню дополнено пунктами `[8] Диагностика сервисов` (`diagnose --suite`) и `[9] Подобрать стратегии (калибровка)` (однопроходный `calibrate --ask-apply` с запросом `[y/N]` и применением тех же найденных результатов без повторного сканирования).

## Аудит и оптимизации (T1–T12, 2026-12-14)

- **Безопасность и стабильность:** закрыты все найденные `unsafe` UB в парсерах ACL
  и `doctor` (`read_unaligned`), `hosts_pin` переведён на `LoadLibraryExW(...,
  LOAD_LIBRARY_SEARCH_SYSTEM32)`, `adpi-setup` переведён на защищённый
  ACL-staging вместо `%TEMP%` и безопасный `-EncodedCommand` / `SHGetKnownFolderPath`,
  IPC-имперсонация защищена RAII-гардом `RevertToSelf` и `CreateEventW` вместо
  busy-polling, `config apply` и `read_document` отклоняют UNC/reparse-points и
  файлы >2 МиБ, локи обновлений переведены на OS-level `share_mode(0)`,
  исправлены `doctor` (онлайн и `--local`) и зомби-handle в `pid.rs`.
- **Горячий путь и datapath:** zero-rechecksum passthrough + перенос флага
  `UDP_CHECKSUM`, батчевый `WinDivertRecvEx`, `VecDeque` для O(1) снятия
  `pending`, неблокирующий фоновый поток аудита/EventLog (`sync_channel(1024)`)
  с постоянным открытым дескриптором `adaptivedpi.log`, стриминговый `sha2::Sha256`.

## Что входит в поставку

После установки `AdaptiveDPI-Setup.exe` на машине лежат:

- программы и драйвер WinDivert в `%ProgramFiles%\AdaptiveDPI`
  (`adpi-service.exe`, `adpi-cli.exe`, установленная копия `adpi-setup.exe`,
  `WinDivert.dll`, `WinDivert64.sys`, лицензии и уведомления WinDivert);
- настраиваемые конфиги в `%ProgramData%\AdaptiveDPI`
  (`service.toml`, `domains.toml`, `strategies.toml`);
- зарегистрированная служба AdaptiveDPI, запущенная установщиком автоматически;
- контур `[voice]` включён по умолчанию: UDP-правила для discovery/STUN (Discord)
  и RakNet-хендшейков (Roblox) на портах `19294-19344`, `49152-65535` действуют
  сразу после установки;
- поддержка Roblox в shipped-конфиге: домены в `domains.toml` (`roblox.com`,
  `*.roblox.com`, `*.rbxcdn.com`, `rbx.com`, `*.rbx.com`,
  `roblox-api.arkoselabs.com`), закрепление `tr.rbxcdn.com` в `[dns_pin]` и
  UDP-фейки перед RakNet-хендшейками на `49152-65535`.

Повторная установка существующие конфиги пользователя не перезаписывает.
Обновление из релиза, напротив, заменяет конфиги релизными — см. ограничения
выше.

## Указатели

- [README](../README.md) — установка, меню, обновление, удаление, команды CLI.
- [Чеклист релиза](release-checklist.md) — процедура выпуска и проверки.
- [Спецификация](spec.md) — контракт поведения программы.