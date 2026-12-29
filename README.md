<div align="center">

<img src="docs/assets/logo.png" alt="AdaptiveDPI logo" width="128" height="128" />

# AdaptiveDPI

[![CI](https://github.com/RomaFka28/AdaptiveDPI/actions/workflows/ci.yml/badge.svg)](https://github.com/RomaFka28/AdaptiveDPI/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/RomaFka28/AdaptiveDPI)](https://github.com/RomaFka28/AdaptiveDPI/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/RomaFka28/AdaptiveDPI/total)](https://github.com/RomaFka28/AdaptiveDPI/releases)
[![License: MIT](https://img.shields.io/github/license/RomaFka28/AdaptiveDPI)](LICENSE)

[Быстрый старт](#быстрый-старт) · [Windows](#windows-1011-x64) · [macOS](#macos-apple-silicon-macos-140) · [Как это работает](#как-это-работает) · [English](#english)

</div>

**Что это.** AdaptiveDPI — обход DPI-блокировок для **Windows 10/11 x64** (служба на Rust + WinDivert 2.2.2) и **macOS 14+ на Apple Silicon** (нативное приложение + Rust-движки Tier 0/1). Без VPN, прокси-серверов и TLS MITM: перехватывает трафик на своей машине и маскирует или режет TLS ClientHello по SNI.

**Кому нужно.** Если провайдер режет YouTube, Discord, X (Twitter) или Roblox по SNI/DNS, а вручную собирать конфиги `zapret`/`zapret2` и `winws` не хочется.

**Чем отличается от ручных конфигов `zapret`/`zapret2`:** готовый установщик с проверенным WinDivert 2.2.2 и предустановленными правилами доменов и UDP-контурами; `doctor`/`diagnose`/`calibrate` для диагностики и подбора стратегий; подписанные OTA-обновления с откатом; fail-open при любой ошибке разбора или преобразования. Подробнее — [ниже](#зачем-это-если-есть-zapret--zapret2).

> **Это не VPN и не инструмент анонимности.** Трафик не шифруется дополнительно и не проходит через чужие серверы. Доступность не гарантируется: обход рассчитан на конкретное поведение DPI и может перестать работать после его изменения. Используйте инструмент только там, где это законно и разрешено правилами провайдера или организации.

## Быстрый старт

| ОС | Скачать | Установка | Предупреждение |
|----|---------|-----------|----------------|
| **Windows 10/11 x64** | [AdaptiveDPI-Setup.exe](https://github.com/RomaFka28/AdaptiveDPI/releases/latest/download/AdaptiveDPI-Setup.exe) + [checksums.txt](https://github.com/RomaFka28/AdaptiveDPI/releases/latest/download/checksums.txt) | Запустить от администратора (UAC → «Да») | Сборка не подписана: SmartScreen → «Подробнее» → «Выполнить в любом случае» |
| **macOS 14.0+ Apple Silicon** | [AdaptiveDPI-macOS-arm64.zip](https://github.com/RomaFka28/AdaptiveDPI/releases/latest/download/AdaptiveDPI-macOS-arm64.zip) + [AdaptiveDPI-macOS-SHA256SUMS.txt](https://github.com/RomaFka28/AdaptiveDPI/releases/latest/download/AdaptiveDPI-macOS-SHA256SUMS.txt) | [macos/scripts/install.sh](macos/scripts/install.sh) одной командой — см. [раздел ниже](#установка-одной-командой-в-терминале) | Сборка не подписана и не нотаризована; установщик сам снимает карантин (`xattr -cr`) |

- Все релизы: [Releases](https://github.com/RomaFka28/AdaptiveDPI/releases); актуальный тег — `v1.1.4`.
- **Windows:** контрольные суммы — в `checksums.txt` (файла `SHA256SUMS.txt` для Windows нет). Сверьте `Get-FileHash .\AdaptiveDPI-Setup.exe -Algorithm SHA256` со строкой `AdaptiveDPI-Setup.exe` в `checksums.txt`.
- **macOS:** установщик скачивает `AdaptiveDPI-macOS-arm64.zip` и `AdaptiveDPI-macOS-SHA256SUMS.txt`, проверяет SHA-256, обновляет `/Applications/AdaptiveDPI.app` и сохраняет настройки в `~/Library/Application Support/AdaptiveDPI`. Закрепить версию: `curl -fsSL .../install.sh | sh -s -- --version v1.1.4`.
- **Предупреждение о выпуске v1.1.4:** в ассетах лежит `release-blocked.txt`; `release.json` содержит placeholder-подпись attestation, поэтому встроенный updater может отклонить этот релиз — ставьте `AdaptiveDPI-Setup.exe` вручную.
- **QUIC (HTTP/3) по умолчанию не перехватывается:** `filter.quic = false` (как и `filter.ipv6 = false`); QUIC включается только opt-in секцией `[quic]` в `service.toml`, после чего `config apply` может запросить перезапуск службы (`capture.restart_required`).

- Обход DPI по SNI для сайтов с фильтрацией по TLS ClientHello: в поставку входят
  стратегии для YouTube, Discord, X, Roblox и GitHub-подобных хостов (fake ClientHello,
  split и multidisorder).
- Голосовой и игровой UDP-контур включён по умолчанию: обход UDP-трафика перед
  Discord discovery/STUN и RakNet-хендшейками Roblox на портах `19294-19344` и
  `49152-65535`.
- Автоматический переход на запасную стратегию домена при отказе основной
  (пассивный failover включён по умолчанию). Активный подбор стратегий
  (`auto_switch`) при запуске службы выключен. Администратор включает его
  командой `adpi-cli auto-switch enable` и выключает командой
  `adpi-cli auto-switch disable`. Применение конфигурации сохраняет текущий
  режим независимо от значения `auto_switch` в TOML.
- Пакетная read-only диагностика (`adpi-cli diagnose --suite`, пункт меню `[8]`)
  и активная калибровка стратегий (`adpi-cli calibrate [--apply|--ask-apply]`,
  пункт меню `[9]`): изолированный перебор профилей (включая
  `tls_fake_badsum`, `tls_fake_md5` и `tls_split_wssize`) через `SetTestOverride`
  без загрязнения накопленного состояния; победителем выбирается только
  стратегия, подтвердившаяся на повторной перепроверке, а `--apply` (или
  однопроходный интерактивный `--ask-apply` в `[9]`) безопасно обновляет
  `domains.toml`, сохраняя комментарии (включая многострочные комментарии
  внутри `strategy_candidates`).
- Подписанные обновления с GitHub: проверка подписи, откат при ошибке установки,
  отказ от понижения версии.

## Зачем это, если есть zapret / zapret2

| Критерий | AdaptiveDPI | Ручной `zapret` (`winws`) | GoodbyeDPI | ByeDPI |
|----------|-------------|----------------------------|------------|--------|
| **Движок / язык** | Rust + WinDivert 2.2.2 (служба Windows) | C + WinDivert | C + WinDivert | C (локальный SOCKS-прокси, без драйвера) |
| **Установка** | Один установщик `AdaptiveDPI-Setup.exe` со встроенным проверенным WinDivert | Архив с бинарниками и скриптами / ручной подбор флагов | Архив с бинарниками и cmd-скриптами | Бинарник/приложение с настройкой прокси в системе или клиенте |
| **Управление на Windows** | Служба Windows + консольное меню из ярлыка, `adpi-cli` (`diagnose`, `calibrate`, `status`, `config apply`) | CLI / bat-скрипты (установка службы скриптом) | CLI / cmd-скрипты (установка службы скриптом) | Процесс прокси или GUI-обёртки; нужна настройка прокси в приложениях |
| **Голосовой и игровой UDP** | Из коробки (`19294-19344`, `49152-65535`: Discord + Roblox RakNet) | Поддерживается при ручной настройке UDP-фильтров и стратегий | Фокус на TCP (HTTP/TLS); без отдельного игрового UDP-контура | Через прокси-сокеты (TCP / UDP-ассоциации SOCKS5, зависит от приложения) |
| **Автообновление** | Встроенное с GitHub (проверка ECDSA P-256 + автоматический откат; см. оговорку про v1.1.4 выше) | Вручную | Вручную | Вручную |
| **Fail-open** | Встроен: при ошибке разбора или преобразования пакет уходит напрямую | Пакеты вне фильтра идут напрямую; поведение зависит от флагов | Пакеты вне фильтра идут напрямую | При сбое или остановке прокси-процесса трафик через прокси обрывается |

## Кейс «было / стало»

**Сценарий (подтверждено комментариями в `config/service.toml` и `config/domains.toml`).** Провайдер подменяет DNS для `yt3.ggpht.com` (отдаёт кэш-ноду `*.ertelecom.ru`, браузер получает `ERR_CERT_COMMON_NAME_INVALID` на аватарках YouTube) и блокирует по DNS `tr.rbxcdn.com` (миниатюры и ассеты Roblox). На уровне пакетов это не лечится: соединение уже идёт на чужой адрес.

**Что делает AdaptiveDPI (подтверждено конфигом и кодом):**

- `[dns_pin]` в `config/service.toml`: `enabled = true`, `hosts = ["yt3.ggpht.com", "tr.rbxcdn.com"]`, `refresh_seconds = 600`, `verify = true` — служба сверяет системный ответ с DoH (`dns.google`), пишет в `hosts` отличающийся ответ и при `verify = true` проверяет сертификат через этот блок, снимая нерабочий адрес.
- `config/domains.toml`: `youtube.com` → `["tls_multidisorder", "tls_fake_sni"]`, `discord.com` и `x.com` → `["tls_fake_sni", "tls_multidisorder"]`, `github.com` → `["tls_split", "http_host_split"]`; для `*.c.youtube.com` первым идёт `tls_split`, чтобы не получить RST на служебных узлах.
- UDP-контур `[voice]` (`enabled = true`): порты `19294-19344` и `49152-65535` (Discord voice/STUN и Roblox RakNet); `filter.quic = false` и `filter.ipv6 = false` по умолчанию (QUIC включается только opt-in секцией `[quic]`).
- **Историческое живое подтверждение (Windows, `docs/testing/live-evidence-2026-12-01.md`, commit `7f02527`, не v1.1.4):** через фильтр `discord.com`, `www.youtube.com` и `x.com` ответили HTTP 200 на `curl`; рабочая формула — `tls_fake_sni`, decoy `www.google.com`, `ttl = 8`, `seq_offset = 1000`, `split_offset = 1`.

**Метрики «было / стало»:**

- До / после (Windows, ER-Telecom / АО «ЭР-Телеком Холдинг» (AS56981), Томск, Россия, UTC+07:00, 2026-12-29): при остановленной службе `adpi-cli diagnose --suite --json` дал `ok=2, blocked=3` (`youtube.com`, `discord.com`, `x.com` — `sni_blocked`; TLS-проба 7129 / 7760 / 6994 мс), а `curl --noproxy '*' --connect-timeout 10 --max-time 20` завершился ошибкой `curl: (28) Connection timed out after 10017 / 10037 / 10012 ms` (HTTP 000; 10.018 / 10.038 / 10.013 с). После запуска службы (`pipeline=attached`, WinDivert загружен): `ok=5, blocked=0`, TLS-проба 288 / 302 / 367 мс; `curl` — `youtube.com` HTTP 301 за 0.643 с, `discord.com` HTTP 200 за 0.640 с, `x.com` HTTP 200 за 0.913 с.
- Скорость и задержка: прогон `diagnose --suite` ускорился с 26.4 с до 2.9 с, TLS/SNI-латентность упала с 7.0–7.8 с до 0.29–0.37 с, полный HTTP-ответ `curl` — с таймаута 10 с до 0.64–0.91 с; отдельный throughput-тест не выполнялся.
- Стратегия и итог: калибровка `adpi-cli calibrate` на этом провайдере не запускалась; по `adpi-cli status --json` после запуска активны штатные стратегии из `config/domains.toml`: `youtube.com` → `tls_multidisorder`, `discord.com` и `x.com` → `tls_fake_sni`; итог — все 5 проверенных сервисов `ok`, HTTP 301/200/200.

**Чего эти данные не доказывают:** браузерный baseline и A/B не снимались, HTTP-ответы получены через `curl`; `github.com` отвечает 200 и без обхода, поэтому доказательством преобразования не считается.

## Windows 10/11 x64

### Установка

1. Скачайте [AdaptiveDPI-Setup.exe](https://github.com/RomaFka28/AdaptiveDPI/releases/latest/download/AdaptiveDPI-Setup.exe) и сверьте SHA-256 с [checksums.txt](https://github.com/RomaFka28/AdaptiveDPI/releases/latest/download/checksums.txt).
2. Запустите установщик двойным щелчком и нажмите «Да» в запросе UAC.
3. Если SmartScreen остановит запуск (сборка не подписана), нажмите «Подробнее» → «Выполнить в любом случае».
4. Дождитесь сообщения об успешной установке — служба AdaptiveDPI будет установлена и запущена автоматически.

Служба использует `%ProgramFiles%\AdaptiveDPI` для программ и `%ProgramData%\AdaptiveDPI` для конфигов; журнал аудита — `%ProgramData%\AdaptiveDPI\logs\adaptivedpi.log`.

### Главное меню

Ярлык «AdaptiveDPI» на рабочем столе и в меню «Пуск» открывает главное меню:

| Пункт | Действие |
|-------|----------|
| `[1]` Включить службу | запуск службы |
| `[2]` Выключить службу | остановка службы |
| `[3]` Перезапустить службу | остановка и повторный запуск |
| `[4]` Обновить с GitHub | проверка и установка подписанного релиза с GitHub |
| `[5]` Переустановить (из встроенного) | переустановка из встроенного в установщик пакета, без сети |
| `[6]` Открыть папку настроек | каталог `%ProgramData%\AdaptiveDPI` в проводнике |
| `[7]` Удалить AdaptiveDPI | удаление программы и её настроек |
| `[8]` Диагностика сервисов | read-only проверка `example.com` и ключевых сервисов (`adpi-cli diagnose --suite`) |
| `[9]` Подобрать стратегии (калибровка) | однопроходная активная калибровка (`adpi-cli calibrate --ask-apply`) с запросом `[y/N]` |
| `[S]` Настройки | автозапуск с Windows, голосовой/игровой UDP-контур и применение `domains.user.toml` |
| `[0]` Закрыть | выход из меню |

### Запуск после перезагрузки

При первой установке служба запускается сразу в ручном режиме (`Demand`).
Чтобы Windows запускала её после перезагрузки, один раз откройте
`[S] Настройки` → `[1] Автозапуск с Windows` и включите отложенный запуск
(`DelayedAuto`). В CLI от имени администратора этому соответствует
`adpi-cli.exe autostart enable`. Проверить выбор можно командой
`adpi-cli.exe autostart status`, отключить — `adpi-cli.exe autostart disable`.

Переустановка сохраняет выбранный режим. Обычные команды запуска и остановки
действуют на текущий сеанс Windows. За перезапуск службы после аварии отвечают
отдельные параметры восстановления Windows.

### Обновление

Для перехода с v1.0.6 на v1.1.4 запустите новый `AdaptiveDPI-Setup.exe`: он обновит бинарники и сохранит существующие TOML. На v1.1.0 и новее можно использовать пункт `[4]` «Обновить с GitHub» (`adpi-cli update`). Из-за placeholder-подписи `release.json` в v1.1.4 встроенный updater может отклонить этот релиз — тогда установите `AdaptiveDPI-Setup.exe` вручную.

Профиль `tls_fake_autottl` включён в поставляемом `strategies.toml` v1.1.1+, поэтому при переустановке поверх существующих TOML этот профиль сам не появится. Состояние выпуска описано в [заметках к релизу](docs/release-notes.md#114-2026-12-26).

Обновлятор атомарно обновляет `domains.toml` и `strategies.toml` в `%ProgramData%\AdaptiveDPI` (с резервной копией в `.update-backup` и полным откатом при сбое), сохраняя пользовательский `service.toml` и приоритет `strategy_candidates[0]` для совпадающих allow-правил. Если вы вносили ручные правки в `domains.toml` или `strategies.toml`, сохраните их копию перед обновлением. При ошибке установки выполняется откат к предыдущей версии, понижение версии не выполняется. Установленную копию `adpi-setup.exe` обновлятор не заменяет — запустите новый `AdaptiveDPI-Setup.exe`.

### Удаление

- «Параметры» → «Приложения» → «AdaptiveDPI» → «Удалить»;
- ярлык «Удалить AdaptiveDPI» в меню «Пуск»;
- пункт `[7]` «Удалить AdaptiveDPI» в главном меню.

Удаление стирает настройки в `%ProgramData%\AdaptiveDPI` (`service.toml`, `domains.toml`, `strategies.toml`). Сохраните их копию заранее, если они могут понадобиться.

### Логи и диагностика

- `adpi-cli doctor --local --json` — пробы без службы; `adpi-cli doctor --json` — отчёт через службу (включая fail-open и активные стратегии).
- `adpi-cli diagnose --suite` (или `--json`) — read-only проверка `example.com`, `youtube.com`, `discord.com`, `roblox.com`, `x.com`.
- `adpi-cli log-tail 200` — хвост `adaptivedpi.log` через IPC.
- `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\collect-diag.ps1` (из корня репозитория) — собирает отчёт doctor, `status --json`, `doctor --local --json`, `diagnose --suite --json` и `log-tail 200 --json` в один файл `%TEMP%\AdaptiveDPI-diag-<UTC>.txt` (`-Json` — `.json`). Маскирует IPv4/IPv6 в `<IP-N>` (loopback, link-local, multicast и unspecified `0.0.0.0`/`::` остаются читаемыми), токены, пароли из URL (`https://<REDACTED>@host/...`) и прочие секреты в `<REDACTED>`, имена пользователей в `/Users/<user>`, `\Users\<user>` и `%USERPROFILE%` в `<user>`, сервер и шару UNC-путей (`\\server\share\path`) в `\\<host>\<share>`. Самопроверка маскирования — `-SelfTest`. Перед публикацией файл всё равно нужно просмотреть глазами; правила — в [CONTRIBUTING.md](CONTRIBUTING.md#отправка-дампов).

## Для опытных (Windows)

### Конфигурация

Настраиваемые файлы лежат в `%ProgramData%\AdaptiveDPI`:

- `service.toml` — фильтр трафика, очередь, лимиты, breaker, `[voice]`, `[dns_pin]`;
- `domains.toml` — правила доменов: точное имя, `*.suffix` и IPv4 CIDR;
- `domains.user.toml` — пользовательские правила доменов (сохраняются при обновлениях);
- `strategies.toml` — каталог стратегий обхода и их параметры.

Изменения политики применяются командой `adpi-cli config apply <dir>` (или через подменю `[S]` в `adpi-setup`). При остановленной службе `config apply` для `%ProgramData%\AdaptiveDPI` использует offline fallback. Если меняется фильтр WinDivert или длина очереди, служба попросит перезапуск (`capture.restart_required`).

### Ручная установка без установщика

Пакет должен лежать рядом с `adpi-service.exe`:

```text
adpi-service.exe
adpi-cli.exe
service.toml  domains.toml  strategies.toml
WinDivert.dll  WinDivert64.sys
verify-windivert-package.ps1
```

```powershell
# из каталога пакета, в консоли администратора
$env:ADPI_WINDIVERT_PACKAGE = 'C:\path\to\WinDivert-2.2.2-A.zip'
$env:ADPI_WINDIVERT_VERIFIER = 'C:\path\to\package\verify-windivert-package.ps1'
.\adpi-cli.exe install --json
.\adpi-cli.exe start --json
.\adpi-cli.exe status --json
.\adpi-cli.exe stop --json
.\adpi-cli.exe uninstall --json
```

`status` показывает `pipeline=attached`, `applied=true` и счётчики, включая `pipeline.injected` — число реально применённых преобразований.

### Сборка из исходников

Требования: Windows 10/11, Rust 1.89+ (MSRV; тулчейн также закреплён в `rust-toolchain.toml`), target `x86_64-pc-windows-gnu`.

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked --target x86_64-pc-windows-gnu -- -D warnings
cargo test --workspace --locked --target x86_64-pc-windows-gnu
cargo build --release --locked --target x86_64-pc-windows-gnu
```

WinDivert в репозиторий не входит. Нужен официальный ZIP 2.2.2: путь передаётся через `ADPI_WINDIVERT_PACKAGE`, SHA-256 проверяется по закреплённому якорю (`installer/windivert-trust.json`).

### Команды adpi-cli

Полный список выводит `adpi-cli --help`. Основные команды:

| Команда | Что делает |
|---------|------------|
| `status` | состояние службы и pipeline |
| `doctor` / `doctor --local` | отчёт о системе (с локальными пробами без службы — `--local`) |
| `config validate <dir>` | проверка конфигурации из каталога |
| `config apply <dir> [--expected-version <n>]` | проверка и применение конфигурации через службу (или offline fallback) |
| `config preview <dir>` | ожидаемая версия и необходимость перезапуска |
| `dns check <domain>` | сравнение системного резолвера с DoH |
| `diagnose <domain>` | read-only диагностика DPI: DNS vs DoH, TCP/443, TLS/SNI |
| `diagnose --suite [--json]` | пакетная read-only проверка `example.com`, `youtube.com`, `discord.com`, `roblox.com`, `x.com` + best-effort статус службы |
| `calibrate [--service youtube\|discord\|roblox\|x\|all] [--domain <host>] [--apply\|--ask-apply]` | активная калибровка через изолированный `SetTestOverride` (нужны Administrator и запущенная служба); `--apply` и `--ask-apply` обновляют `domains.toml`, сохраняя комментарии |
| `clash patch <input.yaml> -o <output.yaml> [--domains <domains.toml>]` | идемпотентно вставляет `DIRECT`-правила для доменов AdaptiveDPI в начало `rules:` |
| `domains list` / `domains list --selection [--offset N] [--limit N]` | список доменов; выборка с трафиком постранично (`limit 1..=64`) |
| `domains add <domain>` / `domains remove <domain>` | установленная служба отклоняет изменения (`config_store_authoritative`) — правьте TOML и применяйте `config apply` |
| `pause` / `resume` | приостановка и возобновление обработки |
| `auto-switch enable` / `auto-switch disable` | явное включение и выключение активного подбора стратегий |
| `log-tail [lines]` | хвост журнала службы (1..=10000 строк, по умолчанию 100) |
| `shutdown` | запрос выключения службы |
| `autostart status\|enable\|disable` | управление отложенным автозапуском (`Delayed Auto-Start` ↔ `Demand`, Administrator) |
| `install` / `start` / `stop` / `uninstall` | ручное управление установкой (см. выше) |
| `update` / `update --check` / `update --recover` | подписанное обновление с GitHub; `--check` — только проверка, `--recover` — восстановление прерванного обновления |
| `--json` / `--help` | один JSON-документ на запуск / справка |

Скрытая команда `probe <domain>` не входит в `--help` и возвращает ошибку `probe_unavailable`: живой per-domain проб в этой сборке не подключён; для диагностики используйте `diagnose`. Изменяющие команды требуют прав администратора.

## macOS (Apple Silicon, macOS 14.0+)

Нативное SwiftUI + Menu Bar приложение `AdaptiveDPI.app` на Rust-крейтах Tier 0 (`adpi-macos`) и Tier 1 (`adpi-macos-packet`). Без внешнего VPN и TLS MITM; политика `default direct`: неперечисленный трафик идёт напрямую.

### Матрица сервисов (по `DiagnosticsService.swift`)

| Сервис | TCP / Web | UDP |
|--------|-----------|-----|
| YouTube (`www.youtube.com`) | direct / passthrough | QUIC/UDP не модифицируется |
| Discord (`discord.com`) | Web/TLS direct | голосовой UDP не поддерживается |
| Roblox (`www.roblox.com`) | Web/API direct | игровой UDP не поддерживается |
| Roblox Studio (`create.roblox.com`) | Web/API direct | не проверялось |
| GitHub (`github.com`) | direct / passthrough | не требуется |

Это текущая матрица встроенной диагностики приложения. Экспериментальные live-прогоны Tier 0/Tier 1 (`--proxy-fake`, passive BPF `voice_fake`) записаны в [docs/macos/STATUS.md](docs/macos/STATUS.md) как журнал прототипа и не отражены в матрице диагностики.

### Режимы работы

- **«Самостоятельно»** — системный прокси в один клик (`127.0.0.1:10808` + Tier 1 `10810`) с обнаружением перехвата прокси другими приложениями.
- **«С Clash Verge»** — встроенный локальный авто-патчер `.yaml`, сохраняющий секреты.

### Установка (одной командой в Терминале)

```sh
curl -fsSL https://raw.githubusercontent.com/RomaFka28/AdaptiveDPI/main/macos/scripts/install.sh | sh
```

Скрипт проверяет `Darwin arm64`, скачивает последний релиз `AdaptiveDPI-macOS-arm64.zip` и `AdaptiveDPI-macOS-SHA256SUMS.txt`, сверяет SHA-256, обновляет `/Applications/AdaptiveDPI.app` с сохранением настроек в `~/Library/Application Support/AdaptiveDPI` и снимает карантин (`xattr -cr`). Для установки конкретной версии: `... | sh -s -- --version v1.1.4`.

### Первый запуск (неподписанная сборка)

Установщик уже снимает карантин; при ручной установке из ZIP выполните:

```sh
xattr -cr /Applications/AdaptiveDPI.app
```

Альтернатива: «Системные настройки» → «Конфиденциальность и безопасность» → «Открыть всё равно».

### Сборка из исходников

```sh
sh macos/check-offline.sh
sh macos/check-packet-offline.sh
sh macos/scripts/build-app.sh
```

### Логи и диагностика

В приложении есть экран «Диагностика» (read-only doctor) и журнал `RedactedLogEntry` в памяти приложения. Экспорта журнала в файл пока нет: для Issue приложите скриншот или копию экрана «Диагностика/Журнал» и вывод `sw_vers` и `uname -m`, а также версию сборки из футера (`vX.Y.Z (MMdd-HHmm)`).

### Удаление

```sh
sh macos/scripts/uninstall.sh --apply
```

Скрипт сохраняет пользовательские настройки; добавьте `--purge-config`, чтобы удалить и их. Если `/etc/hosts` защищён, скрипт подскажет выполнить `sudo /Applications/AdaptiveDPI.app/Contents/MacOS/adpi-macos-packet --clean-hosts`; та же очистка доступна кнопкой «Очистить /etc/hosts» в разделе «Правила» приложения.

### Известные ограничения

- `NETransparentProxyProvider`, `.systemextension`, подписанный `.dmg` и нотаризация требуют Apple Developer Program Team (`BLOCKED`); сборка не подписана.
- Встроенная диагностика не заявляет голосовой UDP Discord и игровой UDP Roblox; YouTube — direct/passthrough, QUIC/UDP не модифицируется.
- Физический запуск на macOS 14 Sonoma, сон/пробуждение Mac и смена Wi-Fi не тестировались.

## Как это работает

```mermaid
flowchart LR
  APP["Трафик приложения<br/>IPv4: TCP 80/443,<br/>UDP 19294-19344 и 49152-65535"] --> WD["WinDivert 2.2.2<br/>захват исходящих пакетов"]
  WD --> CLS{"Классификация"}
  CLS -->|"TCP 80/443"| HOST["SNI из TLS ClientHello<br/>или Host из HTTP"]
  CLS -->|"UDP [voice]"| VOICE["voice-контур: fake перед<br/>discovery/STUN/RakNet-хендшейком<br/>медиа и сам пакет не меняются"]
  HOST --> RULE{"Правило в domains.toml /<br/>domains.user.toml?"}
  RULE -->|"нет или exclude"| DIRECT["direct: вернуть пакет без изменений"]
  RULE -->|"allow"| SELECT["Селектор стратегий<br/>strategy_candidates[0]<br/>пассивный failover или auto_switch"]
  SELECT --> PLAN["План преобразования<br/>tls_fake_sni, tls_multidisorder,<br/>tls_split, http_host_split<br/>и составные профили strategies.toml"]
  PLAN --> INJECT["WinDivert reinject"]
  PLAN -->|"ошибка разбора или преобразования"| FAILOPEN["fail-open:<br/>исходный пакет напрямую"]
  FAILOPEN --> INJECT
  DIRECT --> INJECT
  VOICE --> INJECT

  CFG["service.toml · domains.toml<br/>domains.user.toml · strategies.toml"] --> APPLY["adpi-cli config apply"]
  APPLY --> IPC["Локальный IPC<br/>named pipe + ACL"]
  IPC --> SVC["Служба AdaptiveDPI<br/>SCM: demand start"]
  SVC --> WD
  SVC -->|"[dns_pin]"| DNS["DoH-сверка и verify сертификата"]
  DNS -->|"запись пинов"| HOSTS["hosts-файл Windows"]

  DIAG["doctor · diagnose --suite"] -->|"read-only"| SVC
  CAL["calibrate"] -->|"SetTestOverride:<br/>нужны администратор и служба"| SVC
```

Исходник схемы — [docs/assets/pipeline.mmd](docs/assets/pipeline.mmd), пример вывода CLI — [docs/assets/cli-demo.txt](docs/assets/cli-demo.txt); как рендерить и снимать скриншоты — [docs/assets/README.md](docs/assets/README.md).

1. Служба перехватывает через WinDivert исходящий IPv4-трафик: TCP 80/443 и UDP-контуры `[voice]` (`19294-19344`, `49152-65535`). IPv6 и QUIC по умолчанию выключены (`filter.ipv6 = false`, `filter.quic = false`; QUIC включается opt-in секцией `[quic]`).
2. Классификатор извлекает SNI из ClientHello или Host из HTTP и проверяет домен по правилам; неперечисленное и исключённое идёт `direct`.
3. Для allow-домена селектор выбирает стратегию из `strategies.toml` и строит план: поддельный ClientHello с decoy-SNI, разрезы настоящего ClientHello (split, multidisorder), при необходимости — сдвиг sequence. Пассивный failover включён по умолчанию, активный `auto_switch` — только при явном включении.
4. Пакеты возвращаются в стек. Подделки не попадают в TCP-поток: их sequence ниже текущего сегмента. Любая ошибка разбора или преобразования обрабатывается в режиме fail-open: исходный пакет уходит без изменений.
5. `[dns_pin]` при старте и раз в `refresh_seconds` сверяет системный DNS с DoH, пишет в `hosts` отличающийся ответ и проверяет сертификат запиненного имени, снимая нерабочий адрес.

## Архитектура

| Крейт | Назначение |
|-------|------------|
| `adpi-model` | доменные типы, flow и метаданные пакетов |
| `adpi-packet` | разбор IPv4/TCP/UDP, пересчёт контрольных сумм |
| `adpi-core` | порты, классификатор, flow table, selector и breaker, pipeline |
| `adpi-strategies` | чистые детерминированные преобразования и `TransformPlan` |
| `adpi-config` | версионированный TOML и атомарное применение |
| `adpi-win` | Windows-адаптер, WinDivert ABI, метрики, installer |
| `adpi-ipc` | локальный IPC, framing и ACL |
| `adpi-service` | жизненный цикл службы и entrypoint |
| `adpi-cli` | install/start/stop/uninstall, status, doctor, config apply, clash patch |
| `adpi-setup` | установщик: встроенный проверенный payload, главное меню, ярлыки, обновление с GitHub |
| `adpi-window` | dev-only: контролируемое live-окно проверки (preflight, staging, evidence); в поставку не входит |
| `adpi-macos` | macOS Tier 0: локальный прокси и интеграция с нативным приложением `AdaptiveDPI.app` |
| `adpi-macos-packet` | macOS Tier 1: пакетный контур (`--proxy-fake`), passive BPF `voice_fake`, DoH/hosts pin |

## Документация

- [Спецификация](docs/spec.md)
- [Принятые решения](docs/decisions.md) и [ADR по WinDivert](docs/adr/0001-windivert-binding.md)
- [Обзор безопасности](docs/security-review.md)
- [Чеклист релиза](docs/release-checklist.md)
- [Состояние проекта](docs/status.md) и [заметки к релизам](docs/release-notes.md)
- [Участие в разработке и отправка дампов](CONTRIBUTING.md)
- [Инструкция установщика](installer/README.setup.txt)
- [Состояние macOS-версии](docs/macos/STATUS.md)
- [Архитектура macOS-версии](docs/macos/ARCHITECTURE.md)
- [Визуалы и схемы](docs/assets/README.md)

## English

**AdaptiveDPI** is a DPI bypass tool for **Windows 10/11 x64** (Rust service + WinDivert 2.2.2) and **macOS 14+ on Apple Silicon** (native SwiftUI app + Rust Tier 0/1 engines), without a VPN, proxy servers, or TLS MITM. It is **not a VPN and provides no anonymity**.

- **Quick start (Windows):** verify [AdaptiveDPI-Setup.exe](https://github.com/RomaFka28/AdaptiveDPI/releases/latest/download/AdaptiveDPI-Setup.exe) against [checksums.txt](https://github.com/RomaFka28/AdaptiveDPI/releases/latest/download/checksums.txt), run as administrator, and pass the unsigned-build SmartScreen prompt ("More info" → "Run anyway").
- **Quick start (macOS, Apple Silicon):** use [macos/scripts/install.sh](macos/scripts/install.sh). The installer verifies `AdaptiveDPI-macOS-SHA256SUMS.txt` and clears quarantine; the app is unsigned and not notarized.
- **Why not manual `zapret`/`zapret2`:** one installer with a pinned WinDivert 2.2.2 package, shipped domain rules and UDP voice/game contours, `doctor`/`diagnose`/`calibrate`, fail-open forwarding, and signed OTA updates with rollback (see the v1.1.4 `release.json` signing caveat above).
- **Diagnostics:** `adpi-cli doctor --local --json`, `adpi-cli diagnose --suite --json`, `adpi-cli calibrate`, and `scripts/collect-diag.ps1` (masks IPv4/IPv6 as `<IP-N>` while keeping loopback, link-local, multicast and unspecified addresses readable; tokens and URL credentials as `<REDACTED>`; user names in paths as `<user>`; UNC server/share as `\\<host>\<share>`).
- **QUIC is opt-in:** `filter.quic = false` and `filter.ipv6 = false` by default; QUIC capture requires the opt-in `[quic]` section in `service.toml` and may require a service restart after `config apply`.
- **macOS scope (per `DiagnosticsService.swift`):** the built-in matrix reports YouTube direct/passthrough (QUIC/UDP not modified), Discord Web/TLS direct with voice UDP unsupported, Roblox Web/API direct with game UDP unsupported, and GitHub direct. `NETransparentProxyProvider`, `.systemextension`, `.dmg` and notarization are blocked without an Apple Developer Program Team.
- **Before/after metrics (Windows, ER-Telecom/AS56981, Tomsk, Russia, 2026-12-29):** with the service stopped, `diagnose --suite --json` reported `ok=2, blocked=3` (`youtube.com`, `discord.com`, `x.com` — `sni_blocked`, 7.0–7.8 s TLS) and `curl` timed out at 10 s (HTTP 000); with the service running, `ok=5, blocked=0` (0.29–0.37 s TLS) and `curl` returned HTTP 301/200/200 in 0.64–0.91 s using `tls_multidisorder` for `youtube.com` and `tls_fake_sni` for `discord.com`/`x.com`. Calibration was not run; no browser baseline or dedicated throughput test was performed.
- **License:** MIT ([LICENSE](LICENSE)). Bundled unmodified WinDivert 2.2.2 is LGPLv3 ([WinDivert-NOTICE.txt](installer/WinDivert-NOTICE.txt), [WinDivert-SOURCE-OFFER.txt](installer/WinDivert-SOURCE-OFFER.txt)).

## Лицензия

Проект распространяется по лицензии MIT. См. [LICENSE](LICENSE).

WinDivert распространяется по лицензии LGPL. Уведомления и предложение исходного кода WinDivert лежат в каталоге установки и в репозитории: [WinDivert-NOTICE.txt](installer/WinDivert-NOTICE.txt) и [WinDivert-SOURCE-OFFER.txt](installer/WinDivert-SOURCE-OFFER.txt).
