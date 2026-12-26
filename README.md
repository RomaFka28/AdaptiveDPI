<div align="center">

<img src="docs/assets/logo.png" alt="AdaptiveDPI logo" width="128" height="128" />

# AdaptiveDPI

[![CI](https://github.com/RomaFka28/AdaptiveDPI/actions/workflows/ci.yml/badge.svg)](https://github.com/RomaFka28/AdaptiveDPI/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/RomaFka28/AdaptiveDPI)](https://github.com/RomaFka28/AdaptiveDPI/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/RomaFka28/AdaptiveDPI/total)](https://github.com/RomaFka28/AdaptiveDPI/releases)
[![License: MIT](https://img.shields.io/github/license/RomaFka28/AdaptiveDPI)](LICENSE)

[English ↓](#english-summary) · [macOS ↓](#macos-apple-silicon-macos-140)

DPI bypass for Windows & macOS (Apple Silicon) — alternative to zapret / GoodbyeDPI. Обход блокировок YouTube, Discord, X и Roblox на уровне пакетов через WinDivert (Windows) и нативное приложение (macOS), без VPN и прокси.

Нативное приложение для macOS (Apple Silicon, macOS 14.0+): см. раздел [macOS ↓](#macos-apple-silicon-macos-140).

</div>

> **Важно.** Доступность не гарантируется: обход рассчитан на конкретное поведение
> DPI и может перестать работать после его изменения. Используйте инструмент только
> там, где это законно и разрешено правилами провайдера или организации.

## English Summary

**AdaptiveDPI** is a Windows service written in Rust that intercepts outbound
traffic via WinDivert and bypasses SNI-based DPI filtering at the packet level —
without a VPN, proxy, or third-party servers.

- **Works out of the box:** preconfigured rules for **YouTube** (`yt3.ggpht.com`
  DNS pin + `tls_multidisorder` / `tls_split`), **Discord** (TLS + voice UDP
  `19294-19344`, `49152-65535`), **X (Twitter)**, **Roblox** (`tr.rbxcdn.com`
  DNS pin + RakNet UDP `49152-65535`), and **GitHub**.
- **One-click installer:** download
  [AdaptiveDPI-Setup.exe](https://github.com/RomaFka28/AdaptiveDPI/releases/latest/download/AdaptiveDPI-Setup.exe),
  run as Administrator, and manage the service from the desktop menu.
- **Diagnostics & calibration:** `adpi-cli diagnose <domain>` and
  `adpi-cli diagnose --suite` perform read-only DPI checks (system DNS vs DoH,
  TCP/443, and TLS/SNI probing across control and key services);
  `adpi-cli calibrate [--service youtube|discord|roblox|x|all] [--domain <host>] [--apply|--ask-apply]`
  probes orthogonal profiles (`tls_fake_badsum`, `tls_fake_md5`,
  `tls_split_wssize`, etc.) using isolated `TestOverride`, selects a winner
  only after confirmation on a second verification probe, and safely updates
  `domains.toml` (preserving comments, including multiline comments inside
  `strategy_candidates`) on `--apply` or interactive `--ask-apply`. Also
  available from the setup menu (`[8]` and single-pass `[9]`).
- **Upgrading to v1.1.4:** use the new `AdaptiveDPI-Setup.exe` from v1.0.6.
  From v1.1.0 onward, the built-in GitHub updater also supports the release
  configuration. Setup preserves existing TOML files.
- **Fail-open & signed updates:** any parse/transform error falls back to direct
  forwarding; GitHub updates verify an ECDSA P-256 signature against a pinned
  public key with automatic rollback on failure.
- **License:** MIT ([LICENSE](LICENSE)); bundled unmodified WinDivert 2.2.2 is
  under LGPLv3 ([WinDivert-NOTICE.txt](installer/WinDivert-NOTICE.txt),
  [WinDivert-SOURCE-OFFER.txt](installer/WinDivert-SOURCE-OFFER.txt)).

## Что работает из коробки

| Сервис | Домены и контуры | Применяемые механизмы |
|--------|------------------|-----------------------|
| **YouTube** | `youtube.com`, `*.googlevideo.com`, `i.ytimg.com`, `yt3.ggpht.com` | `yt3.ggpht.com` DNS pin + `tls_multidisorder` / `tls_split` |
| **Discord** | `discord.com`, `*.discord.gg`, `*.discordapp.com` | `tls_fake_sni`, голосовой UDP `19294-19344`, `49152-65535` |
| **X (Twitter)** | `x.com`, `t.co`, `pbs.twimg.com`, `*.twimg.com` | `tls_fake_sni` |
| **Roblox** | `roblox.com`, `*.roblox.com`, `*.rbxcdn.com`, `rbx.com`, `roblox-api.arkoselabs.com` | `tr.rbxcdn.com` DNS pin, `tls_fake_sni`, игровой UDP RakNet `49152-65535` |
| **GitHub** | `github.com`, `objects.githubusercontent.com` | `tls_split` |

## Что умеет

- Обход DPI по SNI для сайтов с фильтрацией по TLS ClientHello: в поставку входят
  стратегии для YouTube, Discord, X, Roblox и GitHub-подобных хостов (fake ClientHello,
  split и multidisorder).
- Голосовой и игровой UDP-контур включён по умолчанию: обход UDP-трафика перед
  Discord discovery/STUN и RakNet-хендшейками Roblox на портах `19294-19344` и
  `49152-65535`.
- Автоматический переход на запасную стратегию домена при отказе основной
  (пассивный failover включён по умолчанию). Активный подбор стратегий
  (`auto_switch`) — только при явном включении в конфиге.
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

## Сравнение с zapret / GoodbyeDPI / ByeDPI

| Критерий | AdaptiveDPI | zapret (`winws`) | GoodbyeDPI | ByeDPI |
|----------|-------------|------------------|------------|--------|
| **Движок / язык** | Rust + WinDivert 2.2.2 (служба Windows) | C + WinDivert | C + WinDivert | C (локальный SOCKS-прокси, без драйвера) |
| **Установка** | Один установщик `AdaptiveDPI-Setup.exe` со встроенным проверенным WinDivert | Архив с бинарниками и скриптами / ручной подбор флагов | Архив с бинарниками и cmd-скриптами | Бинарник/приложение с настройкой прокси в системе или клиенте |
| **Управление на Windows** | Служба Windows + консольное меню из ярлыка, `adpi-cli` (`diagnose`, `calibrate`, `status`, `config apply`) | CLI / bat-скрипты (установка службы скриптом) | CLI / cmd-скрипты (установка службы скриптом) | Процесс прокси или GUI-обёртки; нужна настройка прокси в приложениях |
| **Голосовой и игровой UDP** | Из коробки (`19294-19344`, `49152-65535`: Discord + Roblox RakNet) | Поддерживается при ручной настройке UDP-фильтров и стратегий | Фокус на TCP (HTTP/TLS); без отдельного игрового UDP-контура | Через прокси-сокеты (TCP / UDP-ассоциации SOCKS5, зависит от приложения) |
| **Автообновление** | Встроенное с GitHub (подпись ECDSA P-256 + автоматический откат) | Вручную | Вручную | Вручную |
| **Fail-open** | Встроен: при ошибке разбора или преобразования пакет уходит напрямую | Пакеты вне фильтра идут напрямую; поведение зависит от флагов | Пакеты вне фильтра идут напрямую | При сбое или остановке прокси-процесса трафик через прокси обрывается |

## Установка

1. Скачайте [AdaptiveDPI-Setup.exe](https://github.com/RomaFka28/AdaptiveDPI/releases/latest/download/AdaptiveDPI-Setup.exe)
   (или выберите релиз на [странице релизов](https://github.com/RomaFka28/AdaptiveDPI/releases/latest)).
2. Запустите его двойным щелчком и в запросе Windows на права администратора
   нажмите «Да».
3. Если SmartScreen остановит запуск (сборка не подписана), нажмите
   «Подробнее» → «Выполнить в любом случае».
4. Дождитесь сообщения об успешной установке — служба AdaptiveDPI будет
   установлена и запущена автоматически.

После установки ярлык «AdaptiveDPI» на рабочем столе (и в меню «Пуск») открывает
главное меню программы:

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
| `[9]` Подобрать стратегии (калибровка) | однопроходная активная калибровка (`adpi-cli calibrate --ask-apply`): один прогон, запрос `[y/N]` и применение тех же найденных результатов без повторного сканирования |
| `[S]` Настройки | подменю настроек: автозапуск с Windows, голосовой/игровой UDP-контур и применение `domains.user.toml` |
| `[0]` Закрыть | выход из меню |

## Обновление

Для перехода с v1.0.6 на v1.1.4 запустите новый `AdaptiveDPI-Setup.exe`.
Он обновит бинарники и сохранит существующие TOML. На v1.1.0 и новее
можно воспользоваться пунктом `[4]` «Обновить с GitHub» или установщиком.
Профиль `tls_fake_autottl` включён в поставляемом `strategies.toml` v1.1.1+,
поэтому при переустановке поверх существующих TOML этот профиль сам не появится.
Состояние выпуска описано в [заметках к релизу](docs/release-notes.md#113-2026-12-22).

Обновлятор атомарно обновляет `domains.toml` и `strategies.toml` в
`%ProgramData%\AdaptiveDPI` (с резервной копией в `.update-backup` и полным
откатом при сбое), сохраняя пользовательский `service.toml` и приоритет
выбранной стратегии (`strategy_candidates[0]`) для совпадающих allow-правил из
`active.toml` / `domains.toml` (если стратегия включена в релизе). Если вы
вносили иные ручные правки в `domains.toml` или `strategies.toml`, сохраните их
копию перед обновлением.
При ошибке установки выполняется откат к предыдущей версии, понижение версии не
выполняется. Учтите: установленную копию `adpi-setup.exe` обновлятор с GitHub
не заменяет — для её обновления запустите новый `AdaptiveDPI-Setup.exe`.

## Удаление

- «Параметры» → «Приложения» → «AdaptiveDPI» → «Удалить»;
- ярлык «Удалить AdaptiveDPI» в меню «Пуск»;
- пункт `[7]` «Удалить AdaptiveDPI» в главном меню.

Внимание: удаление стирает настройки в `%ProgramData%\AdaptiveDPI`
(`service.toml`, `domains.toml`, `strategies.toml`). Сохраните их копию заранее,
если они могут понадобиться.

## Для опытных

### Конфигурация

Настраиваемые файлы лежат в `%ProgramData%\AdaptiveDPI`:

- `service.toml` — фильтр трафика, очередь, лимиты, breaker;
- `domains.toml` — правила доменов: точное имя, `*.suffix` и IPv4 CIDR;
- `domains.user.toml` — пользовательские правила доменов (сохраняются при обновлениях);
- `strategies.toml` — каталог стратегий обхода и их параметры.

Изменения политики применяются командой `adpi-cli config apply` (или через подменю
`[S] Настройки` в `adpi-setup`). При остановленной службе `config apply` для
`%ProgramData%\AdaptiveDPI` использует offline fallback. Если меняется фильтр
WinDivert или длина очереди, служба попросит перезапуск
(`capture.restart_required`).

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

`status` показывает `pipeline=attached`, `applied=true` и счётчики, включая
`pipeline.injected` — число реально применённых преобразований.

### Сборка из исходников

Требования: Windows 10/11, Rust 1.89+ (MSRV; репозиторий дополнительно пинит
тулчейн в `rust-toolchain.toml`), target `x86_64-pc-windows-gnu`.

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked --target x86_64-pc-windows-gnu -- -D warnings
cargo test --workspace --locked --target x86_64-pc-windows-gnu
cargo build --release --locked --target x86_64-pc-windows-gnu
```

WinDivert в репозиторий не входит. Нужен официальный ZIP 2.2.2: путь передаётся
через `ADPI_WINDIVERT_PACKAGE`, SHA-256 проверяется по закреплённому якорю
(`installer/windivert-trust.json`).

### Команды adpi-cli

Полный список выводит `adpi-cli --help`. Основные команды:

| Команда | Что делает |
|---------|------------|
| `status` | состояние службы и pipeline |
| `doctor` / `doctor --local` | отчёт о системе (с локальными пробами без службы — `--local`) |
| `config validate <dir>` | проверка конфигурации из каталога |
| `config apply <dir>` | проверка и применение конфигурации через службу |
| `dns check <domain>` | сравнение системного резолвера с DoH |
| `diagnose <domain>` | read-only диагностика DPI: DNS vs DoH, TCP/443, TLS/SNI |
| `diagnose --suite` | read-only пакетная диагностика контрольного `example.com` и ключевых сервисов (`youtube.com`, `discord.com`, `roblox.com`, `x.com`) + best-effort статус службы |
| `calibrate [--service youtube\|discord\|roblox\|x\|all] [--domain <host>] [--apply\|--ask-apply]` | активная калибровка стратегий через изолированный `SetTestOverride` (требует Administrator и запущенной службы); победителем выбирается только стратегия, подтвердившаяся на повторной перепроверке; `--apply` и однопроходный интерактивный `--ask-apply` безопасно обновляют `domains.toml`, сохраняя многострочные комментарии внутри `strategy_candidates` |
| `domains list` | список доменов; `--selection [--offset N] [--limit N]` — экспорт выборки с трафиком постранично |
| `pause` / `resume` | приостановка и возобновление обработки |
| `auto-switch enable` / `auto-switch disable` | явное включение и выключение активного подбора стратегий |
| `probe <domain>` | `[experimental]` проба домена (недоступна в текущей сборке — `probe_unavailable`; для диагностики используйте `diagnose`) |
| `log-tail [lines]` | хвост журнала службы |
| `shutdown` | запрос выключения службы |
| `install` / `start` / `stop` / `uninstall` | управление установкой (ручной путь, см. выше) |
| `autostart status\|enable\|disable` | управление отложенным автозапуском службы (`Delayed Auto-Start` ↔ `Demand`, administrator) |
| `update` / `update --check` | подписанное обновление с GitHub; `--check` — только проверка без установки |
| `--json` | вывод одним JSON-документом (общий флаг) |
| `--help` | справка по командам |

Изменяющие команды требуют прав администратора. Команды `domains add` и
`domains remove` установленной службой не принимаются — правьте TOML-файлы и
применяйте их через `config apply`.

## macOS (Apple Silicon, macOS 14.0+)

Нативное SwiftUI + Menu Bar приложение (`AdaptiveDPI.app`) для Apple Silicon (macOS 14.0+), работающее на базе Rust-крейтов Tier 0 (`adpi-macos`) и Tier 1 (`adpi-macos-packet`). Без внешнего VPN, без TLS MITM, со строгой политикой `default direct` (неперечисленный трафик идёт напрямую).

### Проверенные сервисы

| Сервис | Детали |
|--------|--------|
| **Discord** | Чат + Voice/стрим через пассивный BPF `voice_fake` |
| **Roblox** | Нативное приложение, аватары и превью через обратимый DoH-пин в `/etc/hosts`, игровой UDP RakNet `49152-65535` |
| **YouTube** | `youtube.com` + `yt3.ggpht.com` |
| **X (Twitter)** | `x.com` |
| **Instagram / Meta и SoundCloud** | Включены по умолчанию |
| **Twitch и Reddit** | Пакеты в один клик |
| **GitHub** | Доступ из коробки |

### Режимы работы

- **«Самостоятельно»** — системный прокси в один клик (`127.0.0.1:10808` + Tier 1 `10810`) с живым обнаружением перехвата прокси другими приложениями.
- **«С Clash Verge»** — встроенный локальный авто-патчер `.yaml`, сохраняющий секреты.

### Быстрая установка (одной командой в Терминале)

```sh
curl -fsSL https://raw.githubusercontent.com/RomaFka28/AdaptiveDPI/main/macos/scripts/install.sh | sh
```

Скрипт скачивает последний релиз `AdaptiveDPI-macOS-arm64.zip`, проверяет `AdaptiveDPI-macOS-SHA256SUMS.txt`, обновляет `/Applications/AdaptiveDPI.app` с сохранением настроек в `~/Library/Application Support/AdaptiveDPI` и автоматически снимает карантин (`xattr -cr`).

### Сборка из исходников

```sh
sh macos/check-offline.sh
sh macos/check-packet-offline.sh
sh macos/scripts/build-app.sh
```

### Первый запуск (неподписанная сборка)

```sh
xattr -cr /Applications/AdaptiveDPI.app
```

Альтернатива: «Системные настройки» → «Конфиденциальность и безопасность» → «Открыть всё равно».

### Удаление

```sh
sh macos/scripts/uninstall.sh --apply
```

Для отката записей в `/etc/hosts` используйте флаг `--clean-hosts` или соответствующую кнопку в разделе «Правила».

### Известные ограничения

- `NETransparentProxyProvider`, `.systemextension`, подписанный `.dmg` и нотаризация требуют Apple Developer Program Team (`BLOCKED`).

## Как это работает

1. Служба перехватывает через WinDivert исходящий IPv4 TCP-трафик на портах
   80/443 (и UDP-контуры по настройкам, включая голосовой контур Discord).
2. Классификатор извлекает SNI из ClientHello (или Host из HTTP) и проверяет
   домен по правилам из `domains.toml`.
3. Для разрешённого домена стратегия строит план преобразования: поддельный
   ClientHello с decoy-SNI, разрезы настоящего ClientHello (split,
   multidisorder), при необходимости — сдвиг sequence (fooling).
4. Пакеты возвращаются в стек. Подделки никогда не попадают в TCP-поток:
   их sequence целиком ниже текущего сегмента, поэтому получатель отбрасывает
   их как старые дубли. Любая ошибка разбора или преобразования обрабатывается
   в режиме fail-open: исходный пакет уходит без изменений.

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
| `adpi-cli` | install/start/stop/uninstall, status, doctor, config apply |
| `adpi-setup` | установщик: встроенный проверенный payload, главное меню, ярлыки, обновление с GitHub |
| `adpi-window` | dev-only: контролируемое live-окно проверки (preflight, staging, evidence); в поставку не входит |
| `adpi-macos` | macOS Tier 0: локальный прокси и интеграция с нативным приложением `AdaptiveDPI.app` |
| `adpi-macos-packet` | macOS Tier 1: пакетный контур и BPF `voice_fake` / UDP для macOS |

## Документация

- [Спецификация](docs/spec.md)
- [Принятые решения](docs/decisions.md) и [ADR по WinDivert](docs/adr/0001-windivert-binding.md)
- [Обзор безопасности](docs/security-review.md)
- [Чеклист релиза](docs/release-checklist.md)
- [Состояние проекта](docs/status.md)
- [Инструкция установщика](installer/README.setup.txt)
- [Состояние macOS-версии](docs/macos/STATUS.md)
- [Архитектура macOS-версии](docs/macos/ARCHITECTURE.md)

## Лицензия

Проект распространяется по лицензии MIT. См. [LICENSE](LICENSE).

WinDivert распространяется по лицензии LGPL. Уведомления и предложение исходного
кода WinDivert лежат в каталоге установки и в репозитории:
[WinDivert-NOTICE.txt](installer/WinDivert-NOTICE.txt) и
[WinDivert-SOURCE-OFFER.txt](installer/WinDivert-SOURCE-OFFER.txt).