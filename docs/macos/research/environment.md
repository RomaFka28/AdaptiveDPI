# Аудит окружения — macOS 27 / Apple Silicon

Дата: 2026-12-23. Все проверки ниже — read-only; системные настройки, сеть,
расширения и `xcode-select` не изменялись.

## Машина и ОС

| Параметр | Значение | Команда |
|---|---|---|
| Модель | MacBook Pro (Mac17,2), Apple M5 | `system_profiler SPHardwareDataType` |
| Память | 24 GB | `sysctl -n hw.memsize` |
| ОС | macOS 27.3 (build 26C62) | `sw_vers` |
| Ядро | Darwin 27.3.0 arm64 (T8142) | `uname -a` |
| Свободно на диске | ~721 GiB | `df -h ~` |

## Инструменты

| Инструмент | Состояние | Примечание |
|---|---|---|
| Xcode | **27.3 (27C47)**, `/Applications/Xcode.app` | активный `xcode-select` указывает на CommandLineTools; `xcodebuild` без `DEVELOPER_DIR` падает. Использовать `DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer`, не меняя системную настройку |
| SDK | `MacOSX27.3.sdk` (`xcrun --show-sdk-version` = 27.3) | NetworkExtension, Network, SystemExtensions headers на месте |
| Swift | Apple Swift 6.4.2 (swiftlang-6.4.2.1.9, clang-2100.4.1.1) | host target `arm64-apple-macosx27.3.0` |
| Clang | Apple clang 21.0.0 | |
| Rust | в системе отсутствовал (`cargo`/`rustc`/`rustup` не найдены) | локальный toolchain установлен в временный каталог сессии, см. ниже |
| git | 2.54.0 (Apple Git-157) | |
| gh | `/opt/homebrew/bin/gh`, авторизован как `RomaFka28` | scopes: gist, read:org, repo, workflow |
| Homebrew | `/opt/homebrew/bin/brew` | rust/rustup в `/opt/homebrew/bin` не найдены |

`rust-toolchain.toml` репозитория требует канал `1.100.1`, компоненты
`rustfmt`, `clippy` и target `x86_64-pc-windows-gnu`; `.cargo/config.toml`
задаёт `[build] target = "x86_64-pc-windows-gnu"`. На macOS это означает, что
чистые крейты надо собирать с явным `--target aarch64-apple-darwin`, не меняя
Windows-конфигурацию по умолчанию.

## Подпись, команда, профили (главный блокер Network Extension)

| Проверка | Результат |
|---|---|
| `security find-identity -v -p codesigning` | только самоподписанный сертификат `Rukey Local Signing` (2ACAAB2F22A221DFA08B48E303755719AD1E446D) |
| Apple Development / Developer ID / Mac App Store сертификаты | **отсутствуют** |
| Provisioning profiles (`~/Library/MobileDevice/Provisioning Profiles`, Xcode UserData) | **отсутствуют** |
| Аккаунты/команды в Xcode (`com.apple.dt.Xcode`) | **не настроены** (список Apple ID пуст) |
| Доступ к Apple Developer Program | не подтверждён; платное членство самостоятельно не оформляется |

Вывод: собрать и запустить неподписанный/adhoc-прототип и юнит-тесты можно.
Подписать appex с entitlement `com.apple.developer.networking.networkextension`
и provisioning profile, активировать системное расширение и проверить реальный
перехват — **BLOCKED** до появления Apple Development Team / профиля
(см. BUILD_AND_SIGN.md и research/apple-network-extension.md).

## Сеть и установленные расширения (baseline, не менять)

| Проверка | Значение |
|---|---|
| Default route | `en0`, gateway `172.20.10.1` (UP) |
| DNS | `172.20.10.1` |
| Системные прокси | HTTP/HTTPS/SOCKS/PAC выключены (`scutil --proxy`) |
| Интерфейсы | `lo0 gif0 stf0 anpi0 anpi3 anpi1 en4 en5 en6 en1 en2 en3 bridge0 ap1 en0 awdl0 llw0 utun0..utun9 utun225 nan0` |
| `/etc/hosts` | маркеров AdaptiveDPI нет (0) |
| `systemextensionsctl list` | Tailscale Network Extension (W5364U7YZB, `io.tailscale.ipn.macsys.network-extension`, activated enabled); SFM Extension (P8XK3KHB48, `io.nekohasekai.sfamt.system`, waiting for user) |
| Установленные чужие NE | да, Tailscale активен; взаимодействие с ним и Happ/TUN — только в согласованном тестовом окне |

Любые будущие live-тесты требуют отдельного разрешения владельца на конкретное
окно и rollback-плана; до этого никаких изменений сети, DNS, `hosts` или
активации расширений не выполняется.

## Исходный репозиторий

| Параметр | Значение |
|---|---|
| Рабочий каталог | `<workspace>` (на старте был пуст) |
| Клонировано | `https://github.com/RomaFka28/AdaptiveDPI.git` |
| `main` HEAD | `3d152755253c056cb1af92ece3e406fc72644816` (2026-12-22, «ci(release): add best-effort Defender exclusions and shared rust-cache key (#23)») |
| Ветка работы | `macos/native` (от `main`, ничего не запушено) |
| Незакоммиченные изменения пользователя | не обнаружены (свежий клон; исходный Windows-проект не трогается) |
| Непопадавшие в публичную версию локальные файлы | в рабочем каталоге и рядом не найдены; аудит идёт по публичному `main` HEAD |

## Ограничения работы

- Сеть меняется только в согласованном окне; активация расширения — отдельное
  явное разрешение.
- SIP, Gatekeeper, hardened runtime, проверка сертификатов, MDM не отключаются;
  корневые сертификаты не устанавливаются; TLS не расшифровывается.
- Внешние VPN/прокси/облачные API и телеметрия не используются.
- Результаты проверок и evidence фиксируются в `docs/macos/STATUS.md` и
  журнале; Windows-тесты не помечаются PASS без запуска на Windows.
