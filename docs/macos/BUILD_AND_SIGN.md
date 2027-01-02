# Сборка и подпись

Из корня репозитория запустить `sh macos/test-integration.sh`. Нужны Xcode, Python 3.9+ и кеш Rust-зависимостей. Скрипт собирает статическую библиотеку, выполняет автономные тесты и запускает Release с `--check-policy` без открытия слушателей. Для каждого хеша архива используется свой каталог SwiftPM. Перед отдельной сборкой Xcode или SwiftPM обязательно выполнить `sh macos/check-offline.sh` для обновления macos/.build/rust/libadpi_macos.a. После изменения Rust использовать чистую сборку Swift, поскольку архив внешний.

Для полного цикла с локальным TCP запустить `sh macos/test-integration.sh --l1`. Единственный дополнительный параметр включает [автоматическую проверку L1](TEST_PLAN.md#автоматический-l1) после успешных автономных этапов.

Автоматическая проверка восстановления запускается через `sh macos/test-integration.sh --l1-recovery`. Включает сборку, автономные тесты и одно окно L1 с двумя последовательными обменами по 127.0.0.1. [Описание и критерии](TEST_PLAN.md#восстановление-в-l1).

Отдельные команды после подготовки архива. Системный xcode-select оставляем без изменений.

```sh
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
export CLANG_MODULE_CACHE_PATH="$PWD/target/mac-modules"
export SWIFTPM_MODULECACHE_OVERRIDE="$CLANG_MODULE_CACHE_PATH"
swift test --package-path macos --scratch-path target/mac-swift
(
  cd macos
  for mode in Debug Release; do
    xcodebuild -workspace AdaptiveMac.xcworkspace -scheme FlowLab \
      -destination 'platform=macOS,arch=arm64' -derivedDataPath ../target/mac-xcode \
      -disableAutomaticPackageResolution CODE_SIGNING_ALLOWED=NO \
      -configuration "$mode" build || exit 1
  done
)
```

FlowLab без аргументов выводит справку. Сетевой режим оговорён в [TEST_PLAN](TEST_PLAN.md).
Для Rust с доступными закреплёнными компонентами и зависимостями:

```sh
export CARGO_BUILD_TARGET=aarch64-apple-darwin
cargo fmt -p adpi-macos -- --check
cargo check --locked -p adpi-macos
cargo clippy --locked -p adpi-macos --all-targets -- -D warnings
cargo test --locked -p adpi-model -p adpi-core -p adpi-packet -p adpi-strategies -p adpi-config -p adpi-ipc -p adpi-macos
cargo run --locked -p adpi-macos -- diagnose github.com < config/domains.toml
```

Без Windows-зависимостей доступен `sh macos/check-offline.sh`. Он создаёт временный манифест под target для исходных файлов adpi-macos, использует локальный stable и доступные совместимые версии зависимостей без сети. Не проверяет закреплённый граф, workspace lints и тесты зависимых крейтов. Команды CLI status, doctor, profile и diagnose не читают состояние установленной NE.

## Будущая поставка вне App Store

1. Для автономного CLI и XCTest достаточно Xcode без платного членства. Проверить [тип аккаунта](https://developer.apple.com/help/account/basics/about-your-developer-account) и доступ к команде Apple Developer Program. Personal Team и произвольная локальная подпись недостаточны для поставки. Не передавать приватные ключи.
2. Выбрать отдельные bundle IDs host и provider одной команды. Для разработки — Apple Development и разрешённые development profiles. Для распространения — Developer ID Application, [Network Extensions entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.networking.networkextension) со значением app-proxy-provider-systemextension для соответствующих targets, com.apple.developer.system-extension.install только у host. Включить capability для Developer ID, перевыпустить профили. Сравнить entitlements каждого бинарника с собственным embedded.provisionprofile через codesign и security cms. Наличие ключа в plist не предоставляет право.
3. По [TN3134](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment) выбрать system extension. Встроить в Contents/Library/SystemExtensions, подписать изнутри наружу, hardened runtime, secure timestamp, без get-task-allow. Проверить codesign --verify --strict и подпись каждого компонента. Устанавливать host в /Applications. [Активация](https://developer.apple.com/documentation/systemextensions/installing-system-extensions-and-drivers) через OSSystemExtensionRequest только после разрешения, корректно обработать отказ, ожидание согласия и перезагрузки.
4. DMG, [нотариализация](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution) через notarytool, проверка журнала, stapler staple и validate, spctl и офлайн-проверка на чистой машине только после разрешения на выпуск и внешнюю отправку.
5. Обновление должно сверять подписанный манифест, хеш, Team ID, bundle ID, версии и совместимость IPC до замены. Staging рядом, журнал стадий, запрет downgrade, возврат к сохранённой проверенной версии при незавершённой транзакции. При удалении отключить и удалить только свой manager, деактивировать своё расширение, снять собственный SMAppService, если зарегистрирован, затем удалить приложение. Конфиги сохранить. Сейчас поставка и удаление не реализованы.

## Диагностика локальных файлов

После автономной сборки из корня проекта доступны команды

```sh
bin=target/mac-offline/aarch64-apple-darwin/debug/adpi-macos
"$bin" profile
"$bin" diagnose-files github.com "$PWD/macos.toml" "$PWD/config/domains.toml" "$PWD/domains.user.toml"
```

Первая команда печатает шаблон. Вторая предполагает собственный профиль и набор пользовательских правил по указанным абсолютным путям. Последний аргумент необязателен. Если он указан, ошибка чтения прерывает импорт. Каждый документ до 2 МиБ, UTF-8, обычный файл текущего пользователя, одна жёсткая ссылка, без симлинков в пути и без записи для группы и остальных. Файлы не изменяются.

Дополнительно доступны команды `capabilities`, `doctor --detailed`, `migrate BASE [USER]` и `verify-update CURRENT TEAM BUNDLE IPC SHA256 < manifest.json`.

## Локальная сборка неподписанного `.app` и безопасное удаление (Уровень 0)

```sh
sh macos/scripts/build-app.sh
open target/mac-app/AdaptiveDPI.app
# Локальный PAC URL: http://127.0.0.1:10809/adaptivedpi.pac

sh macos/scripts/uninstall.sh              # dry-run (по умолчанию)
sh macos/scripts/uninstall.sh --apply      # удалить только app и LaunchAgent, сохранить конфиг
```

`build-app.sh` собирает неподписанный `target/mac-app/AdaptiveDPI.app` без активации системного расширения. В GitHub Actions сборка и тесты (`swift test`) выполняются бесплатно в неподписанном режиме на раннере `macos-15` (без $99 Apple Developer Program; на Mac запуск выполняется после `xattr -dr com.apple.quarantine AdaptiveDPI.app`). Подписанный `.systemextension`, `.dmg` и нотариализация остаются заблокированы до настройки Apple Developer Team и provisioning profiles.

## Уровень 1 (`adpi-macos-packet`: `utun` + `IP_HDRINCL`)

```sh
sh macos/check-packet-offline.sh
target/mac-packet-offline/aarch64-apple-darwin/release/adpi-macos-packet --dry-run config/domains.toml

# Opt-in live-режим (меняет маршруты, требуется root):
sudo target/mac-packet-offline/aarch64-apple-darwin/release/adpi-macos-packet --run <domains.toml>
```

## XNU spike (`macos/spike/xnu_spike.c`)

```sh
sh macos/spike/run-spike.sh
sh macos/spike/run-spike.sh --sudo-window
```
