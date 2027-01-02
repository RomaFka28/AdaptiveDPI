# ADR 0002: выбор GUI-фреймворка для `adpi-gui`

- **Статус:** принято
- **Дата:** 2026-12-29
- **Задача:** T4.1 (Phase 4, Wave 6 — нативный Rust Desktop GUI поверх `adpi-ipc`)
- **Связанные документы:** `docs/adr/0001-windivert-binding.md`, `.github/workflows/ci.yml`, `rust-toolchain.toml`

- **Обновление 2027-01-02 (`v1.2.2`):** абстракция `src/tray.rs` и системный трей Windows намеренно удалены по принципу «включил и забыл» (GUI запускается по ярлыку и закрывается сразу без удержания в трее; служба продолжает работать в фоне).

## Контекст

Для AdaptiveDPI нужен лёгкий нативный Desktop GUI (`crates/adpi-gui`), который:

- работает поверх существующего локального протокола `adpi-ipc` и безопасных вызовов `adpi-cli` (без Electron, без admin UI/UAC, без прямых вызовов WinDivert, реестра или SCM);
- собирается основным таргетом проекта **`x86_64-pc-windows-gnu`** с MinGW (без обязательной зависимости от MSVC Build Tools);
- соблюдает **MSRV 1.89** (`rust-version = "1.89"` в корневом `Cargo.toml`, `cargo +1.89.0 check --workspace --locked` в `.github/workflows/ci.yml`; рабочий тулчейн в `rust-toolchain.toml` — `1.100.1`);
- проходит workspace-линты, включая `unsafe_code = "deny"`, `missing_docs = "warn"` и `rust_2018_idioms = "warn"`;
- позволяет тестировать всю бизнес-логику, маппинг IPC, Verdict Board, Ladder и редакцию секретов **headless** без окна и GPU.

До начала реализации требовалось сравнить **`gpui` (Zed)** и **`egui`/`eframe`**.

## Сравнение вариантов

### 1. `gpui` (Zed)

- **Таргет и тулчейн:** `gpui` на Windows официально ориентирован на `x86_64-pc-windows-msvc` с Visual Studio C++ Build Tools и Windows SDK (DirectWrite, DirectComposition, DirectX/HLSL).
- **GNU-совместимость и CI:** сборка под `x86_64-pc-windows-gnu` и лёгкий CI с MinGW не являются штатным сценарием для `gpui` и ведут к тяжёлым платформенным зависимостям и проблемам линковки.
- **MSRV 1.89:** быстрый темп обновлений стека Zed/gpui регулярно требует более свежих версий Rust, чем закреплённый MSRV `1.89`.
- **Вывод:** **не подходит** для AdaptiveDPI в качестве основного GUI-фреймворка.

### 2. `egui` / `eframe`

- **Таргет и тулчейн:** `eframe` с отключёнными лишними фичами и бэкендом `glow` (`default-features = false, features = ["default_fonts", "glow"]`) собирается под **`x86_64-pc-windows-gnu`** без MSVC Build Tools и без Electron.
- **MSRV 1.89:** ветка `eframe = "0.31"` (вместе с `egui 0.31`, `winit 0.30`, `glow 0.16`, `glutin 0.32`) совместима с **MSRV 1.89**; проверяется в CI через `cargo +1.89.0 check --workspace --locked` и контролем `Cargo.lock`.
- **Изоляция и безопасность:** GUI-код остаётся полностью в safe Rust (`unsafe_code = "deny"`), без прямого доступа к WinDivert/SCM/реестру.
- **Тестируемость:** immediate-mode архитектура позволяет держать `model`, `state`, `ipc_client`, `redact` и `tray` в чистом headless-слое без создания окна или GPU-контекста.
- **Вывод:** **выбран**.

## Решение

1. В качестве GUI-фреймворка для `crates/adpi-gui` принять **`egui`/`eframe` версии `0.31`** с конфигурацией:
   ```toml
   eframe = { version = "0.31", default-features = false, features = ["default_fonts", "glow"] }
   ```
2. Запретить Electron, WebView/admin UI, постоянную работу GUI с правами администратора и прямые вызовы WinDivert/SCM/реестра из `adpi-gui`. Вся коммуникация идёт через `adpi-ipc` и фиксированный набор безопасных команд `adpi-cli` (без shell-интерполяции).

   *Уточнение:* сам интерфейс `adpi-gui` по-прежнему работает без прав администратора и без `unsafe`, а 7 фиксированных привилегированных команд `adpi-cli` (`start`, `stop`, `pause`, `resume`, `autostart enable`, `autostart disable`, `update`) выполняются по явному действию пользователя через headless-режим `--elevated-action` с `CREATE_NO_WINDOW` (без показа консольных окон и без запуска GUI-окна от имени администратора).
3. Разделить крейт на:
   - чистый headless-слой (`model.rs`, `ipc_client.rs`, `state.rs`, `redact.rs`, `tray.rs`), покрытый unit-тестами;
   - тонкий UI-слой (`views.rs`, `app.rs`, `main.rs`) поверх `eframe::App`.
4. **System tray:** в T4.1 введена чистая абстракция `TrayController` / `TrayState` / `TrayMenuAction` (`src/tray.rs`) с реализацией `NoopTrayController` без `unsafe`. Сторонние tray-крейты (часто тянущие тяжёлые Win32/unsafe-зависимости и риски для GNU/MSRV) намеренно не добавлялись в `Cargo.lock` на этом шаге; нативная интеграция иконки в области уведомлений может быть добавлена отдельным решением поверх `TrayController`.

## Последствия

**Плюсы:**
- полная совместимость с `x86_64-pc-windows-gnu` и лёгким MinGW CI;
- соблюдение MSRV `1.89` (подтверждается `cargo +1.89.0 check --workspace --locked`);
- `unsafe_code = "deny"` и нулевой доступ к драйверу/SCM/реестру из GUI;
- быстрые headless unit-тесты без окна и GPU.

**Минусы и ограничения:**
- рендеринг через `glow` требует OpenGL-контекста при живом запуске (headless-тесты покрывают логику, но не проверяют живую отрисовку окна/GPU);
- нативный system tray пока представлен абстракцией `TrayController` + `NoopTrayController` и требует отдельной проверки/интеграции для живой иконки в Windows Shell.

## Ссылки

- `gpui` (Zed): <https://github.com/zed-industries/zed/tree/main/crates/gpui>
- `egui` / `eframe`: <https://github.com/emilk/egui>
- ADR 0001 (WinDivert binding): `docs/adr/0001-windivert-binding.md`
