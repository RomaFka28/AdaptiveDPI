# Аудит установщика на 78ddd32

[Публичный запуск №76](https://github.com/RomaFka28/AdaptiveDPI/actions/runs/50510966995)
на 48fda7e завершился успешно. В обеих ревизиях .github/workflows/ci.yml
собирает PayloadOnly и выполняет setup-smoke с --extract-only и --no-pause.
Он проверяет распаковку. Остальные jobs проверяют формат, MSRV, clippy,
тесты, сборку, зависимости и покрытие. Доказательств установки с двумя
загрузками одной Windows в этом запуске нет. Дефект установки не воспроизведён.

В .github/workflows/release.yml job release проверяет SHA архива WinDivert,
собирает пакет и вызывает gh release create/upload с contents: write.
Хеш входного архива не идентифицирует конечный Setup. До квалификации
лаборатории публикация остаётся отдельной от наблюдательных проверок.

## Границы проверки

README.md и installer/README.portable.md описывают Windows 10/11 x64,
основной target x86_64-pc-windows-gnu. Сборка MSVC best effort.
Данных о поддержке ARM64, Server и точном минимальном build здесь нет.
Нужен администратор машины. Setup запускает службу сразу, при удалении
возможна отложенная очистка. Две перезагрузки нужны для доказательства
сохранности и удаления.

| Исходник в crates | Что проверять |
|---|---|
| adpi-setup/src/{main,payload,install,status}.rs | UAC, проверка payload, staging, CLI install/start, ожидание pipeline до 30 с. При повторном запуске сохраняется регистрация SCM, добавляются отсутствующие TOML. Тест shipped_configs_never_overwrite_user_files покрывает копирование |
| adpi-setup/src/{uninstall,shortcuts}.rs | Удаление через CLI, собственный пакет, обе группы ярлыков, запись удаления, возможное удаление при загрузке |
| adpi-win/src/{installer,installer_windows/uninstall}.rs | План по записям владения и доверенным версиям WinDivert. При несовпадении идентичности сохранить файл и исследовать ошибку |
| adpi-cli/src/main.rs, adpi-win/src/doctor.rs, adpi-ipc/src/endpoint.rs | Уже существуют doctor, локальный режим, status и IPC владельца. Локальный ответ не доказывает связь со службой |
| adpi-service/src/update.rs, adpi-config/src/store.rs | Встроенное обновление и активная конфигурация. По README обновлятор может заменить domains и strategies, сохраняя service.toml. Проверка Setup не квалифицирует этот путь |
| adpi-win/src/{audit,service_manager_windows}.rs | Ротация журнала, режим запуска и состояние службы проверяются отдельно |

Локальный tools/test-diagnostics/VM-RU.md описывает VMOnly для отдельных
тестов (история): по решению владельца от 2026-12-22 VM не используются,
реальные проверки установщика выполняются только вживую на основной машине
в отдельном lifecycle-окне ([lifecycle-contract.md](lifecycle-contract.md),
без перезагрузки — [maintenance-window.md](../testing/maintenance-window.md)).
На момент аудита команды Get-VM, VBoxManage и vmrun в текущей сессии не
найдены. Готовый Setup в target не обнаружен. Локальные теги v1.1.3 и
v1.1.2 сами по себе не являются проверенными пакетами. Образы и пакеты не
загружались.
