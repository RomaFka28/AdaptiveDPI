# Последовательность допуска

| Фаза | Условие перехода |
|---|---|
| 0 · исследование | См. ADR и матрицу. Подтвердить Team и реальные profiles до NE. |
| 1 · стенд | Оба echo через relay пройдены, включая подтверждение записи и EOF. В новом окне сравнить echo напрямую и через FlowLab, проверить отказ, half-close, затем независимо проверить подписанный NE с одним тестовым назначением. |
| 2 · интеграция | Выполнена автономная часть | Rust core расширен (`metrics`, `profile` capabilities, `files` migration/atomic write, `serde_json` CLI, C ABI v1); Swift выделен в `AdaptiveCore` (`NetworkMonitor`, `XPCContract`, `SystemExtensionLifecycle`, `TransparentFlowGate`, закалённый `LocalProxyServer`, `DiagnosticsService`). Предстоит проверить смену интерфейса и восстановление на живом провайдере, длительную нагрузку и реальные метрики NE. |
| 3 · совместимость | NOT TESTED | Заполнить матрицу TEST_PLAN для каждой пары сервис/протокол (YouTube, Discord Voice, Roblox UDP, Studio, GitHub) и проверить восстановление и совместимость с Happ/VPN. |
| 4 · адаптация | Выполнена автономная часть | Подключены `adpi_core::breaker`/`SwitchBudget`, нейтральные исходы не открывают breaker, реализованы `CalibrationSession` и `CalibrationRunner` (только по команде, лимит 3 пробы / 5 с / 256 КиБ, независимое подтверждение обязательно). Реальные пробы отложены до тестового окна. |
| 5 · SwiftUI | Выполнена базовая сборка | Собрано нативное `AdaptiveDPIApp` (`MenuBarExtra`, переключатель, честные карточки сервисов, doctor, исключения, редактированный журнал, импорт/экспорт TOML, Reduce Transparency, VoiceOver). Требуется интерактивная визуальная проверка (обе темы, VoiceOver). |
| 6 · выпуск | BLOCKED (подпись) | Реализованы `update.rs` (anti-downgrade, SHA-256, `signature_present`, rollback journal), `macos/scripts/build-app.sh` (неподписанный `target/mac-app/AdaptiveDPI.app`) и `macos/scripts/uninstall.sh` (dry-run по умолчанию, сохранение конфига). Для подписанного `.app`, `.systemextension`, `.dmg`, notarization и криптоподписи обновлений нужен Apple Developer Team. |
