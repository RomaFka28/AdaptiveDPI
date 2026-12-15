# Безопасность

## Поддерживаемые версии

AdaptiveDPI находится на стадии релиза 1.0.4: поддерживается текущая версия 1.0.4. Installer и WinDivert trust anchor реализованы и проверены живьём; pinned release key и P-256 verifier подключены. Текущее состояние — docs/status.md.

## Сообщение об уязвимости

Не создавайте публичный issue для security-sensitive дефекта. Используйте приватный GitHub Security Advisory:

https://github.com/RomaFka28/AdaptiveDPI/security/advisories/new

В отчёте укажите версию/commit, Windows, затронутый компонент, влияние, шаги воспроизведения и предлагаемое смягчение. Не прикладывайте секреты, токены, cookies, payload, домены пользователя или полные дампы трафика.

Для нечувствительных дефектов используйте обычный Bug report.

## Драйверные тесты

WinDivert и реальные packet-тесты разрешены только в изолированной VM со снапшотом или в отдельно согласованном окне с rollback. Hosted CI не загружает драйвер. Изменения routes, DNS, firewall, Secure Boot или test-signing требуют отдельного согласования.

## Приватность

- Исходящая телеметрия отключена.
- Логи redacted по умолчанию; домены, flow и payload не сохраняются без явного opt-in.
- Named pipe использует локальный ACL и не открывает TCP-листенер.
- Мутации состояния службы требуют Administrator; CLI не повышает права самостоятельно.

## Release status

Текущий релиз — 1.0.4. Pinned release key задан, криптографический P-256 verifier и production update dispatch подключены; обновления с GitHub подписываются и проверяются перед установкой. Установщик `AdaptiveDPI-Setup.exe` не подписан.
