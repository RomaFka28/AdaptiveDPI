# Installer policy

Статус: **BLOCKED — установщик не реализован**. В каталоге нет ни кода, ни
бинарника, ни скрипта установки; этот файл фиксирует только требования к будущей
реализации.

## Область

Установщик устанавливает **только AdaptiveDPI**.

- Служба: AdaptiveDPI, demand start, без autostart.
- Собственные файлы: adpi-cli.exe, adpi-service.exe, service.toml, domains.toml,
  strategies.toml. Плоский install root, без config/ внутри.
- Удаление AdaptiveDPI не удаляет WinDivert, zapret/winws, чужие службы, не меняет
  маршруты и DNS. Event Log source AdaptiveDPI снимается только свой.
- До реализации установщика любые системные команды установки запрещены.

## WinDivert

- Драйвер не коммитится, не переподписывается проектом и не обновляется
  auto-updater.
- Будущий установщик скачивает официальный пакет только с официального сайта
  WinDivert и проверяет Authenticode publisher.
- Trust anchor обязан быть pinned: thumbprint publisher-сертификата и SHA-256
  официального пакета. Без этих значений установка BLOCKED.
- Для WinDivert обязательны LGPL notice и source offer в составе поставки.
  Сейчас они отсутствуют — gate BLOCKED.

## Blocked gates

1. Нет реализации установщика.
2. Нет pinned publisher thumbprint и SHA-256 пакета WinDivert.
3. Нет LGPL notice/source offer.
4. Нет проверки DACL install root и прав службы на реальной Windows.
5. Нет self-test/rollback на реальной установке.

См. [release checklist](../docs/release-checklist.md) и
[security review](../docs/security-review.md).
