# Installer policy

Статус: **BLOCKED — установщик не реализован**. В каталоге есть только
документация. Скрипт `scripts/package-portable.ps1` собирает локальный
unsigned development ZIP, но не устанавливает службу и не меняет состояние
системы; этот файл фиксирует требования к будущему установщику.

## Область

Установщик устанавливает **только AdaptiveDPI**.

- Служба: AdaptiveDPI, demand start, без autostart.
- Собственные файлы: adpi-cli.exe, adpi-service.exe, service.toml, domains.toml,
  strategies.toml. Плоский install root, без config/ внутри.
- Удаление AdaptiveDPI не удаляет WinDivert, zapret/winws, чужие службы, не меняет
  маршруты и DNS. Event Log source AdaptiveDPI снимается только свой.
- До реализации установщика любые системные команды установки запрещены.

## Portable development package

`scripts/package-portable.ps1` создаёт локальный каталог `dist/portable` с
папкой `AdaptiveDPI` и ZIP, но **не является установщиком**: он не вызывает SCM,
не загружает WinDivert и не меняет сеть. Пакет не подписан и не должен
публиковаться. Состав, команды управления, ограничение packet pipeline и
порядок отката описаны в [README.portable.md](README.portable.md) и
[docs/testing/control-plane.md](../docs/testing/control-plane.md).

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
