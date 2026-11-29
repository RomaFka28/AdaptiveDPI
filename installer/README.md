# Installer policy

Установщик устанавливает **только AdaptiveDPI**.

- Служба: AdaptiveDPI, demand start, без autostart.
- WinDivert: скачивается официальный подписанный пакет с сайта WinDivert; проверяются подпись и хэш.
- Драйвер не коммитится, не переподписывается и не обновляется auto-updater.
- Удаление AdaptiveDPI не удаляет WinDivert, zapret/winws и не меняет маршруты или DNS.
- До реализации установщик любые системные команды запрещены.

См. [release checklist](../docs/release-checklist.md).
