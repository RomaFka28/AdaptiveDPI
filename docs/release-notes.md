# Release notes — шаблон

Версия: <!-- vX.Y.Z -->
Дата: <!-- YYYY-MM-DD -->
Commit/tag: <!-- SHA / vX.Y.Z -->

## Изменения
-

## Совместимость схемы v1 (alpha)
- Схема v1 в этой alpha-ветке принимает только реализованные профили
  `tls_split`, `tls_fake_sni` и `http_host_split`.
- Конфигурация предыдущего alpha-снимка, где были `tls_disorder` и `repeat`,
  отклоняется до активации. Валидатор возвращает явную диагностику с причиной
  и подсказкой, а не молча удаляет поля.
- Автоматической миграции нет: удаление объявленной стратегии и её
  `strategy_candidates` изменило бы намерение пользователя. Для `repeat`
  послабление тоже не делается, чтобы не переписывать пользовательский файл во
  время проверки.
- Поведение трафика не менялось: `tls_disorder` и `repeat` никогда не имели
  runtime-реализации, поэтому и раньше не влияли на пакеты.
- Как исправить: удалить `tls_disorder` из `strategies.toml` и из
  `strategy_candidates` в `domains.toml`, удалить `repeat` из параметров
  стратегий. После этого конфигурация снова проходит `config validate`.

## Проверки
- CI:
- Manifest: release.json (unsigned placeholder, publication disabled)
- Signature gate: -RequireSigned fail-closed, криптографическая проверка подписи
  не реализована
- Mock/replay:
- Live baseline:
- WinDivert window:
- Update/rollback:

## Известные ограничения
-

## Rollback
См. [rollback.md](rollback.md).
