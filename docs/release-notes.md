# Release notes — шаблон

Версия: <!-- vX.Y.Z -->
Дата: <!-- YYYY-MM-DD -->
Commit/tag: <!-- SHA / vX.Y.Z -->

## Изменения
- Data-path v2 (M0–M7): uninstall выгружает принадлежащий продукту драйвер
  WinDivert; стратегии v2 (семантические позиции сплита, модификаторы фейка,
  fooling); ограниченный активный подбор с бюджетом и quarantine; суффиксные и
  IPv4 CIDR-правила; multidisorder/seqovl; композиция шагов fake → split;
  отсечение по числу пакетов (`max_data_packets`, по умолчанию 0) и
  MSS-сегментация фейка и реальных сегментов.
- Opt-in QUIC (UDP/443): разбор Initial, fake Initial для разрешённого SNI,
  отдельные метрики `pipeline.udp.*`; оригинальная датаграмма не переписывается на месте, с `fragment_bytes` вместо неё уходят два IPv4-фрагмента.
  Включение и выключение требуют перезапуска службы (warning
  `capture.restart_required`).
- Дефолтная секция `[quic]` не пишется в active snapshot, поэтому откат на
  сборку без QUIC остаётся возможным.

## Совместимость схемы v1 (alpha)
- Схема v1 в этой alpha-ветке принимает только реализованные профили
  `tls_split`, `tls_multidisorder` (те же позиции, но сегменты отправляются в
  обратном порядке), `tls_fake_sni` и `http_host_split`.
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
