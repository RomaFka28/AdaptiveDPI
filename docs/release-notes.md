# Release notes — шаблон

Версия: 0.1.0 (текущая в Cargo.toml; файл остаётся шаблоном следующего релиза)
Дата: 2026-12-05
Commit/tag: 1f5162a (локальная main, PR #6); тег v0.1.0 на GitHub указывает на d6250c8 (`origin/main` до этого PR)

## Изменения
- Data-path v2 (M0–M9): uninstall выгружает принадлежащий продукту драйвер
  WinDivert; стратегии v2 (семантические позиции сплита, модификаторы фейка,
  fooling); ограниченный активный подбор с бюджетом и quarantine; суффиксные и
  IPv4 CIDR-правила; multidisorder/seqovl; композиция шагов fake → split;
  отсечение по числу пакетов (`max_data_packets`, по умолчанию 0) и
  MSS-сегментация фейка и реальных сегментов.
- M8: сегментированный исходящий ClientHello удерживается, собирается и
  переписывается; release по midsld, лимиты 8 KiB / 16 пакетов / 60 мс на поток,
  256 KiB глобально, fail-open флаш и счётчики held/released/flushed.
- M9: отдельный id `tls_multidisorder`. После живого прогона YouTube, X и Discord
  идут на disordered split, GitHub — на упорядоченном `tls_split`. Shipped-конфиг
  (27 правил) закреплён тестом: полные пары кандидатов, `action = allow`, без
  exclusions и дублей.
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
- CI (PR #6 и main, 2026-12-05): fmt, clippy -D warnings, MSRV 1.83, workspace
  tests, live-mode job, build gnu и msvc — зелёные.
- Локально: fmt/clippy/workspace tests зелёные при остановленной службе;
  `config validate` — valid; preflight live-пакета — хеши совпадают.
- Живой прогон: YouTube (страницы и видео, 2560p), x.com (лента), discord.com
  (вход и QR) открываются в браузере; GitHub не фильтруется.
- Manifest: release.json (unsigned placeholder, publication disabled)
- Signature gate: -RequireSigned fail-closed, криптографическая проверка подписи
  не реализована
- Mock/replay:
- Live baseline:
- WinDivert window:
- Update/rollback:

## Известные ограничения
- Отдельные свежие видео YouTube зависают на SABR-потоке; воспроизводится и без
  обхода, к пакетному обходу не относится.
- `curl` через Windows SChannel на x.com/discord.com отдаёт 000 даже при рабочем
  обходе — smoke по этим доменам оценивается браузером.
- QUIC-контур opt-in и на тестовом ISP не помогает.
- Релиз заблокирован: пакет unsigned (подпись — отдельная процедура `release-sign.ps1`), публикация отключена; pinned key задан, verifier подключён.

## Rollback
См. [rollback.md](rollback.md).
