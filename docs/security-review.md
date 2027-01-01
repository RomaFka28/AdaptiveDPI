> **Актуальный релиз — v1.2.2 (2027-01-02), см. [docs/status.md](status.md).** Ниже сохранены исторические срезы аудитов.
>
> **Кандидат v1.1.1.** Включены исправления публикации policy, изоляции
> состояния QUIC, обработки конфликтующих CRYPTO-данных и блокировки ротации
> журнала. Статус выпуска ведётся в [docs/status.md](status.md).
>
> **Обновление 2026-12-14 (Audit Remediation T1–T12).** Закрыты критические и
> high-замечания аудита: `adpi-setup` убран из `%TEMP%` в защищённый ACL-staging
> (`SYSTEM`/`Administrators`), удалены PowerShell-инъекции и неквалифицированный
> `PATH`; `hosts_pin` переведён на `LOAD_LIBRARY_SEARCH_SYSTEM32` + `OnceLock`;
> ACL-парсеры используют единый bounds-checked `ACE_HEADER`-helper; `doctor.rs`
> использует `read_unaligned`; WinHTTP `Drop` проверяет `!is_null()`; IPC-сервер
> проверяет `RevertToSelf()` через RAII-гард с `abort()`, исключает
> `S-1-5-19`/`S-1-5-20` из `TRUSTED_PIPE_OBJECT_OWNER_SIDS`, ограничивает
> одновременные подключения и заменяет polling на `CreateEventW`; `config apply`
> и `schema::read_document` блокируют UNC, symlinks и reparse-points с лимитом
> 2 МиБ; `SetSecurityInfo` заменил `SetFileSecurityW`; `UpdateLock` и
> `DirectoryLock` используют OS-level `share_mode(0)`.
>
> **Исторический аудит (2026-11-29).** Документ не поддерживается; текущее состояние — `docs/status.md`.

# Security review — AdaptiveDPI

Дата: 2026-11-29
Статус: **PARTIAL / BLOCKED — это не release approval**.

> **Обновление 2026-12-01.** Аудит ниже относится к коду 4f02e18.
> Согласованное live-окно live-20261201200724 выполнено на кандидате 3c74a12:
> install, start, status attached, синтетический probe окна (gstatic, вне
> allowlist), stop, uninstall. Отдельно, ручной переустановкой пакета на
> 7f02527, проверен обход: HTTP 200 для discord.com, www.youtube.com и x.com
> (curl через фильтр; браузерный baseline не снимался). Пакет текущего коммита
> orchestrator-ом не прогонялся. Evidence — машинно-локально, вне репозитория.
> Закрыты только строки, которые это обновление называет закрытыми; остальное
> (soak, аварийный stop/kill, cross-user ACL, browser A/B, release key,
> публикация) открыто. Release gate остаётся BLOCKED.
>
> **Обновление 2026-12-05.** Код M0–M9 влит в main (PR #6, 1f5162a). Живой
> прогон: YouTube (страницы и видео, 2560p), x.com (лента), discord.com (вход и
> QR) открываются в браузере; service повторно установлен/удалён несколько раз.
> Открытыми остаются soak, аварийный stop/kill, cross-user ACL, формальный
> control-site A/B, release key и публикация. Текущее состояние — docs/status.md.

Scope: pure core, packet/flow/classifier, strategies, adaptive selector, fail-open pipeline, replay/mock soak, IPC protocol v2, Windows SCM/named-pipe/ACL code, CLI, doctor/privacy/audit, updater и release-gate scripts.
Метод: независимые task reviews, scoped re-reviews, статический анализ диффов, Rust/PowerShell tests и GNU build evidence. На момент аудита (4f02e18) реальные WinDivert, установленная служба, cross-user ACL и браузерный baseline не проверялись; live-окно выполнено позже, см. обновление выше.

> Итоговая интеграция: `integration/final-audit`. Reviewed code — `4f02e18` после закрытия Minor M1 (лишние ACE в pipe/owner file). Whole-branch review: **Approved**, Critical/Important нет. Объединённое evidence: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --all-targets --locked` (907 passed, 0 failed, 3 ignored live-gates), `cargo build --workspace --all-targets --locked --target x86_64-pc-windows-gnu`, offline `cargo metadata`, release-script self-tests (23 shape checks, 14 provenance, 7 blocked-notice, 13 rollback) и `git diff --check`. Этот docs-коммит добавляет GitHub housekeeping и не меняет runtime-код.

## Реализовано и проверено

| Область | Статус | Evidence |
|---|---|---|
| Packet parser / checksum / flow table | implemented + tests | arbitrary-byte, property, wrap-around, malformed/truncated cases |
| Classifier / resolver precedence | implemented + tests | SNI/Host priority, first-data-segment resolver gate, IP-literal direct, freshness-aware fallback |
| Strategy transforms | implemented + tests | bounds, sequence, checksum, options, control-segment guard, fake TTL cap |
| Adaptive selector | implemented + tests | scoring, hysteresis, breaker, single-flight probe, pin ownership/TTL, stale-score eviction |
| Fail-open pipeline | implemented + tests | unknown/malformed direct, one-send fallback, panic accounting, sticky/reused-flow reset |
| WinDivert ABI/adapter (аудит 4f02e18) | compile-only + mock | ABI layout/signature tests, mock FFI order, queue, pending reinject, shutdown/timeout accounting |
| Production WinDivert loader + composition (аудит 4f02e18) | implemented, mock-only | trust-root/version guard, loader -> adapter -> pipeline order, packet-thread close/join, sticky fatal state, service attach and honest status; real driver not loaded |
| IPC protocol | implemented + tests | version, request_id, frame/value limits, unknown/invalid command, canonical SID |
| Named pipe server/client | implemented + tests | protected DACL, impersonation, owner verification, trusted service object owners, reaping, shutdown ack |
| Service lifecycle | implemented + tests | StartPending before fallible startup, Running before IPC, stop/shutdown/pause/resume state machine |
| CLI | implemented + tests | exit codes, stdout/stderr, JSON errors, doctor verdict/schema, 15 s response budget, real named-pipe round-trip |
| Doctor / privacy / audit | implemented + tests | read-only probes, redacted audit, rolling log, byte-bounded log-tail, Event Log ID/UTC contracts |
| Updater | implemented, fail-closed | manifest/checksum/attestation shape, staging isolation, install lock, SCM stop barrier contract, self-image handling, rollback evidence |
| Metrics producers | implemented + tests | canonical handshake/fail-open/switch/queue-loss names, panic-safe pipeline accounting, opt-in adapter metrics, LocalMetrics snapshot; driver_composition=true only while a data path is attached, with distinct stopped/failed scopes |
| Release scripts | implemented, unsigned | flat assets, compiler-artifact packaging, provenance preflight, manifest validator, rollback script, publication disabled |

## Fail-open и границы мутации

- Неизвестный домен, malformed packet, IP-литерал и исключённый трафик идут direct.
- По умолчанию изменяется только IPv4 TCP 80/443. Опциональный QUIC-контур (полный opt-in) не переписывает UDP на месте: он отправляет синтетический fake Initial и оставляет оригинальную датаграмму байт-в-байт, а с `fragment_bytes` вместо неё уходят два IPv4-фрагмента. IPv6 и игровой трафик не изменяются.
- Фильтр WinDivert и длина очереди фиксируются при открытии адаптера; apply, меняющий capture, предупреждает `capture.restart_required`, но не расширяет захват молча.
- Ограниченный активный подбор работает только на реальных новых потоках, имеет бюджет попыток и по умолчанию выключен.
- Ошибка парсинга, стратегии, controller или sink не должна ронять соединение; паника учитывается в fail-open metrics/audit.
- `pipeline.direct` считает только успешно доставленные direct-пакеты; `pipeline.fail_open` считает попытки, `pipeline.fail_open.failed` — неудачный fallback.
- TLS ClientHello, размазанный по сегментам, удерживается ограниченно (8 KiB / 16 пакетов / 60 мс на поток, 256 KiB глобально) и после сборки переписывается целиком. Удержание не выполняет классификацию, не продлевает дедлайн новыми пакетами и никогда не теряет пакеты: любой отказ (таймаут, лимит, разрыв, чужой флаг, reuse, pause/shutdown, смена конфига) сначала выталкивает оригиналы в FIFO в порядке захвата. `run_next` отдаёт по одному пакету и читает источник только при пустой FIFO.
- Точная ретрансмиссия удержанного сегмента отбрасывается без дублирования; любое другое перекрытие или несовпадение seq флашит поток и делает его Direct до конца рукопожатия. Небезопасные пересобранные формы с известным доменом уходят direct с packet-level `pipeline.fail_open.reassembled`; split point в отправленном префиксе — `transform_unavailable_reassembled_prefix`. Незавершённые пересборки без packet decision считаются отдельно flow-level `pipeline.reassembly.abandoned` и не увеличивают parent/adapter fail-open счётчики.
- Мутации состояния службы доступны только администратору; повышение прав выполняет пользователь.

## IPC / ACL / service identity

- Имя канала строится только из канонического SID интерактивного владельца.
- `owner.sid` читается по одному handle с проверкой типа, размера, owner и DACL: принимаются только plain allow-ACE, каждая write-ACE обязана указывать на доверенный SID; присутствующий недоверенный файл останавливает старт.
- Сервисные и широкие групповые SID запрещены как настроенный `owner.sid`.
- DACL защищён от наследования и содержит ровно владельца и Administrators; число ACE обязано совпадать с числом allow-ACE, лишняя запись любого типа отклоняется, маски побайтно не сравниваются.
- Объектный owner pipe может быть ожидаемым пользователем, SYSTEM, LocalService, NetworkService или Administrators; точный DACL обязателен. Это нужно для LocalSystem-службы и не требует SeRestorePrivilege.
- status отдаёт `config.version` (текущий FileConfigStore) и `pipeline_version` (версия снимка, который packet thread установил в RuntimePolicy); `applied=true` только при их совпадении, открытом data path, пустом `skipped_rules` и отсутствии maintenance/paused. Config apply публикует policy, version и skipped_rules атомарно и сообщает `applied=true` только после установки snapshot; невалидный кандидат не меняет активный snapshot.
- Реальная LocalSystem/cross-user проверка остаётся runtime gate.

## Update / supply chain

- Auto-updater не обновляет WinDivert и не трогает zapret, routes или DNS.
- Manifest использует fail-closed shape validation; asset names ограничены двумя собственными exe и тремя flat-конфигами.
- Проверенные дайджесты хранятся в памяти плана; staged-файлы считаются недоверенными и перепроверяются при установке.
- Один updater на install root защищён create-new lock; staging использует уникальные attempt-каталоги.
- Установка не исполняет содержимое релиза; backup и install.json сохраняют evidence для rollback.
- Успешный commit удаляет автоматический rollback backup; ручной откат требует LKG-копию оператора.
- Production AttestationTrust остаётся FailClosedTrust; HTTPS transport и pinned verifier не подключены.

## Logs / privacy

- Исходящая телеметрия отключена контрактом.
- Аудит redacted; lifecycle-лог не содержит доменов, payload, cookies или токенов.
- Event Log использует source AdaptiveDPI, UTC и отдельные диапазоны ID.
- `log-tail` ограничен 8 KiB, санитизирует control-символы и не раскрывает пути при ошибках.
- Синхронный аудит ещё не скомпонован в production pipeline; его стоимость и Send-требования должны быть измерены до подключения.

## Release gates

Статус в таблице ниже — **на момент аудита 4f02e18**, кроме строк, которые обновление 2026-12-01 явно называет закрытыми. Остальное по-прежнему открыто.

| Gate | Статус | Что отсутствует |
|---|---|---|
| Production WinDivert loader + pipeline composition | PARTIAL | loader, trust checks, service wiring, packet-thread close/join и status реализованы и покрыты mock-тестами; driver-level window выполнен (live-20261201200724, кандидат 3c74a12); soak и аварийный stop/kill-тест (C4) остаются BLOCKED |
| Config apply / probe | PARTIAL / BLOCKED | config apply атомарно публикует и устанавливает новый policy snapshot; status различает config.version и установленный pipeline_version; синтетический probe окна выполнен, а IPC-команда probe по-прежнему возвращает probe_unavailable |
| Real SCM service | PARTIAL / BLOCKED | install/start/stop/uninstall, Event Log source registration реализованы и покрыты тестами; реальная установка и удаление выполнены (live-20261201200724, кандидат 3c74a12; повторно 2026-12-05 на 1f5162a); LocalSystem/cross-user проверка не выполнялась |
| Cross-user ACL | BLOCKED | второй пользователь и установленная LocalSystem-служба |
| Browser baseline / A/B | PARTIAL | браузерная проверка 2026-12-05: YouTube, x.com и discord.com открываются; curl через SChannel на x/discord даёт 000 и индикатором не является. Формальный control-site A/B и soak не выполнялись |
| Driver soak/performance | BLOCKED | p50/p95, throughput, CPU, memory, queue drops, stop/kill/overflow |
| Release signature | BLOCKED | pinned release key и подключение verifier к release.ps1/dispatch отсутствуют; transport и verifier подготовлены |
| HTTPS release transport | BLOCKED | production client с pinned policy |
| Installer / WinDivert trust | PARTIAL / BLOCKED | Task 15 подключил Task 8 verifier к installer: принимается только локальный ZIP с package_sha256_verified=true, проверяются DLL/SYS, подпись и publisher thumbprint, копируются LICENSE и авторские WinDivert-NOTICE.txt / WinDivert-SOURCE-OFFER.txt, пишется windivert.json, loader self-test и откат покрыты тестами. BLOCKED: официальный downloader, loopback self-test и release-доставка verifier/assets; реальная admin-установка и удаление выполнены (live-20261201200724) |
| Publication | DISABLED | release.ps1 -Publish всегда отклоняется |

### WinDivert package pins

- Архив: pinned SHA-256 и size; распаковка только из immutable-копии.
- `WinDivert.dll`: pinned SHA-256/size и `authenticode = NotSigned` —
  официальный user-mode DLL не подписан, поэтому доверие держится на
  SHA-256/size и pinned архиве.
- `WinDivert64.sys`: pinned SHA-256/size, `authenticode = Valid`,
  publisher thumbprint и file version; publisher subject только
  информационный.
- `LICENSE`: pinned SHA-256/size и точное имя (как DLL/SYS, сверяется с
  anchor).
- `WinDivert-NOTICE.txt` и `WinDivert-SOURCE-OFFER.txt`: авторские документы.
  При установке они проверяются по текущему embedded-тексту, но для уже
  существующей записи uninstall использует только hash/size из
  `windivert.json`; ревизия текста не делает старую запись несовместимой, а
  подменённый установленный файл сохраняется.

## Остаточные риски

- Локальный provenance ref `origin/main` можно подделать или оставить устаревшим; финальная гарантия — protected main и CI по тегу.
- Lock ротации best-effort: stale-reclaim защищён nonce, но узкое TOCTOU-окно остаётся.
- `AuditEvent.timestamp_ms = 0` означает «время неизвестно»; такие записи сортируются как epoch.
- Новое `DoctorReport::Paused` несовместимо со старым CLI: старый потребитель fail-closed через schema mismatch.
- Контракт checksum WinDivert: при выставленном флаге сумма уже должна быть верной и драйвер её не пересчитывает; при снятом флаге драйвер пересчитывает сумму внутренним helper при отправке. Сам адаптер WinDivertHelperCalcChecksums не вызывает. Реальное поведение reinject/close/timeout взято из документации и mock-тестов, но не измерено на драйвере.
- MSVC, hosted CI, MSRV 1.85 и Linux target не проверены.

## Финальная проверка после интеграции

    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets --locked -- -D warnings
    cargo test --workspace --all-targets --locked
    cargo build --workspace --all-targets --locked --target x86_64-pc-windows-gnu
    cargo metadata --locked --offline --format-version 1
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/validate-release-manifest.ps1 -SelfTest
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/tests/release-provenance.test.ps1
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/tests/release-blocked.test.ps1
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/tests/rollback-restore.test.ps1
    git diff --check
