# Security review — AdaptiveDPI

Дата: 2026-11-29
Статус: **pre-release review, не release approval**.
Scope: pure core, mock adapter, IPC, CLI и release scaffolding.
Метод: статический review диффа, тесты и CI evidence; реальный драйвер/browser не проверялись.

## Проверенные области

| Область | Статус | evidence |
|---|---|---|
| Pure core / packet parser | implemented + tests | arbitrary bytes, checksum, fail-open, property tests |
| Strategy transforms | implemented + tests | bounds, sequence, checksum, control-segment guard, fake TTL cap |
| WinDivert ABI | compile-only | ADR 0001, layout/signature tests; runtime не проверен |
| WinDivert adapter | mock-only | mock FFI order, queue, pending reinject, shutdown tests |
| IPC protocol | implemented + tests | version, request_id, frame limit, unknown command, ACL policy |
| Service lifecycle | implemented + tests | demand-start state machine, duplicate start, shutdown rollback |
| CLI | implemented + tests | exit codes, config validate/apply path, JSON output |
| Updates | не реализовано | Task 15 в работе; rollback-инструкция есть, update implementation/проверки отсутствуют |
| Live/browser baseline | blocked | browser MCP недоступен |
| Real driver window | blocked | требуется точное окно и approval владельца |

## Unsafe / FFI

- Unsafe допускается только в adpi-win и покрыт инвариантами ADR.
- WinDivert функции вызываются через mock-able table; production link отложен.
- Требуется отдельная проверка handle lifetime, thread-safety и GNU import library.

## ACL / named pipe

- Pure PipeAcl допускает только SID пользовательского аккаунта и Administrators; групповые well-known SID (Everyone, Authenticated Users, BUILTIN Users/Power Users) отклоняются, SID канонизируется перед сравнением. Сервисные аккаунты (S-1-5-18..20, S-1-5-80 и S-1-5-80-*) не принимаются как настроенный owner.sid даже при явном ADPI_OWNER_SID/owner.sid.
- Pipe server создаёт protected DACL owner+Administrators, включает PIPE_REJECT_REMOTE_CLIENTS и проверяет impersonation token клиента; клиент перед использованием канала проверяет точный набор ACE и объектный owner. Owner принимается только для ожидаемого пользователя или доверенного сервисного владельца (SYSTEM, LocalService, NetworkService, Administrators): под LocalSystem объект принадлежит SYSTEM, хотя DACL разрешает пользователя.
- Порядок старта службы: ServiceHost переходит в Running до запуска IPC-потока, иначе SCM считает службу работающей, а pause/resume падают на Stopped-состоянии.
- owner.sid читается через handle после проверки владельца (SYSTEM/Administrators) и write-ACE; файл с чужим владельцем или широкой записью отклоняется. Служба и CLI используют одно разрешение источников (ADPI_OWNER_SID -> доверенный owner.sid -> SID процесса), поэтому CLI не может подключиться к другому каналу, чем служба. Production installer, создающий файл с этими атрибутами, остаётся BLOCKED.
- Release gate: cross-user ACL (второй обычный пользователь и член Administrators) на живой системе не проверен; SCM install/stop/uninstall не выполнялся.
- Release gate: реальный объект pipe, созданный службой под LocalSystem, не проверялся; тесты покрывают реальный DACL с синтетическим SYSTEM-owner и owner=создатель тестового процесса.

## Fail-open

- Unknown/malformed/excluded traffic отправляется direct.
- Timeout делает flow sticky-direct.
- Queue overflow и pending reinject покрыты mock-тестами.
- Release gate: подтвердить на реальном драйвере stop/kill/overflow/invalid config.

## Supply chain / updates

- Только собственные release assets; WinDivert auto-update запрещён.
- Checksum/attestation и rollback покрыты тестами updater; реальный pinned release transport и verifier в сборку не входят, поэтому live-обновление остаётся BLOCKED.
- Политика подписи собственных artifacts и хранение ключей остаётся открытой.
- Установщик обязан скачивать официальный подписанный WinDivert и проверять подпись/хэш.

## Logs / privacy

- Локальный rolling audit log с redaction, Event Log mirror, doctor Report и log-tail реализованы в этой сборке; исходящей телеметрии нет, redaction проверяется audit_contract.
- Не сохранять cookies, токены, payload и пользовательские домены без явного флага.
- Event Log writer должен использовать source AdaptiveDPI и UTC timestamps.

## Конфликты

- Doctor должен обнаруживать zapret service, standalone winws и conflicting WinDivert service.
- Ни один диагностический путь не останавливает и не удаляет чужие компоненты.

## Открытые release blockers

1. Real WinDivert runtime/GNU link/window.
2. Browser A/B baseline.
3. Named pipe DACL/impersonation.
4. Release signing/attestation policy.
5. Update rollback в согласованном окне.
6. Installer WinDivert signature/hash verification.
