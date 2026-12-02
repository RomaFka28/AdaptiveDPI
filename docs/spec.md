# AdaptiveDPI — спецификация продукта

## 1. Проблема

Пользователь не хочет вручную переключаться между VPN и разными стратегиями zapret. Нужен один локальный инструмент, который сам поддерживает доступ к выбранным заблокированным сервисам, не создаёт VPN-подключение и не мешает обычному интернету.

## 2. Целевой результат

AdaptiveDPI работает как выборочный DPI-менеджер:

1. Захватывает узкий набор TCP-пакетов.
2. Определяет домен по TLS SNI или HTTP Host.
3. Для разрешённого домена применяет одну детерминированную стратегию.
4. Для неизвестного домена и исключённого трафика возвращает пакет без изменений.
5. Измеряет косвенные сигналы успеха и меняет стратегию только после достаточного числа наблюдений.
6. При внутренней ошибке переходит в passthrough, а не блокирует сеть.

## 2.1. Целевая среда и режим использования

- Основной провайдер: Дом.ру.
- Первоочередные сервисы: Discord, YouTube, Twitter/X и GitHub.
- Пользовательский интерфейс: только консоль/CLI.
- Служба устанавливается в demand start. Автозапуск при загрузке Windows отключён.
- Live-проверки доступности сайтов выполняются через browser MCP. Они не заменяют packet-level и driver-level тесты.
- Изолированной VM сейчас нет. Владелец согласовал в принципе короткое окно с временной остановкой текущего zapret, проверкой AdaptiveDPI и восстановлением zapret. Точное время и rollback-план подтверждаются отдельно.

## 3. Принципы

- Локальная обработка без удалённого сервера.
- Нет TUN/WinTun, VPN-адаптера, proxy и MITM.
- Один WinDivert handle и один сервисный процесс.
- Default direct.
- Минимальные права и узкий фильтр.
- Чистое ядро без Windows-зависимостей.
- Стратегии как данные и чистые преобразования байтов.
- Никаких телеметрии наружу по умолчанию.
- Никаких обещаний универсального обхода блокировок.

## 4. MVP scope

- Windows 10/11 x64.
- IPv4; TCP 80/443 (набор портов фиксирован валидацией MVP). UDP/443 (QUIC) — опциональный контур, включается только полным opt-in; IPv6 исключён.
- Служба demand start, без автозапуска.
- Пользовательский интерфейс — CLI без tray/GUI.
- TLS ClientHello SNI и HTTP/1.1 Host.
- Стратегии из конфигурации: `tls_split`, `tls_fake_sni`, `http_host_split` и типизированная композиция шагов.
- Domain rule engine, исключения, flow table.
- Fail-open при ошибках и остановке сервиса.
- Локальный CLI и Windows-служба.
- Автоматические обновления собственных бинарников, стратегий и конфигурации через GitHub Releases с проверкой целостности и откатом.
- Named pipe IPC с версией протокола.
- Локальные логи и метрики.
- Автовыбор стратегии с гистерезисом, cooldown и лимитом переключений.

## 5. Non-goals

- VPN, TUN, удалённые proxy и шифрование всего трафика.
- Обход IP-блокировок.
- Расшифровка TLS и подмена сертификатов.
- Произвольный UDP и IPv6. Парсер UDP используется для распознавания; мутации UDP не выполняются: opt-in QUIC-контур добавляет отдельный fake Initial, а оригинальная датаграмма всегда остаётся неизменной.
- Per-process правила на сетевом слое WinDivert.
- Самообучение и ML в MVP.
- macOS, Linux и Android как пользовательские платформы.
- Гарантия работы игр; гарантируется только их исключение из фильтра.
- Автоматическое обновление WinDivert-драйвера. Драйвер обновляется только установщиком вручную.

## 6. Архитектура

### 6.1 Workspace

- adpi-model — идентификаторы, домены, flow key, события.
- adpi-packet — парсинг IP/TCP/UDP/DNS/TLS/HTTP и преобразование только IP/TCP. UDP не мутируется: QUIC-контур отправляет синтетический fake Initial, оригинал не меняется.
- adpi-core — классификация, политика, scoring, breaker, controller.
- adpi-strategies — чистые стратегии преобразования пакетов.
- adpi-config — версионированная конфигурация и atomic apply.
- adpi-ipc — протокол named pipe.
- adpi-win — WinDivert, Windows service, named pipe server, Event Log.
- adpi-cli — пользовательский CLI.
- adpi-service — сервисный бинарник.

Чистые крейты собираются и тестируются без Windows и без драйвера.

### 6.2 Поток данных

Capture → Classify → Policy → Transform → Reinject.

- Capture получает пакет и метаданные направления.
- Classify связывает пакет с FlowKey и извлекает SNI/Host.
- Policy проверяет allowlist, исключения, breaker и выбранную стратегию.
- Transform создаёт план вывода без системных вызовов.
- Reinject отправляет пакеты и выставляет флаги контрольных сумм по
  фактическим байтам: выставленный флаг означает «сумма верна, WinDivert
  оставит её как есть», снятый — «драйвер пересчитает эту сумму при
  отправке». Адаптер сам `WinDivertHelperCalcChecksums` не вызывает;
  стратегия, меняющая байты, обязана пересчитать сумму, если оставляет
  флаг выставленным.

При любой ошибке отправляется исходный пакет. Если обработка не укладывается в бюджет времени, поток переводится в direct.

### 6.3 Fail-open

WinDivert по умолчанию удаляет перехваченный пакет из обычного пути. Поэтому отсутствие reinject означает потерю пакета. Адаптер обязан:

- отправлять оригинал при ошибке классификации или преобразования;
- ограничивать время обработки и размер очереди;
- закрывать handle при систематических ошибках;
- корректно завершаться при stop/shutdown в пределах fail-open бюджета
  ≤500 ms: если закрытие не дождалось выхода recv из драйвера, композиция
  сервиса обязана остановиться, а не продолжать работу с handle, из которого
  никто не читает;
- не иметь kill-switch режима.

### 6.4 Обновления

Источник обновлений — GitHub Releases. Сервис проверяет стабильный канал, скачивает только собственные artifacts и versioned strategies/config, проверяет checksum/attestation, применяет staged update и откатывается при сбое self-test. Произвольный код из release не выполняется. WinDivert не обновляется автоматически.

### 6.5 IPC

Канал: \\.\pipe\AdaptiveDPI.<SID>.

Протокол: length-prefixed JSON, version, request_id. Команды: status, doctor, config validate/apply, domains add/remove, pause/resume, auto-switch enable/disable, probe, log-tail, shutdown. ACL ограничивает доступ владельцем и Administrators; владелец в DACL обязан быть пользовательским SID (групповые SID, включая BUILTIN Users/Power Users, отклоняются). Клиент проверяет DACL и объектный owner подключённого канала, чтобы каноническое имя нельзя было подменить.

Владелец в DACL и объектный владелец pipe — разные поля security descriptor. DACL защищён от наследования и содержит ровно две allow-ACE: пользовательский SID и Administrators. Объектный owner наследуется от токена создателя: под LocalSystem это SYSTEM (S-1-5-18), под LocalService/NetworkService — S-1-5-19/S-1-5-20, у процесса администратора — Administrators (S-1-5-32-544). Клиент принимает ожидаемый пользовательский SID и только этот доверенный набор сервисных владельцев; чужие пользователи, группы и виртуальные сервисные SID (S-1-5-80-*) отклоняются.

Проверка DACL не сводится к списку SID: число ACE в дескрипторе обязано совпадать с числом allow-ACE, набор SID allow-ACE — с ожидаемым, а DACL — быть protected. Поэтому лишняя запись любого типа (deny, audit, object) — отказ, даже если набор разрешённых SID совпал; наследуемый DACL отклоняется. Маски доступа не сравниваются побайтно: проверяются тип ACE и SID каждой записи, а не конкретная маска прав.

Сервисный аккаунт не может быть настроенным owner.sid: LocalSystem, LocalService, NetworkService и вся ветка NT SERVICE (S-1-5-80 и S-1-5-80-*) отклоняются при любом источнике, включая явные ADPI_OWNER_SID и owner.sid, потому что канал должен принадлежать интерактивному пользователю.

Служба переводит ServiceHost в Running до старта IPC-потока и только затем сообщает SCM Running; pause/resume выполняются через SCM control loop, поэтому состояние SCM и состояние сервиса не расходятся.

Мутирующие команды (config apply, domains add/remove, pause, resume, auto-switch enable/disable, shutdown) требуют членства в Administrators и возвращают access_denied остальным. Владение каналом не даёт права менять состояние: неадминистратор-владелец остаётся read-only.

Служба открывает FileConfigStore, затем запускает production data path до публикации SCM Running, если install root содержит WinDivert.dll и WinDivert64.sys; если файлов нет, старт службы завершается ошибкой. При успешном старте status отдаёт windivert=loaded, pipeline=attached и driver_composition=true; без прикреплённого data path значения остаются not_loaded/not_attached. Status различает config.version (текущая версия FileConfigStore) и pipeline_version (версия снимка, который packet thread установил в RuntimePolicy); applied=true только когда версии совпадают, data path открыт, skipped_rules пуст и сервис не находится в paused/maintenance. Селектор представляет точные имена, ведущие wildcard-суффиксы (*.suffix — только строгие поддомены) и IPv4 CIDR; status/domains отдаёт счётчики применённых правил (exact/suffix/ipv4), а записи, которые runtime не применил, перечислены там же как skipped_rules: allow-правило, снятое собственными exclusions, остаётся direct, если домен не покрыт другим allow-правилом, а недоступный селектору кандидат (backstop для бандла без валидации) отмечается отдельной записью; в штатной конфигурации список пуст, а неподдерживаемый шаблон отклоняется валидацией ещё до активации. Поток без SNI, Host и свежего ответа resolver проверяется по IPv4 CIDR-правилам; ключ состояния такого потока — синтетический ip-<адрес>, а SNI/Host/resolver всегда важнее. Config apply проверяет кандидат, строит RuntimePolicy до записи в store и публикует policy, version и skipped_rules одной атомарной заменой; ответ содержит scope=control_plane, pipeline_attached и applied=true только после того, как packet thread установил новый snapshot. Уже привязанные потоки доигрывают свою стратегию до завершения handshake, новые потоки используют новые кандидаты. Если packet thread заблокирован в recv, snapshot остаётся опубликованным и pending: status продолжает показывать последний установленный pipeline_version, а applied=false до первого пакета. Невалидный кандидат не меняет активные policy, version и status. Если публикация отклонена уже после записи store, ответ policy_apply_failed означает, что store содержит новую версию, control-plane domain view обновлён из неё, а pipeline сохранил прежнюю policy; повторный идентичный кандидат не создаёт новую версию и не публикуется заново. Автоматическое переключение стратегий включается только явной административной командой auto-switch enable (IPC {"auto-switch":{"enabled":true}}); config apply и service.limits.auto_switch этого не делают. Пока гейт выключен, handshake-исходы не записываются, а решение остаётся на текущей явно выбранной стратегии; выключение не сбрасывает накопленные оценки и не меняет policy snapshot. При фатальном или остановленном data path команда отклоняется кодом auto_switch_unavailable/auto_switch_failed. Domains add/remove по-прежнему отклоняются кодом config_store_authoritative; probe возвращает probe_unavailable, пока не подключён live per-domain probe. Ответ storage=memory_only относится только к автономному приложению без FileConfigStore. Согласованное окно выполнено 2026-12-01 (live-20261201200724, кандидат 3c74a12): install, start, attached, probe окна, stop, uninstall. Обход проверен отдельно ручной переустановкой на 7f02527 (HTTP 200 для discord.com, www.youtube.com, x.com). Soak, аварийный stop/kill (C4) и браузерный baseline остаются BLOCKED.

## 7. Автовыбор стратегии

Для каждого домена хранятся:

- текущая стратегия;
- результаты по каждой стратегии;
- EWMA задержки и успешности;
- Wilson lower bound успешности;
- consecutive failures;
- last_switch и cooldown;
- состояние breaker.

Адаптивные смены и запись handshake-исходов выполняются только при явно включённом администратором гейте auto_switch; выключенный гейт оставляет текущую стратегию, выбранную политикой, и не использует накопленные оценки для смены.

Смена выполняется только для нового потока и только если:

- кандидат устойчиво лучше текущей более чем на порог hysteresis;
- выдержан minimum dwell time;
- не превышен лимит переключений;
- домен не находится в quarantine;
- глобальный breaker разрешает работу.

Ограниченный активный подбор выполняет только реальные новые потоки: у кандидатов есть бюджет попыток и таймаут на домен, проигравшая проба понижает score, а причина последней смены видна в status. Quarantine — состояние Open breaker после серии отказов, а не наказание одной проигравшей пробы. Конвергенция ограничена числом попыток; при выключенном auto_switch поведение остаётся прежним.

После серии отказов стратегия временно отключается. При глобальной деградации все домены переводятся в direct.

## 8. Метрики

Целевые значения являются гипотезами и уточняются в Phase 0:

- success rate разрешённых доменов ≥95%;
- прирост handshake latency p50 ≤5 ms, p95 ≤20 ms;
- fail-open ≤500 ms после остановки процесса;
- неизвестный трафик — 0 изменённых пакетов;
- UDP — 0 изменённых пакетов; при opt-in QUIC добавляется fake Initial, оригинал не меняется;
- не более 6 переключений на домен в час;
- cooldown не менее 60 секунд;
- 0 BSOD в soak-тесте.

Счётчики pipeline разделяют осознанный direct и fail-open:

- `pipeline.direct` — успешно доставленные пакеты без изменений; неудачная отправка сюда не входит;
- `pipeline.fail_open` — попытки fail-open (преобразование не удалось, недоступно или внутренний этап запаниковал); входит в `pipeline.direct` только когда fallback реально доставлен;
- `pipeline.fail_open.transform` — стратегия вернула неизменённый пакет;
- `pipeline.fail_open.sink` — sink не принял результат;
- `pipeline.fail_open.reassembled` — packet-level fail-open для конкретного пакета с доменом, полученным пересборкой, когда преобразование недоступно;
- `pipeline.reassembly.abandoned` — flow-level счётчик незавершённых/брошенных пересборок без packet decision; каждая пересборка учитывается один раз при TTL, shutdown или reuse и не входит в `pipeline.fail_open` или `adapter.fail_open`;
- `pipeline.fail_open.policy_panic`, `pipeline.fail_open.policy_key_mismatch`, `pipeline.fail_open.transform_panic` — запаниковал policy controller, IP-решение относится к другому адресу или запаниковала стратегия;
- `pipeline.fail_open.failed` — попытка fail-open, в которой оригинал не удалось доставить;
- `pipeline.sticky_direct`, `pipeline.time_budget_exceeded`, `pipeline.handshake_overflow`, `pipeline.flow_reuse` — причины осознанного direct без роста fail-open;
- `pipeline.fast_direct` — пакеты «осевшего» потока после лимита `max_data_packets`, обработанные без классификации и преобразования; счётчик растёт до доставки, поэтому неудачная отправка тоже учтена;
- `pipeline.fail_open.segmentation` — план не удалось уложить в MSS потока, пакет ушёл direct;
- `pipeline.udp.captured`, `pipeline.udp.initial`, `pipeline.udp.transformed`, `pipeline.udp.fake_sent`, `pipeline.udp.fail_open` — opt-in QUIC-контур: захват, распознанный Initial, пары fake+оригинал, отправленные фейки и попытки уйти direct; `fail_open` растёт до direct-retry, поэтому может сочетаться с уже отправленным fake-бурстом;
- `pipeline.udp.reassembled` — SNI собран из CRYPTO-фрагментов нескольких Initial (Chrome дробит ClientHello); счётчик растёт всякий раз, когда имя получено межпакетной сборкой, независимо от allowlist и даже когда `DomainName::parse` это имя отверг, а fake отправляется на датаграмме, которая завершает имя, только если домен разрешён;
- `pipeline.udp.no_sni`, `pipeline.udp.not_allowed`, `pipeline.udp.fake_empty` — причины, по которым Initial остался direct: `no_sni` — имя не найдено в доступном префиксе, буфер пересборки недоступен (переполнен, нет часов) или полученное имя отверг `DomainName::parse` (пустое, не-ASCII, длиннее 253 байт или с некорректной меткой); `not_allowed` — домен вне allowlist; `fake_empty` — fake не собрался. Если отвергнутое имя было собрано межпакетно, вместе с `no_sni` растёт и `pipeline.udp.reassembled`; повторный Initial с тем же packet number (ретрансмиссия уже офейченного пакета) в эти причины не входит — он уходит direct, и вместе с ним растут `pipeline.udp.initial` и `pipeline.udp.fail_open`, а `pipeline.udp.transformed` нет; Initial с новым packet number считается новой попыткой и получает свой fake-бурст.

Аудит-записи получают `timestamp_ms` из wall clock. Значение `0` — существующий
sentinel «время неизвестно»: pipeline пишет его, когда clock паникует, вместо
выдуманного текущего момента. Такие записи нельзя упорядочивать по timestamp —
порядок задаёт append-порядок журнала, а число неизвестных времён видно по
`pipeline.clock_errors`.

## 9. Acceptance criteria MVP

- fmt, clippy, unit, integration, property и contract тесты зелёные.
- Property-тест подтверждает fail-open для всех классов ошибок.
- Mock/replay матрица покрывает IPv4, SNI, Host, malformed packet, retransmission, duplicate и out-of-order.
- В согласованном WinDivert-окне синтетическая проверка подтверждает, что остановка сервиса и падение адаптера не оставляют сеть без связи.
- Игровые порты и UDP вне opt-in QUIC не изменяются.
- Конфигурация валидируется до активации и откатывается атомарно.
- Сервис и named pipe проходят SCM/ACL тесты в согласованном окне.
- WinDivert не загружается на hosted CI и не загружается на основной машине вне явно согласованного окна.
- Пока driver-level окно не выполнено, продукт остаётся alpha и не выпускается как стабильный релиз.

## 9.1. Live-проверки без драйвера

До реального WinDivert-окна выполняются:

- baseline доступности Discord, YouTube, Twitter/X и GitHub в сети Дом.ру;
- проверка через browser MCP с фиксацией результата, но без сохранения cookies/secrets;
- сравнение с AdaptiveDPI в mock/replay режиме;
- проверка, что неизвестные домены и UDP не изменяются на синтетических пакетах.

SCM и named pipe остаются runtime gate: реальный запуск под LocalSystem выполнен в окне live-20261201200724, подключение второго пользователя/администратора на живой системе не выполнялось. Тесты проверяют DACL реального канала и доверенный объектный owner, включая синтетический SYSTEM-owner поверх реального набора ACE и реальный DACL с лишней deny-ACE, но не объект, созданный службой под LocalSystem.

Browser-проверка подтверждает только доступность сайта. Она не доказывает fail-open, корректность фильтра, отсутствие BSOD и работу SCM.

## 10. Известные ограничения

- Методы DPI не гарантируют доступность против всех провайдеров и DPI-вендоров.
- IP-блокировки не обходятся.
- ECH может скрыть SNI.
- DoH и DNS-подмена осложняют классификацию.
- QUIC-контур опционален: включается только полным opt-in и требует перезапуска службы, потому что фильтр WinDivert собирается при открытии адаптера.
- Сигналы RST/retrans/timeout косвенные и могут давать ложные срабатывания.
- Для одного непрерывного TLS ClientHello разрешён TCP split только последнего фрагмента. `split_at` остаётся относительным к началу ClientHello и должен находиться внутри последнего фрагмента; уже отправленный префикс не переписывается и не отправляется повторно. Успешный tail split отмечается аудитом `strategy_applied_reassembled_tail`.
- Перестановки, повторы, перекрытия, gaps, несколько TLS-записей, HTTP-пересборка, неподдерживаемые стратегии и split point вне последнего фрагмента уходят direct. Для пакета с известным доменом это packet-level `pipeline.fail_open.reassembled`; split point в уже отправленном префиксе имеет причину `transform_unavailable_reassembled_prefix`.
- Незавершённая или брошенная пересборка без packet decision учитывается flow-level `pipeline.reassembly.abandoned`, но не увеличивает `pipeline.fail_open`, `pipeline.fail_open.reassembled` или `adapter.fail_open`. Production packet loop должен периодически вызывать `prune_pending_handshakes`; это интеграционное требование Task 7.
- Драйвер требует Administrator, совместимости с AV, Secure Boot и корректной подписи.

## 11. Открытые решения перед публичным релизом

- Пороги hysteresis, breaker и latency budget по результатам измерений.
- Политика подписи собственных release artifacts и хранение ключей.
- Точный интервал проверки обновлений и канал stable/beta.

## 12. Источники

- WinDivert documentation: https://reqrypt.org/windivert-doc.html
- zapret: https://github.com/bol-van/zapret
- ByeDPI: https://github.com/hufrea/byedpi
- SpoofDPI: https://github.com/xvzc/SpoofDPI
- sing-box: https://sing-box.sagernet.org/
- Wintun: https://www.wintun.net/
- RFC 9000: https://www.rfc-editor.org/info/rfc9000
- RFC 9849: https://www.rfc-editor.org/info/rfc9849
