# P2: семантика вердиктов и памяти

Согласовано с владельцем 2026-12-07, с правками: Healthy по пересечению
порога, разделение FIN/RST, ConnEvidence на поток, fingerprint с
`PROFILE_VERSION`. Код P2 пишется только под эти правила. Порядок работы —
в конце документа.

## Ключи

- `RuleKey` — точный хост (SNI или HTTP Host), не суффиксный шаблон; суффиксное
  правило только поставляет кандидатов. `(правило, IP)` = `(хост, IP)`.
- `RuleKey::Ipv4` (CIDR): TLS-свидетельства не используются, только TCP-уровень.
- `TcpFailing` и `Intercepted` — свойства IP. `TlsFailing`, `InjectedReset`,
  `Throttled`, `Healthy` — свойства `(хост, IP, стратегия)`.
- TCP-уровень хранится отдельно от endpoint и в endpoint не пишется.

## Уровни и правила

### Healthy
Свидетельство на соединение (поток), выдаётся один раз и не отзывается:
- при **пересечении ≥32 КиБ** серверных байт этого потока (порог выше колена
  троттлинга TSPU ~16–20 КиБ);
- либо при clean close: клиент закрыл поток **FIN** (не RST), был
  `client_payload`, серверных байт > 0, нет alert и `rst_origin != injector`.

Требуются `synack_seen` и `server_hello` этого потока. `ServerHello` без данных
Healthy не даёт. Спекулятивный preconnect (ноль байтов) — не Healthy. Поздний
FIN/RST уже выданный Healthy не стирает.

Байты считаются без dedup по seq. Направление размена: ретрансмиссии завышают
байты → Healthy срабатывает легче (fail-open), а Throttled — труднее
(fail-closed для ложных Throttled). Для негативов это верное направление.
Серверные байты включают зашифрованный Certificate (~3–10 КиБ в TLS 1.3);
запас к порогу 32 КиБ это учитывает.

### TlsFailing
Только потоки с `synack_seen` (иначе TCP-вина). В скользящем окне 10 мин:
≥2 потока с ≥2 разными source port, у которых нет `server_hello` и есть
server-origin RST или timeout; ни одного Healthy этой стратегии в окне.
Client abort снимает ожидание/pin без вердикта. Молчание и IPv6 — не
свидетельства.

### InjectedReset
RST с `rst_origin = injector` в любой точке после ClientHello: и до
ServerHello, и после. Вердикт per-host, порог как у TlsFailing: ≥2 потока и
≥2 разных source port в окне 10 мин — один пакет не банит стратегию.
Post-hello injector-RST с данными дополнительно учитывается в
Throttled-анализе.

`rst_origin` сравнивает **хопы, не сырые TTL**: наблюдённый TTL
нормализуется по наименьшему начальному из {64, 128, 255}, не меньшему
наблюдённого; хопы = initial − ttl, с sanity-границей 32. Сырое сравнение
ошибочно: сервер init 64 (TTL 47, 17 хопов) и инжектор init 128 (TTL 120,
8 хопов) дают «TTL выше», хотя инжектор **ближе**.

Правило: равный TTL — `server`; ноль хопов — `local` (локальная инъекция:
AV, firewall, WFP, сама служба), не инжектор; `injector` только если
`injector_hops + 5 ≤ server_hops`; иначе `unknown`.

`unknown` post-hello RST кормит **TlsFailing** как обычный сброс после hello
(TCP-вину уже сняла SYN→RST корреляция; CDN-edge в 3–5 хопах и инжектор в
1–2 дают gap < 5 и иначе не запускали бы failover). `injector` кормит
`InjectedReset` с порогом ≥2 уверенных. `local` не кормит ничего — только
`detect.local_reset`. Один unknown + один injector не дают InjectedReset:
порты считаются по каждому виду отдельно.

Собственные пакеты службы (WinDivert impostor/loopback marks) исключаются из
классификации: иначе её же RST на abort-пути обвинит стратегию. Fake-копии и
сегменты сплита генерируются sink'ом и в `process()` не попадают.

`rst_origin` считается в P2 из TTL: `server_ttl` известен и TTL RST отличается →
`injector`; совпал → `server`; `server_ttl` неизвестен → `unknown`.

### Throttled
Только позитивное свидетельство stall: `timeout_after_payload` или исчерпание
ретрансмиссий при байтах потока < 32 КиБ. В окне 10 мин: ≥2 потока и ≥2 разных
source port. Никогда не выводится из отсутствия байтов.

В живой data-фазе `timeout_after_payload` недостижим: успешный handshake
снимает pin, и pipeline больше не таймаутит поток. Позитивный сигнал там —
исчерпание повторов клиентского app-data: сегмент целиком внутри уже
учтённого окна seq, **≥2 повтора в окне 10 с** на поток, при
`client_payload`, байтах < 32 КиБ и наблюдённом SYN-ACK даёт Throttled на
этот порт. Одна ретрансмиссия — обычная потеря на пути, а повторы,
разнесённые больше чем на 10 с, не складываются. Учтённое окно seq имеет
начало и конец: голова записи, пришедшая не по порядку, — новые данные, а не
повтор, поэтому разрезанный запрос не теряет `client_payload`. Сегмент, который начинается раньше границы окна и заканчивается
позже (пересборка другим MSS), — не новый record: учитывается только хвост за
границей. Разрыв последовательности не досчитывается как байты.

Один поток даёт только один тип негативного свидетельства: Throttled и
TlsFailing взаимоисключающи (первый выданный вердикт фиксируется).

### Guard свежего Healthy
`TlsFailing` и `InjectedReset` не выдаются, если в скользящем окне 10 мин есть
Healthy той же стратегии: смешанные свидетельства не должны банить рабочий
кандидат.

Guard **не снимает уже защёлкнутый негатив** — ban держится до TTL 1 ч, иначе
успех старых потоков после смены стирал бы ban и получался flapping в рамках
бюджета.

Guard **не применяется к Throttled**: мелкие clean-close успехи не опровергают
троттлинг (YouTube: API-мелочь отвечает 200, видео stall на ~16 КБ). Троттлинг
TSPU избирателен по объёму, поэтому «стратегия пропускает маленькое» не
доказывает, что она пропускает большие transfer'ы; единственный допустимый
позитив для отмены — Healthy, заработанный пересечением ≥32 КиБ (но такой
случай и так означает, что поток не троттлится).

### TcpFailing
Считается по `TcpAttempt` и доле от SYN-попыток адреса в окне 10 мин:
- `TcpAttempt` — исходящий SYN на 4-tuple: `syn_seq`, `syn_count`, `first_syn`,
  `last_syn`, `synack_at`, `connect_rst_at`.
- connect-RST учитывается только если у попытки был SYN, нет `synack_at` и RST
  пришёл в пределах TTL попытки. Blackhole видит и потерю SYN-ACK в захвате:
  попытка без SYN-ACK и старше 12 с считается отказом. Долю ≥0.5 держат
  только 2 отказа из 4, поэтому единичная потеря вердикта не даёт.
- blackhole: `syn_count ≥ 3` с тем же seq или ≥12 с без SYN-ACK.
- `attempts` — все попытки с `first_syn` в окне (включая ретрансмиссии одного
  seq как одну попытку). Попытка с SYN-ACK **остаётся в знаменателе** как
  успех и не входит в числитель. `TcpFailing` = `failures / attempts ≥ 0.5`
  при `attempts ≥ 4`; иначе доля ≈1 и вердикт залипает на любом адресе.

RST после `flow_ttl` без коррелированного SYN не имеет `TcpAttempt` и в
числитель не входит. `TcpFailing` вычисляется при решении, глушит смену для
всех доменов на адресе и в endpoint не записывается. `TcpPhaseHealth` (P1,
60 с) остаётся только для отображения и в пороги не входит.

### Intercepted
Свойство IP: ≥4 разных хоста в `sni_set` за 10 мин, у каждого **клиентский
fatal certificate-family alert**: `bad_certificate` (42), `unknown_ca` (48),
`certificate_expired` (45), `certificate_unknown` (46). Направление — от
клиента, уровень fatal; `close_notify` и прочие alert не считаются.

**Осознанное отступление от исходного плана.** План требовал «≥4 SNI с
RST/alert». RST-часть несостоятельна: injector-RST до ServerHello — это
штатная подпись SNI-блокировки TSPU, а не перехват. На googlevideo-адресе, где
живут 4+ заблокированных хоста allowlist, такой критерий заморозил бы failover
именно там, где fake/split и нужны. Поэтому RST в Intercepted не входит:
pre-hello и post-hello injector-RST идут в per-host `InjectedReset`
(фазо-агностик, ≥2/≥2), а post-hello с данными дополнительно кормит
Throttled-анализ. Ширина RST по IP остаётся наблюдением в `detect.*`/status,
без права глушить смены. `server`-origin на нескольких субдоменах — outage.

Guard: `Intercepted` не выдаётся, если на IP есть свежий Healthy (окно 10 мин)
хотя бы по одному `(хост, стратегия)`. Иначе четыре заблокированных хоста на
CDN-адресе заморозят обучение там, где смена стратегии и есть лекарство.

## Модель данных P2

### Per-IP
- `TcpAttempt`: ключ — FlowKey (клиентский 4-tuple). Поля выше. Запись живёт
  10 мин и после SYN-ACK/RST **не удаляется** (нужна как знаменатель), только
  помечается завершённой; вытеснение — сначала завершённые, затем старейшие.
  Лимиты: ≤128 на IP, ≤8192 глобально (≈0.5 МиБ).
- `SniEvidence`: хост → `{first_seen, certificate_failure, server_hello}`;
  ≤8 хостов на IP, TTL 10 мин (≈1.3 МиБ на 4096 IP), глобально ≤32768 хостов
  с вытеснением старейшего по `first_seen`. Плюс `last_healthy_at` на IP для
  guard'а `Intercepted`. Признака injector-RST здесь нет: RST в `Intercepted`
  не входит.

### Per-endpoint `(хост, IP)`
- `ConnEvidence` **на поток**, ключ — FlowKey: `strategy` (зафиксирована на
  Hello), `src_port`, `synack_seen`, `server_hello`, `bytes`, `packets`,
  `client_payload`, `client_app_bytes`, `client_app_records`, `alert`,
  `rst_origin`, `verdict`, `last_seen`. Клиентские app-data учитываются по
  TCP seq: ретрансмиссия того же сегмента не добавляет ни байтов, ни записи.
  `ConnTable` — map FlowKey → evidence, ≤8 потоков на endpoint, глобально
  ≤32768 слотов (вытеснение старейшего по `last_seen`), TTL 600 с
  (совпадает с flow TTL P1) после `last_seen`; вытеснение — старейший по
  `last_seen`, не по `first_seen`. Новый поток с тем же source port получает
  свежий слот и не вытесняет сам себя. Старый поток после смены стратегии
  продолжает атрибутироваться своей стратегии. Вытесненный или истёкший поток
  поздние события отбрасывает: только `detect.late_event`, новый
  `ConnEvidence` не создаётся, в чужой слот запись не идёт.
- `StrategyEvidence`: `last_healthy_at`, `last_fail_kind`,
  `verdict`, `banned_until`, `ban_reason` и **три раздельные** карты портов
  `tls_fail_ports` / `injector_fail_ports` / `throttle_fail_ports` (≤4 записей
  `port → last_fail_at`, скользящее окно 10 мин). Раздельные карты
  обеспечивают правило «один unknown + один injector ≠ InjectedReset».
  Счётчики не тумблерные: хранятся timestamp'ы последних провалов на порт,
  окно скользящее.

Стратегический негативный вердикт выдаётся при появлении нового свидетельства
и **защёлкивается** до TTL 1 ч; на каждом событии не пересчитывается. Healthy
может быть вытеснен только более свежим негативным вердиктом.

**IP-вердикты не защёлкиваются.** `TcpFailing` и `Intercepted` — состояние
скользящего окна 10 мин: пересчитываются при чтении и сами снимаются, когда
окно опустело. Иначе burst 2/4 на общем CDN-адресе замораживал бы обучение на
час после того, как TCP уже здоров. Latch — только у стратегических
негативов (анти-осцилляция).

Поток без наблюдённого SYN-ACK не даёт ни `TlsFailing`, ни `Throttled`:
  обе ветки требуют `synack_seen`. IPv6 pipeline отклоняет на разборе
  (`ParseError::Unsupported`), поэтому в P2-таблицы он не попадает.

32 КиБ серверных байт дают Healthy независимо от серверного alert: данные уже
прошли, поток рабочий. Условие «без alert» относится только к clean FIN.

Бюджет памяти P2 (худший случай, 4096 endpoints): ConnEvidence ≈3.1 МиБ,
StrategyEvidence ≈2.6 МиБ, TcpAttempt ≈0.5 МиБ, SniEvidence ≈1.3 МиБ; всего
≈8 МиБ. Лимиты проверяются тестом.

### События
- P1 уже даёт `SynAck {flow,ttl}`, `Hello {flow,key,strategy}` (FlowKey содержит
  `src_port`), `ServerHello`, `Alert`, `Reset {flow,ttl}`, `Timeout {flow,key}`,
  `Retransmit`, `AppBytes`. Новых полей в них не добавляем.
- P2 добавляет:
  - `ClientPayload { flow }` — клиентские app-data после ServerHello:
    накоплено ≥256 байт **или** пришёл второй отдельный app-data record.
    В TLS 1.3 всё после ServerHello зашифровано (record type 23), поэтому
    Finished (~58–80 Б) — тоже app-data: один такой record payload'ом не
    считается, а 700-байтный запрос или второй record (сжатые HPACK-h2
    заголовки могут быть 120 Б) — считается. Record'ы различаются по TCP
    seq: сегмент, который начинается на границе окна или позже, — новый
    record; перекрывающаяся ретрансмиссия — нет. ClientHello и fake-копии
    службы не в счёт. Иначе preconnect с Finished + FIN дал бы ложный
    Healthy, а таймаут после Finished — ложный Throttled.
    0-RTT early data уходит до ServerHello и в `client_payload` не попадает —
    допустимый false-negative;
  - `ClientCloseFin { flow }` — FIN клиента после ServerHello. FIN до
    ServerHello (Happy Eyeballs отменяет проигравшую попытку) — abort без
    свидетельств; outbound RST — `ClientAbort` независимо от TTL,
    `rst_origin` считается только для входящих;
- `rst_origin` и `client_payload` P2 вычисляет сам из TTL и `FlowTable`;
  `Timeout` несёт `flow`, по которому P2 находит `ConnEvidence` и стратегию.
- `bytes` в evidence — только server→client после hello. Upload (голос,
  файлы) не должен проталкивать заглохший download за 32 КиБ: 40 КиБ от
  клиента + 2 КиБ от сервера при stall — не Healthy, а кандидат в Throttled.
- Поток без наблюдённого SYN/SYN-ACK (служба стартовала при живых соединениях
  браузера) даёт исходы только в `detect.*`: ни TlsFailing, ни TcpFailing из
  него не строятся.

Наблюдения шага 1 в `detect.*` (строковые метрики, без имён доменов):
`detect.client_payload` (первый переход), `detect.client_cert_alert`,
`detect.intercepted`, `detect.healthy`, `detect.throttled`,
`detect.tls_failing`, `detect.injected_reset`, `detect.local_reset`
(local-RST вердикта не даёт, только наблюдение) и `detect.late_event`
(приращение на prune).

## Выбор и память

Приоритет: конфиг > свежий вердикт > ранг 24 ч > порядок конфига.
Hard-pin = правило с единственным кандидатом: смена невозможна, свежий вердикт
не выбирает стратегию вне `strategy_candidates`. Per-rule opt-out от learning —
в схему P4, не в P2.

- Негативный вердикт `(хост, IP, стратегия)` банит стратегию на TTL 1 ч —
  анти-осцилляция; ранг не воскрешает. Бан хранится по `(IP, стратегия)`:
  вердикт, увиденный на одном адресе CDN, не глушит кандидата на других.
  IP-вердикты (`TcpFailing`, `Intercepted`) стратегию не банят, только глушат
  смену через `tcp_phase`/guard.
- `learned-state.json` в `%ProgramData%\AdaptiveDPI`: атомарная замена,
  единственный писатель (служба), debounce 30–60 с, flush на stop. CLI только
  читает; второй инстанс не затирает.
- `config_fingerprint` = FNV-1a(байты трёх конфигов + `PROFILE_VERSION`).
  `PROFILE_VERSION` — константа кода, бампается при любом изменении поведения
  стратегии. Mismatch → stale priors, мгновенное применение запрещено до
  свежих пассивных свидетельств. Тест «смена PROFILE_VERSION → stale priors» —
  в P2.
- Часы: окна монотонные; persisted timestamp из будущего (>5 мин) выбрасывается;
  из прошлого старше TTL — stale. Prune до лимитов P1 при сохранении.

## Shadow-режим

Селекция считается, но не применяется; opt-in сохраняется. Каждое
«would-switch» пишется в лог/status: кандидат, причина, evidence, остаток
бюджета. Запись появляется только когда смена была бы применена (dwell
прошёл и бюджет позволяет); изменение любого поля поднимает generation
status, а бан пересчитывает would-switch сразу, не дожидаясь следующего
handshake. Это измеримая приёмка «ложных смен не больше, чем сейчас» и baseline
для soak P4.

## Порядок работы (гейт на каждом шаге)

1. **Модель и события.** ConnEvidence/StrategyEvidence/TcpAttempt/SniEvidence,
   ClientPayload/ClientCloseFin, фикстуры на каждое ограничение P1. Без
   решений — только данные и тесты.
2. **Движок вердиктов.** Все правила выше + корпуса RST/server/injector/unknown,
   timeout, троттлинг, blackhole, captive, clean close. A↔B ещё нет.
3. **Shadow-селекция.** Would-switch в лог/status, корпус A↔B, бюджеты 6/ч и
   cooldown 60 с, проверка «не возвращает A».
4. **Персистентность.** `learned-state.json`: round-trip, битый JSON, часы
   назад/вперёд, второй инстанс, fingerprint/`PROFILE_VERSION`, prune.

Тесты пишутся вместе с шагом, а не после персистентности. Каждый шаг — свой
коммит и Hy4→DeepSeek.