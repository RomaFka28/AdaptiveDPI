# P2: семантика вердиктов и памяти

Согласовано с владельцем 2026-12-07. Код P2 пишется только под эти правила;
каждое правило имеет фикстуру на harness P1. Раздел «Модель данных P2»
перечисляет, что добавляется в ledger P1, чтобы каждое правило было вычислимо.

## Ключи

- `RuleKey` — **точный хост** (SNI или HTTP Host), не суффиксный шаблон.
  Суффиксное правило только поставляет кандидатов. `(правило, IP)` =
  `(конкретный хост, IP)`; `video.*` и `static.*` на одном адресе не склеиваются.
- `RuleKey::Ipv4` (CIDR) не имеет SNI: TLS-свидетельства для него **не
  используются** (P2 фильтрует их при чтении). Для CIDR остаётся только
  TCP-уровень: SYN/SYN-ACK/connect-RST на адрес.
- `TcpFailing` и `Intercepted` — свойства IP. `TlsFailing`, `InjectedReset`,
  `Throttled`, `Healthy` — свойства `(правило, IP, стратегия)`.
- TCP-фаза адреса хранится отдельно от endpoint (P1) и в endpoint не пишется.
  `TcpFailing` вычисляется в момент решения и глушит смену для всех доменов на
  адресе.

## Вердикты

### Healthy
Одно **завершённое соединение** `(правило, IP, стратегия)`:
`ServerHello` + одно из:
- байты этого соединения после hello ≥ 32 КиБ (порог выше колена троттлинга
  TSPU ~16–20 КиБ), или
- чистое завершение: клиент закрыл поток (FIN/RST после ServerHello) без
  injector-RST и alert.

`ServerHello` без данных — не `Healthy`. «Завершённое соединение» — это
`ConnEvidence`, которое финализируется при новом Hello с другой стратегией,
при исходе, при clean close или при prune. Байты считаются по P1 (без dedup
по seq): порог с запасом, допустимый false-negative.

### TlsFailing
Только соединения с наблюдённым SYN-ACK (иначе это TCP-вина). В окне 10 мин:
≥2 завершённых соединения текущей стратегии на `(правило, IP)` с ≥2 разными
source port; ни одного `Healthy`; есть RST с `rst_origin=server` или таймаут
после hello. Client abort снимает ожидание и pin без вердикта. Молчание и
IPv6 — не свидетельства.

### InjectedReset
Только при уверенной оценке `injector_ttl`:
- `server_ttl` известен и TTL RST **отличается** от него → `injector`;
- TTL RST совпал с `server_ttl` → `server` (настоящий отказ сервера либо fake
  долетел до сервера — важнейший сигнал P3);
- `server_ttl` неизвестен → `unknown`, вердикта нет.

Evidence: `rst_origin = injector | server | unknown`. `server` идёт в
свидетельства `TlsFailing`; `injector` — в `InjectedReset`; `unknown` не даёт
вердикта.

### Throttled
Только позитивное свидетельство stall на завершённом соединении:
`timeout_after_payload` (таймаут после того, как клиент отправил payload) или
исчерпание ретрансмиссий, при байтах этого соединения < 32 КиБ. Никогда не
выводится из отсутствия байтов. В окне 10 мин: ≥2 соединения и ≥2 source port;
одиночный stall — не вердикт.

### TcpFailing
Корреляция по адресу, не счётчик:
- connect-RST учитывается только если в `TcpAttempt` был SYN на том же
  4-tuple, SYN-ACK не наблюдался, а RST пришёл в пределах 10 мин;
- blackhole = `TcpAttempt` исчерпал SYN-ретрансмиссии (≥3 SYN с одним seq или
  ≥12 с без SYN-ACK) — учитывается как отказ.

Порог — **доля** от SYN-попыток адреса в окне: `correlated / attempts ≥ 0.5`
при `attempts ≥ 4`. Поздний RST после `flow_ttl` не имеет коррелированного
`TcpAttempt` и в числитель не входит.

### Intercepted
Свойство IP: ≥4 **разных SNI** на адрес в окне 10 мин, у всех RST/alert и ни
одного ServerHello. Считается по `sni_set` адреса (ограничен 8 хостами).
При срабатывании обучение доменов на адресе приостанавливается.

## Модель данных P2 (добавляется в ledger)

### Per-IP
- `TcpAttempt` по 4-tuple (bounded 4096, TTL 10 мин):
  `syn_seq, syn_count, first_syn, synack_at, rst_at, blackhole`.
  Удаляется после SYN-ACK, connect-RST или payload; ретрансмиссия SYN с тем
  же seq увеличивает `syn_count`, новый seq начинает попытку.
- `sni_set`: ограниченный набор (≤8) конкретных хостов, увиденных на Hello;
  TTL 10 мин; для `Intercepted`.
- `TcpPhaseHealth` (P1): SYN/SYN-ACK/connect-RST в тумблинговом окне 60 с.

### Per-endpoint `(хост, IP)`
- `current: Option<ConnEvidence>` — незавершённое соединение:
  `strategy, src_port, hello_at, bytes, packets, client_payload, rst_origin`.
  Новый Hello с другой стратегией/потоком финализирует предыдущее как
  `Unknown` (если исход не пришёл), тот же поток — обновляет.
- `strategies: HashMap<StrategyId, StrategyEvidence>` (≤8):
  `ok, fail_rst_server, fail_timeout, fail_timeout_after_payload, fail_retransmit,
  alert, abort, clean_close, bytes, packets, ports (≤4), window_start, last_seen`.
  Счётчики окна 10 мин (тумблинговые); `ports` — до 4 разных портов.
- `last_rst_origin`, `last_verdict` — только для status/доказательств.

### События, которых не хватает P1
- `ClientClose { flow }` — FIN/RST клиента после ServerHello (не abort).
- `ClientPayload { flow }` — первый исходящий payload (для timeout-after-payload).
- `SynAck` уже есть; `ConnectReset` несёт 4-tuple для `TcpAttempt`.
- `Reset` дополняется вычисленным `rst_origin`.
- `Hello` дополняется `src_port` (для ≥2 портов).
- `Timeout` несёт `client_payload: bool` и стратегию.

## Выбор и память

Приоритет: конфиг > свежий вердикт > ранг 24 ч > порядок конфига.
Hard-pin = правило с **единственным** кандидатом: свежий вердикт не может
выбрать стратегию вне `strategy_candidates`, а при одном кандидате смена
невозможна.

- Свежий негативный вердикт `(домен, IP, стратегия)` запрещает выбор этой
  стратегии на TTL 1 ч — анти-осцилляция; ранг не воскрешает стратегию со
  свежим провалом. Для IP-вердиктов (`TcpFailing`, `Intercepted`) запрет
  стратегии не создаётся: они глушат смену, но не блокируют конкретную
  стратегию.
- `learned-state.json` в `%ProgramData%\AdaptiveDPI`: атомарная замена,
  единственный писатель (служба), debounce 30–60 с, flush на stop.
  CLI только читает; второй инстанс не затирает файл.
- `config_fingerprint` (FNV-1a от трёх конфиг-файлов) вводится в P2; mismatch →
  записи грузятся как stale priors, мгновенное применение запрещено до свежих
  пассивных свидетельств. P3 бампает fingerprint сменой профиля fake — путь
  покрывается тестом в P2.
- Окна — на монотонных часах. Persisted timestamp из будущего (> skew 5 мин)
  выбрасывается; timestamp из прошлого старше TTL — stale.
- Prune до лимитов P1 при сохранении.

## Shadow-режим

Селекция считается, но не применяется; opt-in сохраняется. Каждое
«would-switch» пишется в лог/status: кандидат, причина, evidence, остаток
бюджета. Это измеримая приёмка «ложных смен не больше, чем сейчас» и baseline
для soak P4.

## Replay-корпуса

- A↔B: A провалилась → B провалилась → селекция не возвращает A до истечения
  вердикта; бюджет 6/ч и cooldown 60 с соблюдаются даже при давлении evidence.
- По типу: RST(server/injector/unknown), timeout, троттлинг, blackhole,
  captive, clean close.
- Каждое известное ограничение P1 — отдельная фикстура: правила должны быть
  робастны к реальной (неидеальной) атрибуции, а не к идеализированным событиям.

## Не трогать в P2

Extras-мьютекс `detect.*` и линейное вытеснение подсказок/фаз — soak P4
покажет, нужны ли изменения.