# AdaptiveDPI — текущий статус (2026-12-13)

Единая точка правды о состоянии кода и живых проверок. Остальные документы ссылаются
сюда; при расхождении верен этот файл.

## HANDOFF (2026-12-10): selection export, следующая проводка

**Где остановились.** Служба после ребута пользователя остановлена (`DEMAND_START`),
soak не идёт. **Новое окно на сборке `312e11b` не запускать**: она не отдаёт поля,
нужные для приёмки. Поднимать службу ради старого окна нельзя; auto-start включается
только после установки новой сборки и закрытия B5.

**Сделано в этой ветке (выборка):**
- `b2fb279` — `DomainTraffic`: раздельные client/server байты после hello, saturating.
- `551c02f` — `TrafficAttribution` (no_hello/unclassified/evicted/idle_gap/ipv6/late_event),
  флаг `saturated`, измеренный ноль отделён от неатрибутированного.
- `bdcfbb0` — ограниченный `TrafficLedger` по ключу `(rule, IP, strategy из evidence)`;
  потери хранятся отдельно от байтов; late/evicted без слота; cap 0; LRU-вытеснение;
  ledger недостижим из selection/verdict.
- `docs/selection-export.md` — семантика трафика и дизайн полного экспорта;
  `docs/testing/soak-sampler.md` — спецификация сэмплера и гейтов;
  `docs/decisions.md` — B1 AAAA, LKG, «без VM», B5, граница `live/`.

**Инварианты (не нарушать):**
- traffic никогда не читается selection/verdict кодом;
- ключ минимум `(host, IP, strategy)`, стратегия из evidence потока, не из текущего selection;
- граница `after_hello` — наблюдённый ServerHello; ClientHello, fake/split/service не считаются;
- измеренный ноль (hello был, байтов нет) ≠ unattributed (с причиной);
- loss reasons не стирают измеренные байты и не приписываются домену из глобальной сводки;
- вытеснение ячейки `TrafficLedger` помечается причиной `Evicted`, а не тихой потерей;
- interactive `SelectionView` остаётся bounded; полные счётчики — в пагинируемом экспорте.

**Следующие коммиты:**
- **A. ConnEvidence → TrafficLedger в packet path** (без изменения selection). Тесты:
  mutation-список (атрибуцию убрали → red; fake/split посчитан → red; pre-hello посчитан → red;
  unattributed как измеренный ноль → red; traffic влияет на candidate → red), replay/e2e parity
  с golden-исходами, CPU-проверка.
- **B. Проекция в `DomainSelection`/`SelectionStatus` + export.** Только чтение счётчиков;
  bounded view, при экспорте все 31 домен.
- Затем suppressions/unknown → paginated export + CLI/sampler → гейты.

**Гейты проверки:** `cargo test --workspace` (три известных падения из-за живой службы:
`adpi-cli contract` ×2, `adpi-win acl_pipe`, `adpi-window adpi_cli_contract`), `cargo clippy
--workspace --all-targets -- -D warnings`, `cargo clippy -p adpi-win --release --lib -- -D warnings`,
`cargo test --workspace --release --no-run`. Ревью: дельта → независимый ревьюер; фикс
сбрасывает счётчик.

**LKG/restore.** `live/lkg-312e11b-elevated` — 27 файлов (оба exe, WinDivert dll/sys, конфиги,
data root, hosts, `sc qc`, `manifest.sha256` на 26 файлов). `live/restore-from-lkg.ps1`
проверен `-DryRun` без elevation (`Manifest OK: 26 file(s) verified`); реальный прогон —
только в maintenance-окне, после установки.

**B5.** `live/agent/request_gate.ps1`: one-shot по SHA-256, TTL 10 мин, done-маркеры в защищённом
`inbox/`, очередь только для локальных read-only действий, `apply` идемпотентен. ACL на `inbox`
применяется при следующем elevated-старте агента; **перед первым `apply` из inbox проверить
`icacls`, что в DACL нет inherited/user-writable ACE, а есть только SYSTEM+Administrators**
(start и apply приходят одним запуском).
Агент запущен (привилегированный; команды — через очередь/inbox с nonce), pending-запросов нет.

**Окружение.** Доступны только Muse Ember и SubQ Savant (ruling 2026-12-13: других ревью-моделей на аккаунте не будет; DeepSeek/Hy4/Beam недоступны).
Это не влияет на код, только на выбор ревьюера.

## Traffic ledger A/B (2026-12-10): закрыто

Шаг A (ConnEvidence -> TrafficLedger в packet path) принят, шаг B (проекция в
DomainSelection/SelectionStatus и пагинируемый `domains list --selection`)
закрыт на `46280d7` двумя чистыми ревью. Live-окно ещё не проводилось.

Реплей CPU (TLS-only, min-of-15, шумная машина; база `ee0f0aa`): normal-корпус
+0.09-0.12 us/пакет; churn-корпус (>4096 потоков, 48k пакетов) после оптимизации
вытеснения +0.02-0.15 us/пакет (пары +0.78/+7.38 мс, медиана ~0.09) против
+0.31-0.33 us/пакет (пары +15.0/+15.9 мс) до неё. Против M7 (3.969 s CPU /
138.4k захватов = 28.7 us CPU на захват) это ~0.3-0.5% в худшей паре, т.е. под
гейтом +1%; live мерит свой знаменатель и решает окончательно.

Память: два ограниченных уровня по 4096 записей (TrafficKey 56 B,
TrafficCell 72 B + строки домена/стратегии), суммарно порядка единиц МБ.
Reason-счётчики не стирают измеренные байты, вытеснение помечается Evicted.
## Репозиторий

- `origin/main = 27e95fd` (2026-12-13): PR #7 «fix(voice): Discord voice on
  the wide high-port range and sync local history» влит squash-мёржем;
  локальная `main` синхронизирована с ним. PR #6 «Data-path v2 milestones
  M0-M9 and live DPI bypass» влит squash-мёржем в 1f5162a. PR #3 — portable
  control plane MVP, PR #4 — WinDivert data path.
- До-squash локальная история отдельной веткой на GitHub не
  сохранена; копия осталась только в reflog локального клона.
- Перед каждым мёржем и перед пушем на GitHub обновлять текстовые документы
  (правило владельца, 2026-12-05).

## Вехи

| Веха | Что закрыто |
|---|---|
| M0 | Безопасный uninstall: выгрузка принадлежащего продукту WinDivert перед удалением файлов |
| M1 | Стратегии v2: семантические позиции сплита (sni/midsld/endhost), модификаторы фейка, fooling |
| M2 | Ограниченный активный подбор: бюджет проб, quarantine, причина последней смены |
| M3 | Opt-in UDP/QUIC: разбор Initial, fake Initial, фрагментация; на тестовом ISP не помогает |
| M4 | Суффиксные (`*.suffix`) и IPv4 CIDR-правила, точный/длиннейший суффикс |
| M5 | multidisorder и seqovl |
| M6 | Типизированная композиция шагов fake → split |
| M7 | Отсечение по числу пакетов (`max_data_packets`, по умолчанию 0) и MSS-сегментация |
| M8 | Удержание и переписывание сегментированного ClientHello: FIFO, лимиты, release по midsld, fail-open, метрики held/released/flushed |
| M9 | Отдельный id `tls_multidisorder`; после живого прогона YouTube, X и Discord на disordered split, GitHub — на `tls_split` |

## P2: атрибуция, вердикты, память (2026-12-08)

Закрыто на `5ab422f` после двух чистых ревью (Hy4 Flash, затем DeepSeek V4.1
Flash: SPEC_COMPLIANT yes, CRITICAL 0, IMPORTANT 0). Семантика —
`docs/p2-semantics.md`.

| Шаг | Что закрыто |
|---|---|
| 1. Модель и события | `ConnEvidence`, `StrategyEvidence` (порт-карты по видам), `TcpAttempt`, `SniEvidence`, `ConnTable`; `ClientPayload`/`ClientCloseFin`/`ClientAbort`; бюджеты таблиц (8 потоков на endpoint, 32768 глобально, TTL 600 с) |
| 2. Вердикты | Healthy (32 КиБ серверных байт или clean FIN), TlsFailing (RST server/unknown после hello или timeout без ServerHello), InjectedReset (≥2 уверенных injector), Throttled (≥2 повтора app-data в 10 с при байтах <32 КиБ), TcpFailing (доля ≥0.5 при ≥4 попытках), Intercepted (certificate-alert на ≥4 SNI с guard'ом свежего Healthy); replay-корпуса в `crates/adpi-core/tests/corpora.rs` |
| 3. Shadow-селекция | Вердиктный бан `(host, IP, стратегия)` на 1 ч; `would_switch` в status (кандидат, причина, evidence, остаток бюджета), применяемое решение не меняется; IP-вердикты глушат проекцию; A↔B не возвращает забаненный A |
| 4. Персистентность | `%ProgramData%\AdaptiveDPI\learned-state.json`: атомарная запись, debounce 45 с, flush на stop, единственный писатель с lock/nonce/heartbeat и перехватом по мёртвому pid; `PROFILE_VERSION` и отпечаток конфигурации; возраст ранга в настенном времени, TTL 24 ч, skew 5 мин |

Известные ограничения:

- `Intercepted` видит только открытый certificate-alert: в TLS 1.3 он зашифрован,
  поэтому вердикт работает для TLS ≤1.2 и captive/MITM с понижением версии.
- IP-вердикты глушат shadow-проекцию; реальные `auto_switch` пути P2 не меняет. С P4 пассивный failover включён по умолчанию через `[learning]`, IP-вердикты также глушат выбор пассивного кандидата.
- Бан хранится в состоянии домена, поэтому соседний хост на том же IP не видит
  бан стратегии (fail-safe направление: shadow недосчитывает).
- Смена `PROFILE_VERSION` обязательна при изменении поведения стратегии: иначе
  сохранённый ранг переживёт смену профиля.

Живой прогон 2026-12-08 (`5ab422f`, чистые данные): x.com, discord.com,
www.youtube.com, github.com — HTTP 200; `detect.client_payload=4`,
`detect.healthy=4`, `detect.hello=4`, `detect.late_event=0`, `fail_open=0`;
`selection.domains[].would_switch` присутствует (null без банов);
`learned-state.json` создан и валиден (version 1, profile 1 — до бампа
PROFILE_VERSION в P3).
Idle CPU 0.16 % одного ядра. С включённым `auto_switch` файл заполнился
четырьмя записями (github/http_host_split и youtube/tls_fake_sni — успех,
x.com и discord/tls_multidisorder — отказ); на x.com и discord adaptive
выбор ушёл на `tls_multidisorder`, и запросы к x.com/discord перестали
проходить (curl 000 — на этой машине это ограничение SChannel, но записи
`learned-state.json` фиксируют именно отказ этих стратегий). Поэтому
`auto_switch` выключен и служба перезапущена: все четыре сайта снова 200.

## P3: экспериментальный отбор fake-параметров (2026-12-08)

Метод и все цифры — `docs/p3-experiments-2026-12-08.md`. Итог:

- `tls_fake_sni`: `repeats` снижены с 6 до **2**; финальная конфигурация
  прошла 30/30 на x.com, 30/30 на discord.com и по 5 рукопожатий на девяти
  других fake-first хостах: t.co, abs.twimg.com, www.x.com, api.x.com,
  pbs.twimg.com, cdn.discordapp.com, media.discordapp.net, gateway.discord.gg,
  remote-auth-gateway.discord.gg. `ttl = 8`, `split_offset = 1` без изменений.
- TTL 3 не прошёл, TTL 4 прошёл; прогоны отличались и числом копий, поэтому
  вывод «подделка обязана дойти до фильтра» — рабочая гипотеза. Джиттер ниже 8
  допустим только при известной дистанции до инжектора.
- Отброшены как нерабочие или бесполезные: `badsum` (0/8), split только по
  `sni` (0/8 на YouTube), `seqovl` (0/8), fake для www.youtube.com (0/10),
  TTL 3 (0/8). Модификаторы `rnd/dupsid/rndsni/tcp_md5/tcp_ts_up/ip_id_zero`
  выигрыша не дали.
- YouTube остаётся на `tls_multidisorder`; `i.ytimg.com` — тоже.
- Браузерная проверка финальной конфигурации: x.com, discord.com и
  youtube.com открылись (заголовки и body страниц), то есть обход работает
  не только для curl.
- `PROFILE_VERSION` поднят 1 → 2: сохранённые ранги P2 от прежнего профиля
  становятся stale и не переносятся. Отказ рангов при первом запуске не
  логируется отдельно — это известное ограничение.

P3 осталось (сознательно не внедрено, решение 2026-12-08 в
`docs/decisions.md`): случайное число копий 2..6, padding валидного
ClientHello, TTL-джиттер по оценкам endpoint. Без измеримого выигрыша или без
безопасной оценки дистанции до инжектора они не включаются.

## P4: пассивный failover по умолчанию (2026-12-08)

- [learning] passive_failover = true для allowlist-правил; auto_switch
  остаётся false. Домен с открытым breaker-ом активной стратегии уходит на
  следующего кандидата на следующем потоке.
- Один эпизод отказов — не больше одной смены; эпизод закрывает успех текущей
  стратегии (включая breaker-only путь), иначе окно 600 с.
- Кандидат со свежим вердиктным баном на этом адресе не выбирается; shadow не
  обещает смену, которую эпизод запрещает.
- [learning] — входная секция и в snapshot не пишется: явный false
  кодируется в [limits].passive_failover (kill-switch, переживает откат),
  дефолтное включение ключа не требует. Таймаут наблюдения handshake (10 с)
  действует только при выключенном auto_switch: в адаптивном режиме остаётся
  flow_ttl, иначе медленный реальный handshake стал бы отказом.
- P5.1 (развёрнуто на живом контуре, сборка `312e11b`; ранее стоял `01c7639`, где поток
  пина делает один проход): `[dns_pin]` получил `refresh_seconds` — сверка
  повторяется с этим интервалом (30 с…1 сутки, 0 — прежний один проход), в
  shipped-конфиге 600. Изменение секции через `config apply` возвращает
  `dns_pin.restart_required`: поток работает по стартовому снимку.
- P5.2 (развёрнуто на живом контуре, сборка `312e11b`): `[dns_pin]` пишет до четырёх A-адресов на имя
  (сортировка, дедупликация), а не только первый. Причина живая:
  `www.linkedin.com` запинился на первый адрес DoH, который не отвечал, хотя
  второй работал. Несколько строк дают клиенту шанс перебрать адреса;
  поведение зависит от клиента и вживую не измерялось, а первым в блоке идёт
  наименьший численно адрес. Лимит имён по-прежнему 8, адресов на имя — 4.
- P5.3a (развёрнуто на живом контуре, сборка `312e11b`): `[dns_pin] verify = true` по умолчанию.
  После записи блока служба делает HTTPS-запрос к каждому запиненному имени
  через этот же блок: сертификат проверяет WinHttp, поэтому имя, чей адрес не
  завершает рукопожатие, снимается обратно в том же проходе и считается
  `failed`. Проба читает только заголовки (большая страница не превращает
  хороший сертификат в отказ) и идёт без системного прокси, иначе имя
  разрешал бы прокси; отмена проверяется между именами, поэтому остановка
  ждёт не дольше одной пробы. Проба одна на имя, а не на адрес. Это защита,
  без которой авто-обнаружение (P5.3b) включать нельзя.
- P5.3b (развёрнуто на живом контуре, сборка `312e11b`): `[dns_pin] auto = true` добавляет к списку
  точные allowlist-домены (wildcard и CIDR пропускаются, дубликаты
  игнорируются, всего не больше 8 имён). По умолчанию выключено, и включать
  его без `verify` нельзя — валидация отвергает такую пару. Список
  раскрывается из стартового снимка, поэтому смена `auto` требует перезапуска;
  при включённых `enabled` и `auto` изменение раскрытия (exact-домен
  добавлен, убран или исключён) тоже требует перезапуска, и `config apply`
  возвращает `dns_pin.restart_required`; изменение, не меняющее раскрытый
  список (например, добавление wildcard allow), предупреждения не даёт.
- P5.5 (развёрнуто на живом контуре, сборка `312e11b`): `[dns_pin] static_hosts = { "name" = "ipv4" }`
  — явные отображения для Smart DNS или закреплённого края CDN. Такие имена
  не сверяются с DoH (оператор задал адрес осознанно), но проходят ту же
  сертификатную проверку, поэтому мёртвое или чужое отображение снимается в
  том же проходе. Карта входит в общий лимит 8 имён и в сигнатуру перезапуска;
  при выключенной секции статические отображения не пишутся (блок снимается),
  а при сбое DoH-имени проход целиком оставляет прежний блок.
- P5.4 (развёрнуто на живом контуре, сборка `312e11b`): `status` отдаёт `dns_pin` — `enabled`, `mode`
  (`periodic` / `one_shot` / `disabled`), `auto`, `verify`, `static_hosts`, список имён, интервал и `last` —
  итог последнего прохода: числа `checked`/`pinned`/`failed`, bool `changed`
  и `at_unix` в секундах Unix. Тот же итог пишет журнал службы (`log-tail`).
  Запись относится к стартовому снимку секции и после `config apply`
  обновится только с перезапуском. Неудачный DoH-ответ всё равно обновляет
  запись (`failed > 0`, `pinned` = 0); не обновляется она только при ошибке
  записи hosts — тогда это видно по возрасту `at_unix` и журналу. Отменённый
  проход (остановка службы) не публикуется вовсе: частичные счётчики не
  заменяют последний честный итог. `adpi-cli status` печатает строки `dns_pin:`
  и `dns_pin_last:` без `--json`.
  Это способ увидеть, что поток пина сделал после старта, без разбора
  журнала.
- Порядок развёртывания P5.1 на уже установленной службе: (1) поставить
  сборку с P5.1 — старая отвергнет `refresh_seconds` как неизвестное поле;
  (2) выполнить `config apply` по каталогу, где в `service.toml` уже есть
  ключ (новый пакетный `config/` или копия с добавленной строкой) — apply
  пишет `active.toml`, а не data-root `service.toml`; (3) перезапустить
  службу, иначе поток продолжит работать по старому снимку. Агент делает
  apply, stop и start одним действием.
- 24-часовой soak идёт с **2026-12-10T00:22:07+07:00** на сборке `312e11b` (P5)
  (`live/soak/soak.jsonl`, сэмпл раз в 60 с, оценка автоматизацией
  `aut_25bd6b25f001HXbO3kAM32Qy4z` в 2026-12-11T00:25). На живом контуре 31
  правило, пин `yt3.ggpht.com` + 4 статических OpenAI, `verify = true`.
  Предыдущее окно от 2026-12-09T09:56 оборвано инцидентом: elevated-агент при
  старте повторил последний `request.json` (`apply`), служба перезапущена в
  2026-12-10T00:20:04+07, счётчики сброшены; окно начато заново, рантайм не
  менялся. До конца soak полный гейт не запускается. Критерии — applied на
  всех сэмплах, ноль сбросов и разрывов, ноль ложных смен, доля смен с успехом
  в следующие 10 мин не ниже baseline (только при сменах), доля Direct не
  растёт, смены/час в бюджете. Адаптивность оценивается отдельным эпизодом;
  это окно доказывает стабильность.
- Фиксы uninstall (payload обновления, артефакты updater, отказ запуска из
  install root) собраны в пакет из `16932ff`, но на живом контуре пока
  `312e11b`: установка пакета останавливает службу и обрывает soak, поэтому
  они приедут со следующей установкой или после окна.
- Живой прогон сразу после установки: applied=true, pipeline=attached,
  auto_switch=false, x.com / www.youtube.com / discord.com / github.com — 200.
- Uninstall до этой сборки падал на `learned-state.json` (служба пишет его
  сама, а список собственных файлов data root его не знал): первый remove
  возвращал install_record и оставлял службу. Имена выученного состояния
  вынесены в `adpi-core::learned` и учитываются при удалении.
- Аварийные `*.tmp`-остатки атомарной записи (learned, config store,
  install.json, `owner.sid`, `windivert.json`) и бэкапы ротации лога больше
  не блокируют remove: uninstall узнаёт ровно те формы имён, которые создают
  его же писатели (`<name>.tmp`, `<name>.tmp-<pid>`,
  `.<name>.<pid>.<stamp>.<seq>.tmp`, `<name>.old.<nonce>`), проверяет
  числовые поля и nonce, удаляет их — включая временные файлы записи драйвера
  из host extras. Артефакты updater в install root (`install.json`, `.update.lock`,
  `.update-backup/`, `.update-staging/`, `.<asset>.<pid>.<seq>.tmp`) и весь
  payload обновления (`adpi-cli.exe`, три TOML, `verify-windivert-package.ps1`)
  и `.<asset>.<pid>.<seq>.old` (его оставляет и прерванный, и завершённый
  self-update, если Windows не отдал образ) uninstall тоже знает и пытается
  удалить; если файл всё же удерживается, ошибка удаления видна оператору, но
  каталог и запись не теряются — повтор остаётся возможным.
  Каталог staging внутри install root фиксирован (`.update-staging`): CLI
  отвергает произвольное имя, потому что uninstall не смог бы его узнать.
  Похожие имена вроде `<name>.bak` или
  `<name>.backup.2026.1.tmp` остаются чужими и по-прежнему останавливают
  удаление.

## Исправление аватарок YouTube (2026-12-08)

- yt3.ggpht.com провайдер отвечает своей кэш-нодой 188.186.154.79 с
  сертификатом *.ertelecom.ru, браузер падал с ERR_CERT_COMMON_NAME_INVALID.
  Это DNS-подмена, а не фильтрация TLS, и пакетным обходом не лечится.
- В shipped-конфиге (репозиторий) [dns_pin] enabled = true,
  hosts = ["yt3.ggpht.com"], refresh_seconds = 600. На сборке того дня
  (`01c7639`; с 2026-12-09 стоит `312e11b`) ключа `refresh_seconds` ещё не
  было: служба сверяла системный ответ с DoH один раз при старте и писала
  точный адрес в hosts; при остановке/удалении блок снимается.
- Проверено: сертификат *.googleusercontent.com (Google Trust Services),
  аватарки yt3.ggpht.com в браузере — HTTP 200, ошибок CERT нет.


## Новые заблокированные сайты (живой эксперимент 2026-12-08)

- Основной способ блокировки у этого провайдера — подмена DNS: для
  `instagram.com`, `www.facebook.com`, `rutracker.org`, `www.medium.com`,
  `bbc.com`, `proton.me`, `soundcloud.com`, `www.linkedin.com` и
  `torproject.org` системный ответ — `188.186.154.88` (узел-заглушка), DoH
  отдаёт настоящие адреса. Поэтому пакетные стратегии без исправления DNS
  бесполезны: клиент вообще не идёт на целевой адрес.
- Проверка по настоящему адресу (`curl --resolve`, мимо системного DNS):
  `rutracker.org` — 301 и полная страница; `www.medium.com` — 403 Cloudflare
  «Attention Required» (не лечится); `instagram.com` и `www.facebook.com` —
  таймаут (диапазоны Meta блокируются по IP).
- С allow-правилом (первый кандидат `tls_fake_sni`) по настоящему адресу:
  `proton.me` — 200, `soundcloud.com` — 200, `www.linkedin.com` — 200;
  `bbc.com` — TLS reset (не помогло), `torproject.org` — таймаут (IP-блок).
- Сквозной сценарий «пин + правило» на системном DNS: `rutracker.org` — 301,
  `proton.me` — 200, `soundcloud.com` — 200; в браузере открылись RuTracker,
  Proton и SoundCloud. Это подтверждает, что связка DNS-пина и стратегии
  работает на новых доменах.
- Ограничение подтверждено живьём: `www.linkedin.com` запинился на первый
  адрес DoH `104.18.41.41`, который не отвечает (таймаут), тогда как
  `130.211.32.14` работал. Пиннинг только первого адреса хрупок — нужен
  P5.2 (несколько A-адресов на имя).
- `telegram.org` — DNS совпадает (149.154.167.99), но TCP не отвечает:
  IP-блок, пакетными средствами не лечится.
- Экспериментальный конфиг лежал в `live/exp-config` (42 правила, 5 пинов) и
  в репозиторий не переносился; после эксперимента контур возвращён к
  штатной конфигурации.

## Конфигурация

- 30 правил в `config/domains.toml`: YouTube и его CDN (11, включая
  `yt3.googleusercontent.com`; исключение — `*.c.youtube.com`, он на упорядоченном
  `tls_split`) начинаются с `tls_multidisorder`; X (7) и Discord (10) — с
  `tls_fake_sni` (живой прогон 2026-12-07: их фильтр собирает любой сплит и
  сбрасывает поток, а поддельный ClientHello проходит);
  `github.com` и `objects.githubusercontent.com` — с `tls_split`.
- `config/strategies.toml`: `tls_split` (позиции `sni`+`midsld`, `disorder=false`) и
  `tls_multidisorder` (те же позиции, `disorder=true`), плюс `tls_fake_sni` и
  `http_host_split`. Доступен opt-in `randomize_split` (по умолчанию выключен):
  сдвигает границу `sni` внутри имени детерминированно по байтам ClientHello.
- Pin-тест `shipped_config_uses_fake_sni_first_for_the_blocked_sites` держит
  состав набора (ровно 30), полные пары кандидатов, `action = allow`, пустые
  exclusions и отсутствие дублей.

## Живой прогон 2026-12-05

- YouTube: страницы и видео открываются, воспроизведение проверено (dQw4w9WgXcQ,
  2560p, ~20 МБ к 46-й секунде).
- X (x.com): лента грузится и листается.
- Discord: страница входа и вход по QR-коду.
- GitHub: не фильтруется, оставлен на `tls_split`.
- Отдельные свежие видео YouTube зависают на SABR-потоке; воспроизводится и без
  обхода — к пакетному обходу не относится.
- Повторный прогон на сборке `3ea155f` (после TFO/flushed/options/randomize/
  status): x.com — лента (7 articles), discord.com — форма входа и QR,
  YouTube — видео играет (readyState 4); `fail_open=0`, `queue_drops=0`,
  `released>0`, `flushed` отсутствует (0), вкладки закрыты.
- Прогон на сборке `c3ebe8d` с суженным захватом (M7 шаг 1): x.com — лента
  (11 articles), discord.com — форма входа и QR, YouTube — видео играет;
  `handshake.success=10`, `fail_open=0`, `queue_drops=0`; status отдаёт
  `selection.domains[].strategies[]`; вкладки закрыты.
- CPU-замер M7 (2026-12-06): 4×50 МБ на вариант, по 2 прогона. Широкий фильтр:
  5.406 и 5.234 s CPU за 15 s (35.5% одного ядра), 207.8k захватов. Суженный:
  3.969 и 3.750 s (25.7%), 138.4k захватов. Разница −27.5% CPU, −33.4% захватов.
- Живой gate auto-switch (2026-12-06): `enable` → 8 доменов, `handshake.success=8`,
  по `tls_multidisorder` attempts/successes 1–2, `success_ppm=100%`, TTFB
  36–84 мс; `disable` → `auto_switch=false`.
- Живая сходимость auto-switch (2026-12-06): временный конфиг `www.youtube.com`
  с кандидатами `[tls_split, tls_multidisorder]`; `tls_split` — 4 попытки,
  0 успехов, quarantine; `tls_multidisorder` — 6/6; `switches=1`, причина
  `breaker_recovery`, активная стратегия переключилась. Затем shipped-конфиг
  version 11, gate выключен.
- Живой A/B `randomize_split` (2026-12-06): config version 2, x.com/discord/
  YouTube открываются (`handshake.success=5`), затем возвращён shipped-конфиг
  (version 3, `applied=true`).

## DNS

- Аватарки YouTube: `yt3.googleusercontent.com` провайдер рвёт по SNI
  (DNS совпадает с DoH, `curl` без обхода — таймаут). Добавлено одно точное
  правило `yt3.googleusercontent.com` → `tls_multidisorder`. Проверено на
  установке, где wildcard уже отсутствует (30 правил в сервисном конфиге):
  `curl` 200 за 0.44 с, в браузере 2/2 аватарки; `lh3.googleusercontent.com`
  без отдельного правила отвечает 400 за 0.31 с, то есть TLS проходит.
  Wildcard на весь `*.googleusercontent.com` сознательно не добавлялся:
  семейство включает Photos/Blogger/Drive, а disordered-сплит на
  незаблокированном узле уже давал RST (прецедент `*.c.youtube.com`).
- `adpi-cli dns check <domain>` — read-only сравнение системного резолвера и
  DoH; `gemini.google.com` даёт `dns_blocked` (system NXDOMAIN/NODATA или
  sinkhole 0.0.0.0/127.x, DoH 8 адресов). DNS wire codec и DoH-клиент покрыты
  тестами.
- Смена системного DNS оставлена live-инструментом привилегированного агента
  (preflight, backup, watchdog-откат 30 с), не входит в релизный пакет.
  Проверено: с `1.1.1.1` Gemini открывается, затем DNS возвращается к
  провайдеру.
- `[dns_pin]` (служба) — закрепление адресов для имён, которые
  провайдер отвечает своей кэш-нодой. Служба сверяет системный ответ с DoH
  (`dns.google`) для имён из списка (до 8) и пишет в `hosts` отмеченный блок
  только там, где ответы не совпали; при `refresh_seconds > 0` сверка
  повторяется с этим интервалом (до суток), при остановке и удалении блок
  снимается. Пример: `yt3.ggpht.com` → 188.186.154.79 (Эр-Телеком) с
  сертификатом `*.ertelecom.ru`, аватарки падают с
  `ERR_CERT_COMMON_NAME_INVALID`; DoH отдаёт адрес Google, пиннинг его лечит.
  Пакетные стратегии тут бесполезны: TCP уже идёт на чужой адрес.
- Перехват 53 и DoT не делаем: риск для packet path и слабая защита от
  блокировки 853.

## Проверки и гейты

- `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
  `cargo test --workspace --locked` — зелёные при остановленной службе
  (2026-12-05, после коммитов до `3ea155f`).
- GitHub CI на PR #6 и на main: fmt, clippy, MSRV 1.83, test, live-mode, build
  gnu/msvc — зелёные.
- Ревью: A (тесты/доки) и B (конфиг без поведения) — один SubQ по дельте;
  C (рантайм-конфиг/код) — SubQ до чистого, затем Muse Ember на том же
  коммите (ruling 2026-12-13).

## Живая процедура (кратко)

1. `powershell -File live\build-live-pkg.ps1` — пакет из текущего main.
2. `powershell -File live\preflight-package.ps1` — хеши и `config validate`.
3. `live\adpi-control.bat`: `4` (stop+remove, дважды) → `1` (install/start) → `2` (status)
   → `6` (smoke). Браузерная проверка: x.com, discord.com, YouTube.
4. Либо привилегированный агент `live\agent\agent.ps1` (status/smoke/start/stop/
   install/remove/apply) — запросы через `live\agent\request.json`.

Ожидаемо: `state=running`, `pipeline=attached`, `applied=True`, `fail_open=0`.
`curl` через Windows SChannel на x.com/discord.com даёт `000` даже когда браузер
работает — это ограничение curl, не индикатор обхода.

## Открытые долги

1. M7 perf: шаг 1 сделан и измерен. На нагрузке 4×50 МБ (2 прогона на
   вариант) CPU службы 5.32 → 3.86 s за 15 s (−27.5%), захватов 207.8k → 138.4k
   (−33.4%); `fail_open=0`, `queue_drops=0`, x.com/discord/YouTube работают.
   Шаг 2 (сужение входящих) отложен владельцем 2026-12-06: риск для
   MSS/ServerHello/RST перевешивает выигрыш.

Status/selection отдаёт по каждому домену `strategies[]`: `attempts`,
`successes`, `success_ppm`, `ttfb_micros` (EWMA handshake-задержки) и
`strategies_truncated` (не более 8 стратегий на домен). В production-пути
исходы пишутся только при включённом auto-switch (SelectorController гейтит);
прямые вызовы `Selector::record_success/record_failure` пишут всегда. Счётчики
переживают смену стратегии.

## Стратегии: opt-in параметры (2026-12-06)

Добавлены по мотивам zapret 2.0. Кроме `[voice]`, выключены по умолчанию и
shipped-профиль не меняют:

- `split_positions` принимает сдвиг от базовой точки: `sld+3`, `midsld-1`,
  `endhost-1` (модуль до 64); новая база `sld` — начало метки второго уровня.
  Сдвиг, выводящий границу за payload, оставляет сегмент целым (direct).
- `ip_id_zero = true` у `tls_fake_sni` обнуляет IPv4 Identification поддельных
  копий; настоящий сегмент и его split-выходы сохраняют исходный ID.
- `badsum = true` у `tls_fake_sni` портит TCP-контрольную сумму подделки:
  DPI видит сегмент, получатель отбрасывает его как битый; IP-сумма и реальный
  сегмент не меняются.
- `[voice]` включает обход Discord voice и включён в shipped-конфиге:
  захват исходящего UDP `19294-19344` и `50000-65535`; фейки (QUIC v1 Initial,
  6 копий) уходят только перед discovery/STUN-пакетом, медиа идёт direct. TTL
  и IPv4 Identification копируются у оригинала, сам пакет не меняется.
  Требует `filter.udp = true` и IPv4-only. Живой прогон: голос поднялся на
  ТСПУ-провайдере. 2026-12-12: диапазон расширен с `50000-50100` до `50000-65535`
  (сервер назначает порт во всём высоком диапазоне; узкий диапазон пропускал
  половину серверов, клиент висел на «Подключение к RTC»).

- `filter.narrow_inbound = true` не поднимает входящие чистые ACK в user
  space (`tcp.PayloadLength > 0 or tcp.Syn or tcp.Rst or tcp.Fin`); ServerHello,
  MSS из SYN и RST/FIN остаются. По умолчанию выключено: замер 3×50 МБ дал
  медианы 14.53 % (off) и 14.14 % (on) одного ядра — разница в пределах шума,
  выигрыш не подтверждён.

Minor'ы M8 закрыты: TFO SYN+payload не удерживается; `flushed` считает только
fail-open флаш; `count_fail_open` учитывает исход после фактической доставки;
options при disorder остаются на первом выданном сегменте; doc в `mss.rs`
исправлен; клиентский MSS намеренно не запоминается (см. `flow_table.rs`).

## Производительность (2026-12-07)

Пять изменений в горячем пути, все — без изменения поведения:

- контрольные суммы и FNV считаются 8-байтовыми полосами (`u128`-аккумулятор,
  иначе теряются переносы; FNV нельзя свернуть через `P^8` — чередуются XOR и
  умножение). Standalone: 1500 B 224 → 74 нс, 64 KB 9.8 → 3.0 мкс;
  `packet_seed` фейка считается один раз на план, а не на копию;
- метрики: `CounterId` + `[AtomicU64]` вместо мьютекса и `String` на инкремент,
  имена и снимок сохранены, незнакомые имена — в extras-карте;
- стратегии: `Vec<Arc<Strategy>>` + индекс по id, pinned-поток держит `Arc`
  старого профиля (семантика swap сохранена);
- `PacketRecord` хранит байты в `Arc<Vec<u8>>` с `bytes_mut()`/`Arc::make_mut`:
  клоны в очереди и плане больше не копируют MTU;
- `pipeline.delivery.dropped` считает брошенную очередь при закрытом handle;
  busy-loop после успешного close устранён.

## Пассивный ledger (2026-12-07, P1)

- `crates/adpi-core/src/health.rs`: ограниченный ledger. Исходы после
  классификации ключуются `(правило, IPv4)`; TCP-фаза до неё живёт по адресу
  тумблинговым окном 60 с (SYN, SYN-ACK, connect-RST). Фаза не копируется в
  endpoint, поэтому домены на общем CDN-адресе не наследуют чужие TCP-отказы.
- Подсказка потока (120 с) хранит SYN-ACK TTL и буфер байт/пакетов после
  ClientHello; признак классификации живёт 600 с и переживает подсказку.
  Timeout и retransmit несут ключ правила, поэтому доходят до endpoint и после
  истечения подсказки; поздние reset и alert находят endpoint через
  классификацию.
- RST считается отказом TCP только до первого payload (новый
  `FlowEntry::has_payload`, выставляется и при флаше удержанного ClientHello).
  RST на установленном, но неклассифицированном потоке идёт в
  `detect.rst_unclassified` и не попадает в фазу.
- Горячий путь не клонирует `RuleKey`: `has_hello` — bool-поиск, вызывается
  только на входящий RST; байты копятся в подсказке.
- Счётчики `detect.*` перечислены в `docs/spec.md` §8. TTL-оценки
  (`server_ttl` из SYN-ACK, `injector_ttl` из RST, хопы 64/128) лежат в
  ledger и готовы для P3.
- Живьём: x.com, discord.com, youtube.com, github.com — 200; `detect.*`
  растут, простой CPU 0.31–0.94 % одного ядра.
- Известные ограничения (вход для P2): байты потока, простоявшего дольше
  120 с, не приписываются endpoint; ретрансмиссии завышают
  `bytes_after_hello`; поздний RST после `flow_ttl` может попасть в фазу;
  `detect.*` идут через extras-карту метрик (мьютекс на событие); вытеснение
  подсказок/фаз линейное при переполнении.

## Пересборка TLS и passive failover (2026-12-07)

- Пересобранный ClientHello (Chrome с post-quantum key share, больше MSS):
  `tls_fake_sni` и composite больше не уходят в fail-open. Подделки строятся из
  первого сегмента (seq = origin, impostor), реальные куски — по своему
  захваченному сегменту (ACK/window/flags, options только на первом, PSH на
  логически последнем куске записи или на хвосте). Replay-корпус
  `trailing_record_segmented_tls_allowed` теперь reassembled+transformed.
- Хвост после первой TLS-записи (early data или вторая запись) выпускается
  неизменным куском `seq = origin + длина записи`; при длине больше MSS штатный
  шаг дробит его с сохранением байтов и sequence. Метрика
  `pipeline.reassembly.tail_bytes` считает хвост один раз при принятии плана.
- Passive failover (с 2026-12-08 по умолчанию включён через
  [learning] passive_failover = true; [limits] passive_failover оставлен как
  входной kill-switch и запись в snapshot): при открытом
  breaker'е текущей стратегии домен переходит на первый кандидат с Closed
  breaker'ом, без проб и сравнения оценок. Пишутся только breaker-исходы;
  `StrategyScore` и глобальный breaker не трогаются. `limits.passive_failover_timeout_secs`
  (default 10) ограничивает ожидание ServerHello для наблюдаемых TLS-пинов:
  без него отказ появлялся только через `flow_ttl` (120 с). Живой прогон:
  `www.youtube.com` с `tls_split` первым — после серии отказов
  `active_strategy=tls_multidisorder`, `last_switch_reason=breaker_failover`,
  `switches=1`, `tls_split` в карантине; страница грузится.

## Обход X и Discord (2026-12-07)

- Живой A/B на закреплённом IP (`curl --resolve`, один и тот же узел, контроль
  `tls_fake_sni` после каждого варианта): `tls_split` и `tls_multidisorder` —
  0/6, в том числе со сплитом внутри имени (`sni+2`) и с `seqovl = 8`;
  `tls_fake_sni` — 9/9 (x.com, www.x.com, api.x.com, t.co, pbs.twimg.com,
  discord.com, gateway.discord.gg). Сплит без подделки этот фильтр собирает
  и рвёт: имя остаётся целиком во втором сегменте (сплит на старте SNI) или
  делится на два обрывка (сплит внутри имени), и оба варианта не проходят.
  Работает только поддельный ClientHello с чужим SNI — на тестовом ISP.
- `seqovl` в текущей реализации не может спрятать SNI: второй кусок начинается
  на N байт раньше границы и снова содержит всё имя целиком, поэтому параметр
  бесполезен против SNI-фильтра (подтверждено 0/6 живьём).
- Поэтому у X, Discord, `t.co` и `*.twimg.com` первым кандидатом стал
  `tls_fake_sni`, вторым — `tls_multidisorder`. Адаптивной смены в
  shipped-конфиге нет: `auto_switch` выключен, но `passive_failover` включён
  по умолчанию через `[learning]`, поэтому запасной кандидат включается при
  открытом breaker'е. YouTube не трогали:
  `tls_multidisorder` там работает.
- Внешний шум: IP X периодически блокируют на уровне TCP — проверено с
  остановленной службой (`example.com` 200, `x.com` SYN-timeout), поэтому все
  сравнения делались на одном закреплённом IP с контролем.

## Релиз

Релиз `v0.1.0` опубликован (2026-12-06, 9 ассетов, подпись release.json
принята закреплённым ключом); `adpi update` подключён к SCM, WinHTTP transport и
P-256 verifier. Репозиторий приватный, поэтому updater читает релиз только с токеном:
`ADPI_UPDATE_TOKEN` уходит на `api.github.com` и `github.com`, манифест и ассеты
скачиваются через API-маршрут `/releases/assets/<id>` (`Accept: octet-stream`),
подпись и SHA-256 проверяются как раньше. Проверено: `adpi update --check --json`
→ `{"available":"0.1.0"}`. Публикация в `scripts/release.ps1` по-прежнему
отключена, остальные гейты чеклиста открыты. См. `docs/release-checklist.md`.

## Разрез installer_windows (2026-12-09)

Файл `crates/adpi-win/src/installer_windows.rs` вырос до 6555 строк; он разрезан
на фасад (318 строк: объявления модулей, ре-экспорты, два `cfg(test)`-модуля)
и 13 подмодулей: `security`, `event_log`, `win32`, `path`, `powershell`,
`sha256`, `trust_anchor`, `staging`, `package`, `record`, `install`, `uninstall`,
`host`. Переносы тел механические: менялись только видимость (`pub(super)` для
вызовов из родителя), импорты и пути `include_str!`; поведение и публичные пути
сохранены. `adpi-win` зелёный (158 lib, 16 `installer_windows`, 85
`installer_windivert`), release lib clippy чист. На живом контуре остаётся
`312e11b` (см. выше): это refactor без изменения рантайма.

## Карта документов

- `docs/spec.md` — спецификация продукта и контрактов.
- `docs/decisions.md` — журнал решений (ADR-уровень).
- `docs/adr/0001-windivert-binding.md` — ADR по биндингу WinDivert.
- `docs/security-review.md` — исторический аудит безопасности (2026-11-29), не поддерживается; текущее состояние — этот файл.
- `PROGRESS.md` — исторический журнал состояния (2026-12-05), не поддерживается; текущее состояние — этот файл.
- `docs/rollback.md`, `docs/config-recovery.md` — откат и восстановление.
- `docs/backlog.md` — что закрыто, что осталось, что вне рамок.
- `docs/release-notes.md`, `docs/release-checklist.md` — релиз.
- `docs/testing/*` — control plane, live-runbook, окно обслуживания.
