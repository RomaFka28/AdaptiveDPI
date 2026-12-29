# Переносимость на arm64

База — локальный 3d15275 и незакоммиченные правки. [Подробности ядра](research/source-audit-core.md), [исходный проект](https://github.com/RomaFka28/AdaptiveDPI). Паритет с текущим удалённым HEAD не подтверждён.

| Модуль | Реализация | Windows | Повторное использование | Замена | Проверка |
|---|---|---|---|---|---|
| adpi-model | DomainName, Ipv4Cidr, FlowKey, PacketAddr | адрес пакета | канонизация, ID | метаданные flow | границы CIDR, регистр, IPv6 |
| adpi-core | classify, rules, flow_table, pipeline, selection, breaker | pipeline ожидает пакеты | RuleCandidates и состояние выбора | адаптер событий, таймеры, атрибуция | replay, cooldown, лимит таблицы |
| adpi-packet | IP, TCP/UDP, TLS, HTTP, QUIC | сырые заголовки | ограниченные парсеры полезных данных | сборка неполного потока | fuzz и обрывы на каждом байте |
| adpi-strategies | TransformPlan, OutPacket | адреса, reinjection | типы параметров, позиции | отдельный план потоков | сравнить байты и наблюдения на проводе |
| adpi-config | schema, validate, store, rollback | locking, замена файлов | TOML, DomainRule | защищённое хранилище macOS | stale lock, сбой записи, symlink |
| adpi-ipc | framing, proto, readiness | транспорт вынесен | версии и статусы | доверенный XPC | чужой клиент, несовпадение версий |
| adpi-win | divert, production/policy, watchdog, hosts_pin, ACL | WinDivert, SCM, DNS, pipes | семантика приоритетов | provider и manager, без hosts pin | direct при отсутствии правил |
| adpi-service | app, shutdown, learned, update | service control, owner | модель переходов | lifecycle расширения, безопасный updater | kill/restart, interrupted update |
| adpi-cli | commands, pipe_transport | named pipe | смысл diagnose и doctor | offline CLI, позже IPC | коды выхода и редактирование логов |
| adpi-setup | payload, install, shortcuts, uninstall | установщик Windows | проверка версии | подписанный app bundle | удаление сохраняет профиль |
| adpi-window | orchestrator, probe, evidence, job, windivert_scm | тестовое окно и управление процессами | сценарии и доказательства | SwiftUI и отдельный lab runner | rollback по таймеру, VoiceOver |

## Контракт возможностей

| Семейство и ID из config/strategies.toml | Решение |
|---|---|
| direct | Единственный производственный результат диагностики. В будущем провайдер отказывается от flow до принятия. |
| tcp_split, split_position, tls_split, http_host_split | unsupported. Границы write не фиксируют TCP-сегменты. Возможный эксперимент требует отдельного ID. |
| tls_record_split | unsupported. Изменение TLS framing требует отдельного анализа совместимости. Прозрачная передача байтов этого не делает. |
| tls_multidisorder, seqovl | unsupported. Нельзя управлять порядком сегментов и SEQ из потока. |
| mss, wssize, tls_split_wssize | unsupported. Нет произвольного контроля SYN, MSS и окна. |
| fake_tls, tls_fake_sni, tls_fake_autottl, tls_fake_badsum, tls_fake_md5 | unsupported. Flow не формирует подложный сегмент с заданными заголовками или контрольной суммой. |
| quic_fake, voice_fake, фрагментация IP | unsupported. Пересылка датаграммы не даёт контроля над пакетным представлением. |
| composite и неизвестные стратегии | unsupported целиком. Не отбрасывать обязательные шаги молча. |

Глобальное исключение приоритетнее точного имени, затем самый специфичный wildcard без apex. Локальное исключение ограничивает своё правило. IPv4 ищется отдельно. Windows-таблица стратегий не активируется. Статус unsupported относится к кандидату, соединение остаётся direct. Нельзя повышать readiness по версии файлов или запуску процесса. Тестовые наблюдения отделять от основной статистики. При ошибке reload сохранять прошлое поколение. Обновления допускаются только с проверенной подписью и проверкой отката версии.
