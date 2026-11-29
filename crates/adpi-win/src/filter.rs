//! Узкий фильтр WinDivert, собранный из `ServiceConfig`.
//!
//! MVP перехватывает только исходящий IPv4 TCP 80/443 (порты берутся из
//! конфигурации). Фильтр никогда не расширяется сверх того, что разрешает
//! конфигурация, и всегда исключает loopback и impostor-пакеты: такие пакеты
//! должны идти direct, а не попадать в pipeline.
//!
//! `outbound` сужает захват до пакетов, которые pipeline действительно
//! обрабатывает: входящий пакет адаптер всё равно вернул бы в сеть без
//! обработки, но WinDivert сначала изъял бы его из обычного пути. Это не
//! меняет, какие пакеты трансформируются, и уменьшает поверхность перехвата.
//!
//! Фильтр не полагается на то, что конфигурация уже прошла `validate_bundle`:
//! `build_filter` принимает любое значение и в вырожденном случае строит
//! противоречие, а не широкий захват. Валидация — отдельный шаг `adpi-config`,
//! и её отказ не должен превращаться в «захватить всё».
//!
//! Строка намеренно строится детерминированно (порядок семейств, транспортов и
//! предикатов фиксирован), чтобы её можно было сравнивать в тестах и в
//! диагностике сервиса.

use adpi_config::ServiceConfig;

/// Фильтр-противоречие для вырожденной конфигурации.
///
/// `ip` в WinDivert означает только IPv4, поэтому `ip and ipv6` не совпадает
/// ни с одним пакетом. Это безопаснее, чем выпустить фильтр без ограничений.
const MATCH_NOTHING: &str = "ip and ipv6";

/// Строит ANSI-фильтр WinDivert из `ServiceConfig`.
///
/// Правила:
///
/// * семейство адресов берётся из `filter.ipv4`/`filter.ipv6`;
/// * транспортные ветви — `filter.tcp` с портами, `filter.udp` и
///   `filter.quic` (UDP/443);
/// * `outbound`, `!loopback` и `!impostor` добавляются всегда:
///   только исходящий пакет может быть трансформирован, остальные уходят
///   direct;
/// * вырожденная конфигурация даёт фильтр, который не совпадает ни с одним
///   пакетом; пустой список TCP-портов тоже считается вырожденным и никогда
///   не расширяется до «весь TCP».
#[must_use]
pub fn build_filter(config: &ServiceConfig) -> String {
    let filter = &config.filter;
    let mut clauses: Vec<String> = Vec::new();

    let mut families: Vec<&str> = Vec::new();
    if filter.ipv4 {
        families.push("ip");
    }
    if filter.ipv6 {
        families.push("ipv6");
    }

    let mut transports: Vec<String> = Vec::new();
    if filter.tcp {
        transports.push(tcp_clause(&filter.ports));
    }
    if filter.udp {
        transports.push("udp".to_owned());
    }
    if filter.quic {
        transports.push("udp and udp.DstPort == 443".to_owned());
    }

    clauses.push(if families.is_empty() {
        MATCH_NOTHING.to_owned()
    } else {
        group(&families)
    });
    clauses.push(if transports.is_empty() {
        MATCH_NOTHING.to_owned()
    } else {
        group(&transports)
    });

    clauses.push("outbound".to_owned());
    clauses.push("!loopback".to_owned());
    clauses.push("!impostor".to_owned());
    clauses.join(" and ")
}

/// Собирает ветви через `or` и добавляет скобки, когда ветвей больше одной.
///
/// Составная ветвь (содержит `and`) оборачивается в скобки отдельно, иначе
/// приоритет `and` над `or` исказил бы фильтр.
fn group<S: AsRef<str>>(terms: &[S]) -> String {
    if terms.len() == 1 {
        return terms[0].as_ref().to_owned();
    }
    let branches: Vec<String> = terms
        .iter()
        .map(|term| {
            let text = term.as_ref();
            if text.contains(" and ") {
                format!("({text})")
            } else {
                text.to_owned()
            }
        })
        .collect();
    format!("({})", branches.join(" or "))
}

/// Строит ветвь TCP: порт назначения из конфигурации, без дублей.
///
/// Пустой список портов не означает «любой TCP-порт»: такая ветвь вернула бы
/// весь TCP в обход конфигурации, поэтому она вырождается в противоречие.
fn tcp_clause(ports: &[u16]) -> String {
    let mut unique: Vec<u16> = Vec::with_capacity(ports.len());
    for port in ports {
        if !unique.contains(port) {
            unique.push(*port);
        }
    }

    // Канонический порядок: одинаковый набор портов всегда даёт одну строку.
    unique.sort_unstable();

    match unique.as_slice() {
        [] => MATCH_NOTHING.to_owned(),
        [port] => format!("tcp and tcp.DstPort == {port}"),
        many => {
            let branches: Vec<String> = many
                .iter()
                .map(|port| format!("tcp.DstPort == {port}"))
                .collect();
            format!("tcp and ({})", branches.join(" or "))
        }
    }
}
