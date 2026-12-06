//! Узкий фильтр WinDivert, собранный из `ServiceConfig`.
//!
//! MVP обрабатывает исходящий IPv4 TCP 80/443 (порты берутся из конфигурации),
//! а входящие пакеты этих портов нужны только как observer-свидетельство
//! handshake: ServerHello или RST. Поэтому один handle ловит объединение
//! `outbound and tcp.DstPort` и `inbound and tcp.SrcPort`; отдельный handle
//! для входящего трафика не открывается.
//!
//! Фильтр никогда не расширяется сверх того, что разрешает конфигурация, и
//! всегда исключает loopback и impostor-пакеты: такие пакеты должны идти
//! direct, а не попадать в pipeline. Входящие пакеты не трансформируются и не
//! привязываются к flow: pipeline возвращает их в сеть байт-в-байт сразу, а
//! разбор нужен только для исхода handshake. Адаптер хранит копию в pending
//! только для reinject при close, если отправка ещё не подтверждена.
//!
//! UDP/QUIC захватывается только по явному opt-in и только как исходящий
//! IPv4 UDP/443 с payload не меньше 1200 байт: короткий UDP и игровой трафик
//! не должны попадать в пользовательский процесс. Отдельный opt-in voice
//! добавляет исходящий UDP только на фиксированных портах Discord.
//!
//! Фильтр не полагается на то, что конфигурация уже прошла `validate_bundle`:
//! `build_filter` принимает любое значение и в вырожденном случае строит
//! противоречие, а не широкий захват. Валидация — отдельный шаг `adpi-config`,
//! и её отказ не должен превращаться в «захватить всё».
//!
//! Строка намеренно строится детерминированно (порядок семейств, транспортов и
//! предикатов фиксирован), чтобы её можно было сравнивать в тестах и в
//! диагностике сервиса.

use adpi_config::{quic_capture_enabled, voice_capture_enabled, ServiceConfig};
use adpi_strategies::voice_fake::VOICE_PORT_RANGES;

/// Фильтр-противоречие для вырожденной конфигурации.
///
/// `ip` в WinDivert означает только IPv4, поэтому `ip and ipv6` не совпадает
/// ни с одним пакетом. Это безопаснее, чем выпустить фильтр без ограничений.
const MATCH_NOTHING: &str = "ip and ipv6";

/// Narrow opt-in QUIC clause.
///
/// Only outbound IPv4 UDP/443 datagrams that can carry a 1200-byte client
/// Initial reach the user process. Short UDP, game traffic and every other UDP
/// port stay in the driver, which is the whole point of the payload-length
/// predicate.
const QUIC_CLAUSE: &str = "udp and udp.DstPort == 443 and udp.PayloadLength >= 1200 and outbound";

/// Opt-in Discord voice clause over the fixed media port ranges.
///
/// Only outbound datagrams whose destination falls inside the Discord voice
/// ranges reach the user process; every other UDP port stays in the driver.
/// The predicate is derived from the shared constants so the filter and the
/// strategy cannot drift apart.
fn voice_clause() -> String {
    let ranges: Vec<String> = VOICE_PORT_RANGES
        .iter()
        .map(|(first, last)| format!("(udp.DstPort >= {first} and udp.DstPort <= {last})"))
        .collect();
    format!("udp and outbound and ({})", ranges.join(" or "))
}

/// Строит ANSI-фильтр WinDivert из `ServiceConfig`.
///
/// Правила:
///
/// * семейство адресов берётся из `filter.ipv4`/`filter.ipv6`;
/// * TCP-ветвь — объединение `outbound` и `inbound and tcp.SrcPort` по одним
///   и тем же портам конфигурации. Исходящая часть дополнительно требует
///   payload или SYN/FIN/RST, поэтому чистые ACK не покидают драйвер;
/// * UDP-ветвь добавляется только когда QUIC полностью включён (оба флага,
///   секция `[quic]` и корректный fake-профиль), и ограничена `outbound`,
///   портом 443 и длиной payload не меньше 1200 байт;
/// * `!loopback` и `!impostor` добавляются всегда;
/// * вырожденная конфигурация даёт фильтр, который не совпадает ни с одним
///   пакетом; пустой список TCP-портов тоже считается вырожденным и никогда
///   не расширяется до «весь TCP».
#[must_use]
pub fn build_filter(config: &ServiceConfig) -> String {
    build_filter_with(config, true)
}

fn build_filter_with(config: &ServiceConfig, narrow_outbound: bool) -> String {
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
        transports.push(tcp_clause_with(&filter.ports, narrow_outbound));
    }
    // UDP is captured only for QUIC: the same fully-enabled predicate the
    // runtime policy uses must pass, including a complete fake profile. A lone
    // flag, a missing opt-in or a malformed fake must never widen capture, so
    // it contributes no branch at all.
    if quic_capture_enabled(config) {
        transports.push(QUIC_CLAUSE.to_owned());
    }
    // Voice is a separate opt-in: it widens UDP capture to the Discord media
    // ranges only when the section, the filter switch and the fake profile all
    // agree, so a lone flag never widens capture.
    if voice_capture_enabled(config) {
        transports.push(voice_clause());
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

/// Строит TCP-ветвь: исходящий DstPort плюс входящий SrcPort.
///
/// Пустой список портов не означает «любой TCP-порт»: такая ветвь вернула бы
/// весь TCP в обход конфигурации, поэтому она вырождается в противоречие.
///
/// Входящая ветвь нужна только observer'у handshake; она не разрешает
/// трансформацию входящего пакета и не создаёт pin.
///
/// При `narrow_outbound` исходящий захват дополнительно требует payload или
/// control-флаги.
///
/// Чистый ACK не несёт данных и не участвует в классификации, MSS или
/// evidence handshake. Его исключение не меняет сеть: WinDivert просто не
/// изымает пакет из стека. SYN/FIN/RST остаются обязательными: SYN открывает
/// поток и несёт MSS, FIN/RST прерывают удержание.
fn tcp_clause_with(ports: &[u16], narrow_outbound: bool) -> String {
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
        [port] if narrow_outbound => format!(
            "tcp and ((outbound and (tcp.PayloadLength > 0 or tcp.Syn or tcp.Fin or tcp.Rst) and tcp.DstPort == {port}) or (inbound and tcp.SrcPort == {port}))"
        ),
        [port] => format!(
            "tcp and ((outbound and tcp.DstPort == {port}) or (inbound and tcp.SrcPort == {port}))"
        ),
        many if narrow_outbound => {
            let outbound: Vec<String> = many
                .iter()
                .map(|port| format!("tcp.DstPort == {port}"))
                .collect();
            let inbound: Vec<String> = many
                .iter()
                .map(|port| format!("tcp.SrcPort == {port}"))
                .collect();
            format!(
                "tcp and ((outbound and (tcp.PayloadLength > 0 or tcp.Syn or tcp.Fin or tcp.Rst) and ({})) or (inbound and ({})))",
                outbound.join(" or "),
                inbound.join(" or ")
            )
        }
        many => {
            let outbound: Vec<String> = many
                .iter()
                .map(|port| format!("tcp.DstPort == {port}"))
                .collect();
            let inbound: Vec<String> = many
                .iter()
                .map(|port| format!("tcp.SrcPort == {port}"))
                .collect();
            format!(
                "tcp and ((outbound and ({})) or (inbound and ({})))",
                outbound.join(" or "),
                inbound.join(" or ")
            )
        }
    }
}

/// Строит прежний широкий фильтр для fallback, если драйвер отверг сужение.
///
/// WinDivert не сообщает, какой именно предикат не принял: повтор открытия с
/// проверенным широким фильтром сохраняет обход вместо тихого отключения
/// захвата.
#[must_use]
pub fn build_legacy_filter(config: &ServiceConfig) -> String {
    build_filter_with(config, false)
}
