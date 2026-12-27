//! Узкий фильтр WinDivert, собранный из `ServiceConfig`.
//!
//! MVP обрабатывает исходящий IPv4 TCP 80/443 (порты берутся из конфигурации),
//! а входящие пакеты этих портов нужны только как observer-свидетельство
//! handshake: ServerHello или RST. Поэтому один handle ловит объединение
//! `outbound and tcp.DstPort` и `inbound and tcp.SrcPort`; отдельный handle
//! для входящего трафика не открывается.
//!
//! Opt-in `filter.narrow_inbound` добавляет к входящей ветви тот же предикат
//! payload/SYN/RST/FIN, что и к исходящей: чистый ACK сервера не несёт ни
//! данных, ни MSS, ни handshake-свидетельства и может остаться в драйвере.
//! По умолчанию флаг выключен, и строка фильтра совпадает с прежней
//! байт-в-байт.
//!
//! Фильтр никогда не расширяется сверх того, что разрешает конфигурация, и
//! всегда исключает loopback и impostor-пакеты: такие пакеты должны идти
//! direct, а не попадать в pipeline. Входящие пакеты не трансформируются и не
//! привязываются к flow: pipeline возвращает их в сеть байт-в-байт сразу, а
//! разбор нужен только для исхода handshake. Адаптер хранит копию в pending
//! только для reinject при close, если отправка ещё не подтверждена.
//!
//! QUIC захватывается только по явному opt-in и только как исходящий
//! IPv4 UDP/443 с payload не меньше 1200 байт: короткий UDP и игровой трафик
//! не должны попадать в пользовательский процесс. Отдельный voice-контур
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

/// Предикат исходящего захвата: данные или control-флаги.
const NARROW_OUTBOUND: &str = "(tcp.PayloadLength > 0 or tcp.Syn or tcp.Fin or tcp.Rst)";

/// Предикат входящего захвата при включённом `filter.narrow_inbound`.
///
/// ServerHello и данные приходят с payload, MSS несёт только SYN/SYN-ACK,
/// RST и FIN рвут удержание и закрывают pin. Чистый ACK не участвует ни в
/// одном из этих путей, поэтому его можно не поднимать в пользовательский
/// процесс.
const NARROW_INBOUND: &str = "(tcp.PayloadLength > 0 or tcp.Syn or tcp.Rst or tcp.Fin)";

/// Narrow opt-in QUIC clause.
///
/// Only outbound IPv4 UDP/443 datagrams that can carry a 1200-byte client
/// Initial reach the user process. Short UDP, game traffic and every other UDP
/// port stay in the driver, which is the whole point of the payload-length
/// predicate.
const QUIC_CLAUSE: &str = "udp and udp.DstPort == 443 and udp.PayloadLength >= 1200 and outbound";

/// Discord voice clause over the fixed media port ranges.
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
///   при `filter.narrow_inbound` то же требование добавляется к входящей
///   ветви, а по умолчанию она остаётся широкой;
/// * UDP-ветвь добавляется только когда QUIC полностью включён (оба флага,
///   секция `[quic]` и корректный fake-профиль), и ограничена `outbound`,
///   портом 443 и длиной payload не меньше 1200 байт; voice-ветвь
///   добавляется при полностью включённом голосовом контуре и ограничена
///   портами Discord;
/// * `!loopback` и `!impostor` добавляются всегда;
/// * вырожденная конфигурация даёт фильтр, который не совпадает ни с одним
///   пакетом; пустой список TCP-портов тоже считается вырожденным и никогда
///   не расширяется до «весь TCP».
#[must_use]
pub fn build_filter(config: &ServiceConfig) -> String {
    build_filter_with(config, true, config.filter.narrow_inbound)
}

fn build_filter_with(
    config: &ServiceConfig,
    narrow_outbound: bool,
    narrow_inbound: bool,
) -> String {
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
        transports.push(tcp_clause_with(
            &filter.ports,
            narrow_outbound,
            narrow_inbound,
        ));
    }
    // UDP is captured only for QUIC: the same fully-enabled predicate the
    // runtime policy uses must pass, including a complete fake profile. A lone
    // flag, a missing opt-in or a malformed fake must never widen capture, so
    // it contributes no branch at all.
    if quic_capture_enabled(config) {
        transports.push(QUIC_CLAUSE.to_owned());
    }
    // Voice is a separate branch: it widens UDP capture to the Discord media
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
/// control-флаги. При `narrow_inbound` то же самое требуется от входящего
/// пакета, поэтому чистый ACK сервера не покидает драйвер.
///
/// Чистый ACK не несёт данных и не участвует в классификации, MSS или
/// evidence handshake. Его исключение не меняет сеть: WinDivert просто не
/// изымает пакет из стека. SYN/FIN/RST остаются обязательными: SYN открывает
/// поток и несёт MSS, FIN/RST прерывают удержание.
fn tcp_clause_with(ports: &[u16], narrow_outbound: bool, narrow_inbound: bool) -> String {
    let mut unique: Vec<u16> = Vec::with_capacity(ports.len());
    for port in ports {
        if !unique.contains(port) {
            unique.push(*port);
        }
    }

    // Канонический порядок: одинаковый набор портов всегда даёт одну строку.
    unique.sort_unstable();

    if unique.is_empty() {
        return MATCH_NOTHING.to_owned();
    }

    // Одиночный порт исторически печатается без скобок, набор — в скобках;
    // строка при выключенных флагах остаётся прежней байт-в-байт.
    let (dst, src) = match unique.as_slice() {
        [port] => (
            format!("tcp.DstPort == {port}"),
            format!("tcp.SrcPort == {port}"),
        ),
        _ => {
            let dst: Vec<String> = unique
                .iter()
                .map(|port| format!("tcp.DstPort == {port}"))
                .collect();
            let src: Vec<String> = unique
                .iter()
                .map(|port| format!("tcp.SrcPort == {port}"))
                .collect();
            (
                format!("({})", dst.join(" or ")),
                format!("({})", src.join(" or ")),
            )
        }
    };

    let outbound = if narrow_outbound {
        format!("outbound and {NARROW_OUTBOUND} and {dst}")
    } else {
        format!("outbound and {dst}")
    };
    let inbound = if narrow_inbound {
        format!("inbound and {NARROW_INBOUND} and {src}")
    } else {
        format!("inbound and {src}")
    };

    format!("tcp and (({outbound}) or ({inbound}))")
}

/// Строит прежний широкий фильтр для fallback, если драйвер отверг сужение.
///
/// WinDivert не сообщает, какой именно предикат не принял: повтор открытия с
/// проверенным широким фильтром сохраняет обход вместо тихого отключения
/// захвата. Fallback всегда широкий в обе стороны, включая входящую ветвь,
/// даже когда `filter.narrow_inbound` включён.
#[must_use]
pub fn build_legacy_filter(config: &ServiceConfig) -> String {
    build_filter_with(config, false, false)
}

#[cfg(test)]
mod tests {
    use super::{build_filter, build_legacy_filter};
    use adpi_config::ServiceConfig;

    const INBOUND_NARROW: &str = "(tcp.PayloadLength > 0 or tcp.Syn or tcp.Rst or tcp.Fin)";

    const DEFAULT_FILTER: &str = "ip and tcp and ((outbound and (tcp.PayloadLength > 0 or tcp.Syn or tcp.Fin or tcp.Rst) and (tcp.DstPort == 80 or tcp.DstPort == 443)) or (inbound and (tcp.SrcPort == 80 or tcp.SrcPort == 443))) and !loopback and !impostor";

    const LEGACY_FILTER: &str = "ip and tcp and ((outbound and (tcp.DstPort == 80 or tcp.DstPort == 443)) or (inbound and (tcp.SrcPort == 80 or tcp.SrcPort == 443))) and !loopback and !impostor";

    #[test]
    fn narrow_inbound_is_off_by_default_and_keeps_the_filter_unchanged() {
        let config = ServiceConfig::default();
        assert!(
            !config.filter.narrow_inbound,
            "the inbound narrowing must be opt-in"
        );
        let filter = build_filter(&config);
        assert_eq!(filter, DEFAULT_FILTER);
        assert!(
            !filter.contains(INBOUND_NARROW),
            "a disabled opt-in must not touch the inbound clause: {filter}"
        );
    }

    #[test]
    fn narrow_inbound_adds_the_inbound_predicate_exactly_once() {
        let mut config = ServiceConfig::default();
        config.filter.narrow_inbound = true;
        let filter = build_filter(&config);
        assert_eq!(
            filter.matches(INBOUND_NARROW).count(),
            1,
            "the inbound predicate must appear once: {filter}"
        );
        assert_eq!(
            filter,
            "ip and tcp and ((outbound and (tcp.PayloadLength > 0 or tcp.Syn or tcp.Fin or tcp.Rst) and (tcp.DstPort == 80 or tcp.DstPort == 443)) or (inbound and (tcp.PayloadLength > 0 or tcp.Syn or tcp.Rst or tcp.Fin) and (tcp.SrcPort == 80 or tcp.SrcPort == 443))) and !loopback and !impostor"
        );
    }

    #[test]
    fn narrow_inbound_applies_to_a_single_port() {
        let mut config = ServiceConfig::default();
        config.filter.ports = vec![8443];
        config.filter.narrow_inbound = true;
        assert_eq!(
            build_filter(&config),
            "ip and tcp and ((outbound and (tcp.PayloadLength > 0 or tcp.Syn or tcp.Fin or tcp.Rst) and tcp.DstPort == 8443) or (inbound and (tcp.PayloadLength > 0 or tcp.Syn or tcp.Rst or tcp.Fin) and tcp.SrcPort == 8443)) and !loopback and !impostor"
        );
    }

    #[test]
    fn the_legacy_fallback_stays_wide_when_narrow_inbound_is_on() {
        let mut config = ServiceConfig::default();
        config.filter.narrow_inbound = true;
        let legacy = build_legacy_filter(&config);
        assert_eq!(legacy, LEGACY_FILTER);
        assert!(
            !legacy.contains("PayloadLength"),
            "the driver-rejection fallback must stay the pre-M7 filter: {legacy}"
        );
    }

    #[test]
    fn discord_optional_tcp_ports_produce_deterministic_sorted_filter() {
        let mut sorted_cfg = ServiceConfig::default();
        sorted_cfg.filter.ports = vec![80, 443, 2053, 2083, 2087, 2096, 8443];

        let mut unsorted_cfg = ServiceConfig::default();
        unsorted_cfg.filter.ports = vec![8443, 443, 2096, 80, 2053, 2087, 2083];

        let expected = "ip and tcp and ((outbound and (tcp.PayloadLength > 0 or tcp.Syn or tcp.Fin or tcp.Rst) and (tcp.DstPort == 80 or tcp.DstPort == 443 or tcp.DstPort == 2053 or tcp.DstPort == 2083 or tcp.DstPort == 2087 or tcp.DstPort == 2096 or tcp.DstPort == 8443)) or (inbound and (tcp.SrcPort == 80 or tcp.SrcPort == 443 or tcp.SrcPort == 2053 or tcp.SrcPort == 2083 or tcp.SrcPort == 2087 or tcp.SrcPort == 2096 or tcp.SrcPort == 8443))) and !loopback and !impostor";
        assert_eq!(build_filter(&sorted_cfg), expected);
        assert_eq!(build_filter(&unsorted_cfg), expected);
    }
}
