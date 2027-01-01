//! Packet inspection and held-fragment release helpers for the pipeline.

use super::{
    catch_unwind, fix_ipv4_checksum, fix_tcp_checksum, ApplyContext, AssertUnwindSafe,
    HeldClientHello, HeldRelease, InboundEvidence, OutPacket, OutPacketKind, PacketAddr,
    PacketRecord, PacketView, Strategy, TlsRecordSplitProfile, TransformPlan,
    HANDSHAKE_SERVER_HELLO, MAX_HELD_RELEASE_PIECES, SERVER_HELLO_PREFIX_LEN, TCP_FLAG_FIN,
    TCP_FLAG_PSH, TCP_FLAG_RST, TCP_FLAG_SYN, TCP_MIN_HEADER_LEN, TLS_CONTENT_TYPE_ALERT,
    TLS_CONTENT_TYPE_HANDSHAKE, TLS_RECORD_HEADER_LEN,
};

/// Извлекает bounded handshake-свидетельство из входящего TCP-пакета.
///
/// Разбирается только тип записи и тип handshake-сообщения: RST и начало
/// ServerHello. Тело, сертификаты и ключи не читаются. Любой другой пакет
/// (ACK, данные приложения, обрезанный заголовок) даёт None и остаётся
/// неизвестным direct-трафиком.
pub(super) fn inbound_evidence(packet: &PacketView<'_>) -> Option<InboundEvidence> {
    let tcp = packet.tcp()?;
    if tcp.header.flags & TCP_FLAG_RST != 0 {
        return Some(InboundEvidence::Reset);
    }
    looks_like_server_hello(tcp.payload).then_some(InboundEvidence::ServerHello)
}

/// Возвращает true для начала открытого TLS alert.
///
/// Читается только префикс записи: тип содержимого 21, major-версия 3,
/// minor-версия не выше 4 (TLS 1.3 использует запись 3,3), корректная длина
/// тела 2 и уровень alert 1 или 2. Зашифрованный alert после ServerHello
/// сюда не попадает, и это ожидаемо.
pub(super) fn is_tls_alert(payload: &[u8]) -> bool {
    const TLS_ALERT_BODY_LEN: usize = 2;
    const TLS_HEADER_LEN: usize = 5;
    if payload.len() < TLS_HEADER_LEN + TLS_ALERT_BODY_LEN
        || payload[0] != TLS_CONTENT_TYPE_ALERT
        || payload[1] != 3
        || payload[2] > 4
    {
        return false;
    }
    let record_len = usize::from(u16::from_be_bytes([payload[3], payload[4]]));
    if record_len != TLS_ALERT_BODY_LEN || payload.len() < TLS_HEADER_LEN + record_len {
        return false;
    }
    matches!(payload[TLS_HEADER_LEN], 1 | 2)
}

/// Возвращает true для клиентского fatal certificate-family alert.
///
/// Читается только открытый префикс записи: тип alert, major-версия 3,
/// уровень fatal (2) и описание bad_certificate (42), certificate_expired
/// (45), certificate_unknown (46) или unknown_ca (48). Остальные alert и
/// close_notify не считаются.
pub(super) fn is_client_certificate_alert(payload: &[u8]) -> bool {
    const ALERT_PREFIX_LEN: usize = 7;
    const FATAL_LEVEL: u8 = 2;
    if payload.len() < ALERT_PREFIX_LEN
        || payload[0] != TLS_CONTENT_TYPE_ALERT
        || payload[1] != 3
        || payload[5] != FATAL_LEVEL
    {
        return false;
    }
    let record_len = usize::from(u16::from_be_bytes([payload[3], payload[4]]));
    // Запись должна быть целиком в этом сегменте: первый фрагмент
    // разрезанной записи не должен выглядеть certificate alert.
    record_len >= 2
        && payload.len() >= TLS_RECORD_HEADER_LEN + record_len
        && matches!(payload[6], 42 | 45 | 46 | 48)
}

/// Проверяет начало TLS-записи с handshake-сообщением ServerHello.
///
/// Проверка намеренно ограничена префиксом: ServerHello может быть разрезан
/// на несколько TCP-сегментов, а тело для исхода не нужно. Случайный payload
/// должен совпасть с TLS content type, major version, ненулевой длиной записи
/// и типом ServerHello.
pub(super) fn server_hello_record_total(payload: &[u8]) -> usize {
    debug_assert!(looks_like_server_hello(payload));
    let record_len = u16::from_be_bytes([payload[3], payload[4]]);
    TLS_RECORD_HEADER_LEN + usize::from(record_len)
}

pub(super) fn looks_like_server_hello(payload: &[u8]) -> bool {
    if payload.len() < SERVER_HELLO_PREFIX_LEN {
        return false;
    }
    if payload[0] != TLS_CONTENT_TYPE_HANDSHAKE || payload[1] != 3 {
        return false;
    }
    let record_len = u16::from_be_bytes([payload[3], payload[4]]);
    record_len >= 4 && payload[5] == HANDSHAKE_SERVER_HELLO
}

/// Делит только последний непрерывный фрагмент ClientHello.
///
/// Полная пересборка используется классификатором, но сюда не попадает: иначе
/// strategy.apply повторно отправил бы уже прошедшие TCP-сегменты. TLS payload
/// остаётся побайтово тем же, меняются только TCP-границы и sequence numbers.
pub(super) fn split_final_tcp_fragment(
    packet: &PacketView<'_>,
    split_at: usize,
) -> Option<TransformPlan> {
    let tcp = packet.tcp()?;
    if tcp.header.flags & (TCP_FLAG_SYN | TCP_FLAG_FIN | TCP_FLAG_RST) != 0 {
        return None;
    }
    let payload = packet.tcp_payload()?;
    if split_at == 0 || split_at >= payload.len() {
        return None;
    }
    let seq_offset = u32::try_from(split_at).ok()?;
    let first = rebuild_tcp_payload(
        packet,
        tcp.header.seq,
        tcp.header.flags & !TCP_FLAG_PSH,
        &payload[..split_at],
        true,
    )?;
    let second = rebuild_tcp_payload(
        packet,
        tcp.header.seq.wrapping_add(seq_offset),
        tcp.header.flags,
        &payload[split_at..],
        false,
    )?;
    let address = *packet.addr();

    Some(TransformPlan {
        original: PacketRecord::new(packet.bytes(), address),
        outputs: vec![
            OutPacket {
                bytes: first,
                kind: OutPacketKind::Rewritten,
                address,
                impostor: address.impostor,
            },
            OutPacket {
                bytes: second,
                kind: OutPacketKind::Rewritten,
                address,
                impostor: address.impostor,
            },
        ],
        fake_packets: Vec::new(),
        seq_delta: 0,
    })
}

/// Копирует IPv4/TCP-заголовок и пересобирает один сегмент.
///
/// keep_options сохраняет область TCP-опций исходного пакета; для второго и
/// последующих кусков одного выпущенного потока опции снимаются (B11), чтобы
/// они не повторялись на каждом сегменте.
pub(super) fn rebuild_tcp_payload(
    packet: &PacketView<'_>,
    seq: u32,
    flags: u8,
    payload: &[u8],
    keep_options: bool,
) -> Option<Vec<u8>> {
    let tcp = packet.tcp()?;
    let is_ipv6 = packet.is_ipv6();
    let ip_header_len = packet.ip_header_len();
    let full_header_len = usize::from(tcp.header.header_len);
    let tcp_header_len = if keep_options {
        full_header_len
    } else {
        TCP_MIN_HEADER_LEN
    };
    let total_len = ip_header_len
        .checked_add(tcp_header_len)?
        .checked_add(payload.len())?;
    let tcp_start = ip_header_len;
    let tcp_end = tcp_start.checked_add(tcp_header_len)?;

    let mut rebuilt = Vec::with_capacity(total_len);
    rebuilt.extend_from_slice(packet.bytes().get(..ip_header_len)?);
    if is_ipv6 {
        let ipv6_payload_len =
            u16::try_from(total_len.checked_sub(adpi_packet::IPV6_HEADER_LEN)?).ok()?;
        rebuilt[4..6].copy_from_slice(&ipv6_payload_len.to_be_bytes());
    } else {
        let ipv4_total_len = u16::try_from(total_len).ok()?;
        rebuilt[2..4].copy_from_slice(&ipv4_total_len.to_be_bytes());
    }
    rebuilt.extend_from_slice(packet.bytes().get(tcp_start..tcp_end)?);
    if !keep_options {
        rebuilt[tcp_start + 12] = (rebuilt[tcp_start + 12] & 0x0f) | (5 << 4);
    }
    rebuilt[tcp_start + 4..tcp_start + 8].copy_from_slice(&seq.to_be_bytes());
    rebuilt[tcp_start + 13] = flags;
    rebuilt[tcp_start + 16..tcp_start + 18].copy_from_slice(&[0, 0]);
    rebuilt.extend_from_slice(payload);

    if !is_ipv6 {
        fix_ipv4_checksum(&mut rebuilt).ok()?;
    }
    fix_tcp_checksum(&mut rebuilt).ok()?;
    Some(rebuilt)
}

/// Строит выпуск удержанного ClientHello по готовым границам.
///
/// Split применяется только к первой TLS-записи: `expected_len` — её полная
/// длина. Байты сообщения не меняются: seq = origin + смещение,
/// ACK/window/flags копируются из захваченного пакета, содержащего первый байт
/// куска. TCP options остаются только на первом выданном сегменте; PSH — только
/// на последней выданной части и только если последний захваченный пакет его
/// нёс: при наличии хвоста это хвост, иначе последний кусок записи. Пустой
/// `boundaries` означает «не делить»: вся запись уходит одним куском (fake-шаг
/// без реального split). Группы разделены boundaries, каждая дополнительно
/// режется по MSS. Подделки fake-шага добавляются в план как есть.
/// Возвращает план и число байт неизменного хвоста (0, если хвоста нет).
pub(super) fn held_release_plan(
    origin: u32,
    held: &HeldClientHello,
    expected_len: usize,
    release: HeldRelease<'_>,
) -> Option<(TransformPlan, usize)> {
    let HeldRelease {
        boundaries,
        disorder,
        seqovl,
        mss,
        fakes,
    } = release;
    let payload = held.payload.get(..expected_len)?;
    if mss == 0 || payload.is_empty() {
        return None;
    }
    let mut previous = 0_usize;
    for boundary in boundaries {
        if *boundary <= previous || *boundary >= payload.len() {
            return None;
        }
        previous = *boundary;
    }
    if boundaries
        .first()
        .is_some_and(|first| seqovl > 0 && *first < seqovl)
    {
        return None;
    }
    let last_flags = held.segments.last()?.flags;
    let has_tail = held.payload.len() > expected_len;

    let mut outputs = Vec::new();
    for (index, group_end) in boundaries
        .iter()
        .copied()
        .chain(std::iter::once(payload.len()))
        .enumerate()
    {
        let group_start = if index == 0 {
            0
        } else {
            boundaries[index - 1].checked_sub(seqovl)?
        };
        let mut position = group_start;
        while position < group_end {
            let piece_end = position.saturating_add(mss).min(group_end);
            let piece = payload.get(position..piece_end)?;
            if piece.is_empty() {
                return None;
            }
            let source = held.segments.iter().find(|segment| {
                position >= segment.offset && position < segment.offset.saturating_add(segment.len)
            })?;
            let view = PacketView::parse(&source.packet.bytes, &source.packet.addr).ok()?;
            let mut flags = source.flags & !TCP_FLAG_PSH;
            if piece_end == payload.len() && !has_tail && last_flags & TCP_FLAG_PSH != 0 {
                flags |= TCP_FLAG_PSH;
            }
            // Опции остаются на первом выданном сегменте. При disorder порядок
            // выдачи обратный, поэтому это последняя логическая часть.
            let keep_options = if disorder {
                piece_end == payload.len()
            } else {
                outputs.is_empty()
            };
            let seq = origin.wrapping_add(u32::try_from(position).ok()?);
            let bytes = rebuild_tcp_payload(&view, seq, flags, piece, keep_options)?;
            outputs.push(OutPacket {
                bytes,
                kind: OutPacketKind::Rewritten,
                address: source.packet.addr,
                impostor: source.packet.addr.impostor,
            });
            if outputs.len() > MAX_HELD_RELEASE_PIECES {
                return None;
            }
            position = piece_end;
        }
    }
    if disorder {
        outputs.reverse();
    }
    let tail_bytes = append_held_tail(held, origin, expected_len, &mut outputs)?;
    let original = held.segments.first()?.packet.clone();
    Some((
        TransformPlan {
            original,
            outputs,
            fake_packets: fakes,
            seq_delta: 0,
        },
        tail_bytes,
    ))
}

/// Возвращает план выпуска для стратегий, чьи выходные пакеты нельзя
/// свести к простому `(boundaries, disorder, seqovl, fakes)` по захваченным
/// сегментам: `HostFakeSplit` (подделки вплетены в `outputs`) и
/// `TlsRecordSplit`/`Composite` с `seqovl_pattern != Real`.
///
/// Применяет стратегию к синтетическому пакету с полной пересобранной 1-й
/// TLS-записью `first = held.payload[..expected_len]`, сохраняет PSH только на
/// последнем реальном куске (или на хвосте при его наличии), добавляет
/// неизменный хвост и режет результат по `mss`. Если стратегия ушла в
/// fail-open (Direct без подделок), возвращает `None`.
pub(super) fn held_synthetic_plan(
    strategy: &Strategy,
    held: &HeldClientHello,
    origin: u32,
    expected_len: usize,
    mss: usize,
    ctx: ApplyContext,
) -> Option<(TransformPlan, usize)> {
    let first = held.segments.first()?;
    let last_flags = held.segments.last()?.flags;
    let has_tail = held.payload.len() > expected_len;
    let synthetic_flags = if !has_tail && (last_flags & TCP_FLAG_PSH != 0) {
        first.flags | TCP_FLAG_PSH
    } else {
        first.flags & !TCP_FLAG_PSH
    };
    let view = PacketView::parse(&first.packet.bytes, &first.packet.addr).ok()?;
    let payload = held.payload.get(..expected_len)?;
    let bytes = rebuild_tcp_payload(&view, origin, synthetic_flags, payload, true)?;
    let packet = PacketRecord::new(bytes, first.packet.addr);
    let synth_view = PacketView::parse(&packet.bytes, &packet.addr).ok()?;
    let plan = catch_unwind(AssertUnwindSafe(|| {
        strategy.apply_with_context(&synth_view, ctx)
    }))
    .ok()?;
    let transformed = plan.outputs.len() > 1
        || !plan.fake_packets.is_empty()
        || plan
            .outputs
            .first()
            .is_some_and(|output| output.kind != OutPacketKind::Original);
    if !transformed || plan.outputs.is_empty() {
        return None;
    }
    let mut outputs = plan.outputs;
    let tail_bytes = append_held_tail(held, origin, expected_len, &mut outputs)?;
    let original = first.packet.clone();
    // Режем каждый выход по `mss` отдельно: при `disorder = true` логически
    // последний сегмент с `TCP_FLAG_PSH` оказывается в `outputs[0]`, а общий
    // `limit_plan` сохранял бы `PSH` только на последнем элементе вектора.
    let mut limited_outputs = Vec::with_capacity(outputs.len());
    let mut total_pieces = 0_usize;
    for output in outputs {
        let single = adpi_strategies::mss::limit_plan(
            TransformPlan {
                original: original.clone(),
                outputs: vec![output],
                fake_packets: Vec::new(),
                seq_delta: 0,
            },
            mss,
        )?;
        total_pieces = total_pieces.checked_add(single.outputs.len())?;
        if total_pieces > adpi_strategies::mss::MAX_PLAN_OUTPUTS {
            return None;
        }
        limited_outputs.extend(single.outputs);
    }
    let limited_fakes = if plan.fake_packets.is_empty() {
        Vec::new()
    } else {
        let fakes = adpi_strategies::mss::limit_plan(
            TransformPlan {
                original: original.clone(),
                outputs: Vec::new(),
                fake_packets: plan.fake_packets,
                seq_delta: 0,
            },
            mss,
        )?
        .fake_packets;
        total_pieces = total_pieces.checked_add(fakes.len())?;
        if total_pieces > adpi_strategies::mss::MAX_PLAN_OUTPUTS {
            return None;
        }
        fakes
    };
    let plan = TransformPlan {
        original,
        outputs: limited_outputs,
        fake_packets: limited_fakes,
        seq_delta: plan.seq_delta,
    };
    Some((plan, tail_bytes))
}

/// Возвращает подделки fake-шага для собранного ClientHello.
///
/// Синтетический пакет нужен только для синтетических сегментов: реальные
/// outputs профиля отбрасываются, потому что контракт требует собирать куски по
/// захваченным сегментам. Паника стратегии и неудачная сборка подделки —
/// fail-open (None).
pub(super) fn held_fake_packets(
    strategy: &Strategy,
    held: &HeldClientHello,
    origin: u32,
    expected_len: usize,
    ctx: ApplyContext,
) -> Option<Vec<OutPacket>> {
    let packet = synthetic_held_packet(held, origin, expected_len)?;
    let view = PacketView::parse(&packet.bytes, &packet.addr).ok()?;
    let plan = catch_unwind(AssertUnwindSafe(|| strategy.apply_with_context(&view, ctx))).ok()?;
    if plan.fake_packets.is_empty() {
        return None;
    }
    Some(plan.fake_packets)
}

/// Возвращает границы реального split для собранной записи.
///
/// Отсутствие split-шага или инертная граница означают, что реальный пакет
/// уходит целым: на одиночном сегменте fake/composite в этом случае тоже не
/// делит ClientHello. Границы берутся из профиля, а не из outputs
/// синтетического пакета, чтобы куски собирались по захваченным заголовкам.
pub(super) fn held_split_parameters(
    split: Option<&TlsRecordSplitProfile>,
    first: &[u8],
) -> (Vec<usize>, bool, usize) {
    let Some(split) = split else {
        return (Vec::new(), false, 0);
    };
    match split.boundaries(first) {
        Some(boundaries) => (boundaries, split.disorder(), split.seqovl()),
        None => (Vec::new(), false, 0),
    }
}

/// Строит синтетический пакет из заголовков первого удержанного сегмента и
/// первой TLS-записи.
///
/// Sequence number начинается с origin, flags и TCP options копируются из
/// первого сегмента. Пакет нужен только fake-шагу, чтобы получить подделки;
/// реальные куски собираются по захваченным сегментам. Хвост после записи сюда
/// не входит и добавляется отдельно.
pub(super) fn synthetic_held_packet(
    held: &HeldClientHello,
    origin: u32,
    expected_len: usize,
) -> Option<PacketRecord> {
    let first = held.segments.first()?;
    let view = PacketView::parse(&first.packet.bytes, &first.packet.addr).ok()?;
    let payload = held.payload.get(..expected_len)?;
    let bytes = rebuild_tcp_payload(&view, origin, first.flags, payload, true)?;
    Some(PacketRecord::new(bytes, first.packet.addr))
}

/// Добавляет неизменный хвост после первой TLS-записи.
///
/// Хвост (например, early data) не входит в ClientHello и не режется по
/// границам профиля: он уходит одной частью с seq = origin + expected_len,
/// flags последнего захваченного пакета и без TCP options; PSH остаётся только
/// здесь, когда хвост есть. Байты не меняются. Общий шаг приведения к MSS
/// (`limit_plan`) может разрезать длинный хвост на непрерывные куски с
/// сохранением sequence. Пустой хвост ничего не добавляет.
pub(super) fn append_held_tail(
    held: &HeldClientHello,
    origin: u32,
    expected_len: usize,
    outputs: &mut Vec<OutPacket>,
) -> Option<usize> {
    let tail = held.payload.get(expected_len..)?;
    if tail.is_empty() {
        return Some(0);
    }
    let last = held.segments.last()?;
    let view = PacketView::parse(&last.packet.bytes, &last.packet.addr).ok()?;
    let seq = origin.wrapping_add(u32::try_from(expected_len).ok()?);
    let bytes = rebuild_tcp_payload(&view, seq, last.flags, tail, false)?;
    outputs.push(OutPacket {
        bytes,
        kind: OutPacketKind::Rewritten,
        address: last.packet.addr,
        impostor: last.packet.addr.impostor,
    });
    Some(tail.len())
}

/// Адрес, с которым output уходит на провод: флаг impostor задаёт output.
pub(super) fn output_address(output: &OutPacket) -> PacketAddr {
    let mut address: PacketAddr = output.address;
    address.impostor = output.impostor;
    address
}

pub(super) fn packet_from_output(output: &OutPacket) -> PacketRecord {
    PacketRecord::new(output.bytes.clone(), output_address(output))
}
