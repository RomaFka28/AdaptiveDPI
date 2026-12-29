//! Приведение плана к MSS потока.
//!
//! Ни подделка, ни переписанный реальный сегмент не должны превышать MSS,
//! который объявил получатель: слишком длинный сегмент отбрасывается или
//! дробится на уровне IP, и техника обхода перестаёт работать. Функция чистая
//! и детерминированная: она ничего не отправляет и не хранит состояние.

use adpi_packet::{PacketView, TCP_FLAG_PSH};

use crate::plan::{corrupt_tcp_checksum, has_control_flags, rebuild_tcp, OutPacket, TransformPlan};

/// Жёсткий предел числа пакетов в одном плане после разбиения.
///
/// Ограничивает память и задержку: даже намеренно большой fake не может
/// превратить один захваченный пакет в неограниченную серию сегментов.
pub const MAX_PLAN_OUTPUTS: usize = 64;

/// Делит выходы плана по MSS, сохраняя роли, адреса и порядок.
///
/// Каждый output с TCP payload длиннее `mss` заменяется непрерывными сегментами
/// с корректными sequence numbers и контрольными суммами. При дроблении PSH
/// остаётся только на последнем куске последнего вывода каждой группы
/// (`outputs` и `fake_packets` считаются отдельно); у остальных дробимых
/// выходов он снимается, а выходы, укладывающиеся в MSS, копируются без
/// изменений. SYN/FIN/RST не делятся: такой пакет остаётся целым, только если
/// его payload укладывается в MSS, иначе план отклоняется. Подделки сохраняют
/// `impostor = true` и свой kind, реальные выходы — свой. Пустые выходы без
/// управляющих флагов отбрасываются; если все выходы укладываются в MSS и не
/// пусты, план возвращается байт-в-байт.
///
/// Подделка с `preserve_tcp_checksum` сохраняет испорченную TCP-сумму и после
/// дробления: каждый пересобранный сегмент портится тем же помощником, иначе
/// пересборка молча вернула бы действительную сумму и техника `badsum` стала бы
/// инертной. Директива допустима только на impostor-пакете; реальный выход с
/// ней отклоняет план, чтобы испорченный сегмент не ушёл получателю.
///
/// None означает, что план нельзя безопасно уложить в MSS: нулевой MSS, ошибка
/// разбора или пересборки, управляющий сегмент длиннее MSS или больше
/// [`MAX_PLAN_OUTPUTS`] пакетов после разбиения. Вызывающий обязан уйти в
/// fail-open direct и отправить исходный пакет.
#[must_use]
pub fn limit_plan(plan: TransformPlan, mss: usize) -> Option<TransformPlan> {
    if mss == 0 {
        return None;
    }
    let mut remaining = MAX_PLAN_OUTPUTS;
    let outputs = split_outputs(plan.outputs, mss, &mut remaining, true)?;
    let fake_packets = split_outputs(plan.fake_packets, mss, &mut remaining, true)?;
    Some(TransformPlan {
        outputs,
        fake_packets,
        ..plan
    })
}

/// Делит одну группу выходов, сохраняя их порядок и общий бюджет пакетов.
fn split_outputs(
    outputs: Vec<OutPacket>,
    mss: usize,
    remaining: &mut usize,
    keep_psh_on_last: bool,
) -> Option<Vec<OutPacket>> {
    let mut limited = Vec::with_capacity(outputs.len());
    let total = outputs.len();
    for (index, output) in outputs.into_iter().enumerate() {
        split_output(
            output,
            mss,
            remaining,
            &mut limited,
            keep_psh_on_last && index + 1 == total,
        )?;
    }
    Some(limited)
}

/// Делит один output или переносит его без изменений.
fn split_output(
    output: OutPacket,
    mss: usize,
    remaining: &mut usize,
    limited: &mut Vec<OutPacket>,
    keep_psh: bool,
) -> Option<()> {
    if output.address.preserve_tcp_checksum && !output.impostor {
        // A segment meant for the peer must carry a valid checksum; only a
        // decoy may keep a corrupted one. Fail closed instead of splitting it.
        return None;
    }
    if is_valid_ipv4_fragment(&output.bytes, mss) {
        if *remaining == 0 {
            return None;
        }
        *remaining -= 1;
        limited.push(output);
        return Some(());
    }
    let packet = PacketView::parse(&output.bytes, &output.address).ok()?;
    let tcp = packet.tcp()?;
    let payload = tcp.payload;
    if payload.is_empty() && !has_control_flags(tcp.header.flags) {
        // Пустой сегмент без управляющего флага не несёт данных и только
        // тратит окно/бухгалтерию. SYN/FIN/RST с пустым payload значимы и
        // сохраняются как есть.
        return Some(());
    }
    if payload.len() <= mss {
        if *remaining == 0 {
            return None;
        }
        *remaining -= 1;
        limited.push(output);
        return Some(());
    }
    if has_control_flags(tcp.header.flags) {
        // Управляющий сегмент нельзя ни делить, ни уложить в MSS.
        return None;
    }

    let chunks = payload.len().div_ceil(mss);
    if chunks > *remaining {
        return None;
    }
    *remaining -= chunks;
    let ip_header_len = usize::from(packet.ipv4().header_len);
    for (index, chunk) in payload.chunks(mss).enumerate() {
        let offset = index.checked_mul(mss)?;
        let seq = tcp.header.seq.wrapping_add(u32::try_from(offset).ok()?);
        let mut flags = tcp.header.flags;
        if index + 1 != chunks || !keep_psh {
            flags &= !TCP_FLAG_PSH;
        }
        let mut bytes = rebuild_tcp(&packet, seq, flags, chunk, None)?;
        if output.address.preserve_tcp_checksum {
            corrupt_tcp_checksum(&mut bytes, ip_header_len)?;
        }
        limited.push(OutPacket {
            bytes,
            kind: output.kind,
            address: output.address,
            impostor: output.impostor,
        });
    }
    Some(())
}

/// Returns true when `bytes` is an already-fragmented IPv4 packet whose total
/// length fits within `20 + 20 + mss`.
fn is_valid_ipv4_fragment(bytes: &[u8], mss: usize) -> bool {
    if bytes.len() < 20 || bytes[0] >> 4 != 4 {
        return false;
    }
    let header_len = usize::from(bytes[0] & 0x0f) * 4;
    if header_len < 20 || bytes.len() < header_len {
        return false;
    }
    let total_len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
    if total_len < header_len || bytes.len() < total_len {
        return false;
    }
    let flags_fragment = u16::from_be_bytes([bytes[6], bytes[7]]);
    let is_fragment = flags_fragment & 0x2000 != 0 || flags_fragment & 0x1fff != 0;
    is_fragment && total_len <= 20usize.saturating_add(20).saturating_add(mss)
}
