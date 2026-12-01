//! Приведение плана к MSS потока.
//!
//! Ни подделка, ни переписанный реальный сегмент не должны превышать MSS,
//! который объявил получатель: слишком длинный сегмент отбрасывается или
//! дробится на уровне IP, и техника обхода перестаёт работать. Функция чистая
//! и детерминированная: она ничего не отправляет и не хранит состояние.

use adpi_packet::{PacketView, TCP_FLAG_PSH};

use crate::plan::{has_control_flags, rebuild_tcp, OutPacket, TransformPlan};

/// Жёсткий предел числа пакетов в одном плане после разбиения.
///
/// Ограничивает память и задержку: даже намеренно большой fake не может
/// превратить один захваченный пакет в неограниченную серию сегментов.
pub const MAX_PLAN_OUTPUTS: usize = 64;

/// Делит выходы плана по MSS, сохраняя роли, адреса и порядок.
///
/// Каждый output с TCP payload длиннее `mss` заменяется непрерывными сегментами
/// с корректными sequence numbers и контрольными суммами. PSH остаётся только
/// на последнем сегменте пакета, который изначально имел PSH. SYN/FIN/RST не
/// делятся: такой пакет остаётся целым, только если его payload укладывается в
/// MSS, иначе план отклоняется. Подделки сохраняют `impostor = true` и свой
/// kind, реальные выходы — свой. Если делить нечего, план возвращается
/// байт-в-байт.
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
    let outputs = split_outputs(&plan.outputs, mss, &mut remaining)?;
    let fake_packets = split_outputs(&plan.fake_packets, mss, &mut remaining)?;
    Some(TransformPlan {
        outputs,
        fake_packets,
        ..plan
    })
}

/// Делит одну группу выходов, сохраняя их порядок и общий бюджет пакетов.
fn split_outputs(
    outputs: &[OutPacket],
    mss: usize,
    remaining: &mut usize,
) -> Option<Vec<OutPacket>> {
    let mut limited = Vec::with_capacity(outputs.len());
    for output in outputs {
        split_output(output, mss, remaining, &mut limited)?;
    }
    Some(limited)
}

/// Делит один output или копирует его без изменений.
fn split_output(
    output: &OutPacket,
    mss: usize,
    remaining: &mut usize,
    limited: &mut Vec<OutPacket>,
) -> Option<()> {
    let packet = PacketView::parse(&output.bytes, &output.address).ok()?;
    let tcp = packet.tcp()?;
    let payload = tcp.payload;
    if payload.len() <= mss {
        if *remaining == 0 {
            return None;
        }
        *remaining -= 1;
        limited.push(output.clone());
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
    for (index, chunk) in payload.chunks(mss).enumerate() {
        let offset = index.checked_mul(mss)?;
        let seq = tcp.header.seq.wrapping_add(u32::try_from(offset).ok()?);
        let mut flags = tcp.header.flags;
        if index + 1 != chunks {
            flags &= !TCP_FLAG_PSH;
        }
        let bytes = rebuild_tcp(&packet, seq, flags, chunk, None)?;
        limited.push(OutPacket {
            bytes,
            kind: output.kind,
            address: output.address,
            impostor: output.impostor,
        });
    }
    Some(())
}
