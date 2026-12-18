//! Композиция шагов стратегии: подделки из шага `fake` и реальный split
//! настоящего ClientHello из шага `split`.
//!
//! Шаги хранятся раздельно, поэтому параметры подделки не могут случайно
//! включить split, а параметры split не меняют синтетические пакеты. План
//! собирается теми же функциями, что и у плоских профилей: это сохраняет
//! побайтовую эквивалентность соответствующим стратегиям, а ошибка любого
//! шага оставляет исходный пакет (fail-open, без drop).

use adpi_packet::PacketView;

use crate::fake_tls::{self, FakeTlsProfile};
use crate::plan::TransformPlan;
use crate::tls_record_split::{self, TlsRecordSplitProfile};
use crate::{ApplyContext, ProfileError};

/// Проверенная композиция одного или двух шагов.
///
/// Порядок применения фиксирован: сначала отправляются подделки шага
/// `fake`, затем outputs шага `split`. Пустая композиция невозможна, а
/// fake-профиль не может нести параметры реального split: они принадлежат
/// отдельному шагу.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompositeProfile {
    fake: Option<FakeTlsProfile>,
    split: Option<TlsRecordSplitProfile>,
}

impl CompositeProfile {
    /// Создаёт композицию из fake- и/или split-шага.
    ///
    /// # Errors
    ///
    /// Возвращает [ProfileError::EmptyComposite], если оба шага отсутствуют, и
    /// [ProfileError::FakeStepHasSplit], если fake-профиль несёт параметры
    /// реального split.
    pub fn new(
        fake: Option<FakeTlsProfile>,
        split: Option<TlsRecordSplitProfile>,
    ) -> Result<Self, ProfileError> {
        if fake.is_none() && split.is_none() {
            return Err(ProfileError::EmptyComposite);
        }
        if let Some(fake) = &fake {
            if fake.split_at() != 0
                || !fake.split_positions().is_empty()
                || fake.disorder()
                || fake.seqovl() != 0
            {
                return Err(ProfileError::FakeStepHasSplit);
            }
        }
        Ok(Self { fake, split })
    }

    /// Возвращает шаг подделки, если он задан.
    #[must_use]
    pub fn fake(&self) -> Option<&FakeTlsProfile> {
        self.fake.as_ref()
    }

    /// Возвращает шаг реального split, если он задан.
    #[must_use]
    pub fn split(&self) -> Option<&TlsRecordSplitProfile> {
        self.split.as_ref()
    }

    /// Возвращает виды шагов в порядке применения.
    ///
    /// Описание только для диагностики и evidence: `["fake", "split"]`,
    /// `["fake"]` или `["split"]`. Подделки всегда идут до реальных
    /// outputs, поэтому порядок здесь совпадает с порядком отправки.
    #[must_use]
    pub fn chain(&self) -> Vec<&'static str> {
        let mut chain = Vec::with_capacity(2);
        if self.fake.is_some() {
            chain.push("fake");
        }
        if self.split.is_some() {
            chain.push("split");
        }
        chain
    }
}

/// Применяет композицию или возвращает Direct.
#[allow(dead_code)]
pub(crate) fn apply(profile: &CompositeProfile, packet: &PacketView<'_>) -> TransformPlan {
    apply_with_context(profile, packet, ApplyContext::default())
}

/// Применяет композицию с учётом контекста потока или возвращает Direct.
///
/// Fake-шаг строится той же функцией, что и у `tls_fake_sni`: успешный шаг
/// всегда даёт хотя бы одну подделку (`repeats >= 1`), поэтому пустой список
/// подделок означает ошибку синтетического пакета и весь план уходит в Direct,
/// как у плоского профиля. Split-шаг заменяет outputs; его fail-open оставляет
/// исходные байты, но не отбрасывает уже собранные подделки.
pub(crate) fn apply_with_context(
    profile: &CompositeProfile,
    packet: &PacketView<'_>,
    ctx: ApplyContext,
) -> TransformPlan {
    match (profile.fake(), profile.split()) {
        (Some(fake), None) => fake_tls::apply_with_context(fake, packet, ctx),
        (None, Some(split)) => tls_record_split::apply(split, packet),
        (Some(fake), Some(split)) => {
            let Some(fake_packets) = fake_tls::build_fakes_with_context(fake, packet, ctx) else {
                return TransformPlan::direct_view(packet);
            };
            let mut plan = tls_record_split::apply(split, packet);
            plan.fake_packets = fake_packets;
            plan
        }
        (None, None) => TransformPlan::direct_view(packet),
    }
}
