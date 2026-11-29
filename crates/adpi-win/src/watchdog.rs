//! Сторож систематических ошибок WinDivert.
//!
//! Одиночная ошибка `recv`/`send` не должна закрывать handle: драйвер может
//! временно не принять пакет. Но если ошибки идут подряд, handle считается
//! нерабочим, и адаптер обязан освободить его — иначе перехваченные пакеты
//! останутся удалёнными из обычного пути, и сеть перестанет работать.

/// Порог подряд идущих ошибок по умолчанию.
pub const DEFAULT_FAILURE_LIMIT: u32 = 8;

/// Счётчик подряд идущих ошибок с односторонним переходом в `tripped`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Watchdog {
    limit: u32,
    failures: u32,
    tripped: bool,
}

impl Watchdog {
    /// Создаёт сторож с порогом `limit`.
    ///
    /// Нулевой порог заменяется на единицу: сторож должен срабатывать, но не
    /// на каждом вызове независимо от ошибок.
    #[must_use]
    pub const fn with_limit(limit: u32) -> Self {
        Self {
            limit: if limit == 0 { 1 } else { limit },
            failures: 0,
            tripped: false,
        }
    }

    /// Учитывает результат одной операции и возвращает `true`, если сторож
    /// сработал.
    ///
    /// Успех сбрасывает серию ошибок. После срабатывания состояние не
    /// сбрасывается: handle закрывается один раз и навсегда.
    pub fn feed(&mut self, success: bool) -> bool {
        if self.tripped {
            return true;
        }
        if success {
            self.failures = 0;
            return false;
        }
        self.failures = self.failures.saturating_add(1);
        if self.failures >= self.limit {
            self.tripped = true;
        }
        self.tripped
    }

    /// Переводит сторож в сработавшее состояние принудительно.
    pub fn trip(&mut self) {
        self.tripped = true;
    }

    /// Возвращает число подряд идущих ошибок.
    #[must_use]
    pub const fn failures(&self) -> u32 {
        self.failures
    }

    /// Возвращает порог срабатывания.
    #[must_use]
    pub const fn limit(&self) -> u32 {
        self.limit
    }

    /// Возвращает `true`, если сторож уже сработал.
    #[must_use]
    pub const fn is_tripped(&self) -> bool {
        self.tripped
    }
}

impl Default for Watchdog {
    fn default() -> Self {
        Self::with_limit(DEFAULT_FAILURE_LIMIT)
    }
}

#[cfg(test)]
mod tests {
    use super::{Watchdog, DEFAULT_FAILURE_LIMIT};

    #[test]
    fn success_resets_the_failure_series() {
        let mut watchdog = Watchdog::with_limit(3);
        assert!(!watchdog.feed(false));
        assert!(!watchdog.feed(false));
        assert!(!watchdog.feed(true));
        assert_eq!(watchdog.failures(), 0);
        assert!(!watchdog.feed(false));
        assert!(!watchdog.is_tripped());
    }

    #[test]
    fn limit_errors_trip_the_watchdog() {
        let mut watchdog = Watchdog::with_limit(3);
        assert!(!watchdog.feed(false));
        assert!(!watchdog.feed(false));
        assert!(watchdog.feed(false));
        assert!(watchdog.is_tripped());
        assert!(watchdog.feed(true), "a tripped watchdog stays tripped");
    }

    #[test]
    fn trip_forces_the_state() {
        let mut watchdog = Watchdog::with_limit(100);
        assert!(!watchdog.is_tripped());
        watchdog.trip();
        assert!(watchdog.is_tripped());
    }

    #[test]
    fn zero_limit_is_clamped_to_one() {
        let mut watchdog = Watchdog::with_limit(0);
        assert_eq!(watchdog.limit(), 1);
        assert!(watchdog.feed(false));
    }

    #[test]
    fn default_limit_is_documented_constant() {
        assert_eq!(Watchdog::default().limit(), DEFAULT_FAILURE_LIMIT);
    }
}
