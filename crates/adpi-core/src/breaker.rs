//! Circuit breaker домена/сервиса и бюджет переключений.
//!
//! Breaker считает отказы в скользящем окне. Серия отказов переводит его в
//! Open: выбор стратегий запрещён до истечения cooldown. После cooldown
//! разрешается ровно одна half-open проба; её успех закрывает breaker, отказ
//! снова открывает его на полный cooldown.
//!
//! Время передаётся параметром. Модуль не спит, не читает системные часы и не
//! использует случайность, поэтому сценарии воспроизводимы.

use std::collections::VecDeque;
use std::time::Duration;

/// Число отказов по умолчанию, открывающих breaker.
///
/// Стартовая гипотеза плана «3 failures / 60 s» уточнена: окно отказов
/// очищается любым успехом, поэтому открытие требует **серии** из трёх отказов
/// без успеха между ними внутри 60 s. Буквальный счёт трёх отказов в окне
/// независимо от успехов не реализован намеренно: RST, retransmission и
/// timeout, разделённые успехами, открывали бы breaker и давали флаппинг
/// (см. tests/simulation.rs). Это осознанное отклонение от буквы плана,
/// а не забытый счётчик.
pub const DEFAULT_BREAKER_FAILURES: u32 = 3;

/// Окно подсчёта отказов по умолчанию.
pub const DEFAULT_BREAKER_WINDOW: Duration = Duration::from_secs(60);

/// Время Open до half-open пробы по умолчанию.
pub const DEFAULT_BREAKER_COOLDOWN: Duration = Duration::from_secs(60);

/// Максимальное время жизни half-open пробы по умолчанию.
///
/// Если исход пробы не пришёл за это время, она освобождается и следующее
/// решение может снова попробовать half-open. Дедлайн детерминирован: он
/// отсчитывается от момента выдачи пробы.
pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Максимум переключений на домен в час по умолчанию.
pub const DEFAULT_MAX_SWITCHES_PER_HOUR: u32 = 6;

/// Окно бюджета переключений по умолчанию.
pub const DEFAULT_SWITCH_WINDOW: Duration = Duration::from_secs(3_600);

/// Состояние circuit breaker.
///
/// Open хранит монотонный момент, начиная с которого разрешена half-open проба.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CircuitBreaker {
    /// Работа разрешена, отказы считаются.
    Closed,
    /// Работа запрещена до указанного момента.
    Open(Duration),
    /// Разрешена одна проба; её исход закрывает или снова открывает breaker.
    HalfOpen,
}

impl CircuitBreaker {
    /// Возвращает true для состояния Closed.
    #[must_use]
    pub const fn is_closed(self) -> bool {
        matches!(self, Self::Closed)
    }

    /// Возвращает true для состояния HalfOpen.
    #[must_use]
    pub const fn is_half_open(self) -> bool {
        matches!(self, Self::HalfOpen)
    }

    /// Возвращает true, когда breaker запрещает работу в момент now.
    #[must_use]
    pub fn blocks(self, now: Duration) -> bool {
        match self {
            Self::Open(until) => now < until,
            Self::Closed | Self::HalfOpen => false,
        }
    }
}

/// Порог, окно и cooldown circuit breaker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BreakerConfig {
    /// Число отказов в окне, открывающих breaker.
    pub failures: u32,
    /// Скользящее окно подсчёта отказов.
    pub window: Duration,
    /// Время Open до half-open пробы.
    pub cooldown: Duration,
    /// Максимальное время жизни half-open пробы.
    pub probe_timeout: Duration,
}

impl Default for BreakerConfig {
    fn default() -> Self {
        Self {
            failures: DEFAULT_BREAKER_FAILURES,
            window: DEFAULT_BREAKER_WINDOW,
            cooldown: DEFAULT_BREAKER_COOLDOWN,
            probe_timeout: DEFAULT_PROBE_TIMEOUT,
        }
    }
}

/// Счётчик отказов и автомат состояний breaker.
///
/// Один экземпляр живёт на домен (на стратегию), второй — глобально в
/// селекторе. Успех очищает окно отказов: breaker реагирует на серию, а не на
/// редкие одиночные сбои и не на разрозненные отказы, разделённые успехами.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Breaker {
    config: BreakerConfig,
    state: CircuitBreaker,
    failures: VecDeque<Duration>,
    probe_deadline: Option<Duration>,
    last_change: Duration,
}

impl Breaker {
    /// Создаёт закрытый breaker с заданными порогами.
    #[must_use]
    pub fn new(config: BreakerConfig) -> Self {
        Self {
            config,
            state: CircuitBreaker::Closed,
            failures: VecDeque::new(),
            probe_deadline: None,
            last_change: Duration::ZERO,
        }
    }

    /// Возвращает текущее состояние без перехода по времени.
    #[must_use]
    pub const fn state(&self) -> CircuitBreaker {
        self.state
    }

    /// Заменяет пороги, сохраняя состояние, окно отказов и пробу.
    ///
    /// Configuration apply не должен ни сбрасывать подтверждённую
    /// деградацию, ни выдавать открытый breaker за здоровый. Новые пороги
    /// применяются к следующим наблюдениям; уже записанные отказы остаются.
    pub(crate) fn set_config(&mut self, config: BreakerConfig) {
        self.config = config;
    }

    /// Возвращает время последнего изменения состояния.
    #[must_use]
    pub const fn last_change(&self) -> Duration {
        self.last_change
    }

    /// Возвращает число отказов в окне на момент now.
    #[must_use]
    pub fn failures_in_window(&self, now: Duration) -> u32 {
        let count = self
            .failures
            .iter()
            .filter(|at| now.saturating_sub(**at) < self.config.window)
            .count();
        u32::try_from(count).unwrap_or(u32::MAX)
    }

    /// Возвращает дедлайн выданной half-open пробы.
    ///
    /// None означает, что пробы нет. После дедлайна проба считается
    /// истёкшей и освобождается при следующей проверке.
    #[must_use]
    pub const fn probe_deadline(&self) -> Option<Duration> {
        self.probe_deadline
    }

    /// Возвращает true, если вызов permits сейчас разрешит работу.
    ///
    /// В отличие от permits не меняет состояние и не занимает half-open пробу.
    /// Нужен, чтобы не расходовать доменную пробу на решение, которое всё равно
    /// станет Direct. В HalfOpen true только когда проба ещё не выдана: пока
    /// проба в полёте или истекла, single-flight запрещает вторую. Истёкшая
    /// проба открывает breaker при refresh, поэтому ready для неё тоже false.
    #[must_use]
    pub fn ready(&self, now: Duration) -> bool {
        match self.state {
            CircuitBreaker::Closed => true,
            CircuitBreaker::HalfOpen => self.probe_deadline.is_none(),
            CircuitBreaker::Open(until) => now >= until,
        }
    }

    /// Разрешает работу и, если нужно, переводит Open в HalfOpen.
    ///
    /// В HalfOpen разрешается только одна проба: повторный вызов до её исхода
    /// вернёт false. Это не даёт параллельным потокам обойти половинный режим.
    pub fn permits(&mut self, now: Duration) -> bool {
        self.refresh(now);

        match self.state {
            CircuitBreaker::Closed => true,
            CircuitBreaker::HalfOpen => {
                if self.probe_deadline.is_some_and(|deadline| now < deadline) {
                    false
                } else {
                    self.probe_deadline = Some(now.saturating_add(self.config.probe_timeout));
                    true
                }
            }
            CircuitBreaker::Open(_) => false,
        }
    }

    /// Освобождает выданную half-open пробу без приговора.
    ///
    /// Нужен, когда поток завершился, а исход пробы неизвестен
    /// (complete_handshake без record_success/record_failure): молчание не
    /// является отказом и не должно превращаться в timeout-провал. Breaker
    /// остаётся HalfOpen и готов выдать новую пробу.
    ///
    /// `expected` — дедлайн пробы, которой владеет вызывающий поток. Если
    /// токен уже переиздан другой пробе (например, после cooldown), освобождение
    /// не выполняется: молчаливое завершение старого потока не должно открывать
    /// дорогу второй одновременной пробе.
    pub fn release_probe(&mut self, expected: Duration) {
        if self.state == CircuitBreaker::HalfOpen && self.probe_deadline == Some(expected) {
            self.probe_deadline = None;
        }
    }

    /// Учитывает успех: закрывает breaker и очищает окно отказов.
    ///
    /// Пока breaker открыт, успех запоздавшего потока игнорируется: закрыть его
    /// может только half-open проба после cooldown.
    pub fn record_success(&mut self, now: Duration) {
        if matches!(self.state, CircuitBreaker::Open(_)) {
            return;
        }

        self.set_state(CircuitBreaker::Closed, now);
        self.failures.clear();
        self.probe_deadline = None;
    }

    /// Учитывает отказ и сообщает, открылся ли breaker этим вызовом.
    ///
    /// Отказ в HalfOpen немедленно открывает breaker на полный cooldown.
    /// В Closed отказ входит в окно; breaker открывается при достижении порога.
    pub fn record_failure(&mut self, now: Duration) -> bool {
        self.refresh(now);

        if matches!(self.state, CircuitBreaker::Open(_)) {
            return false;
        }

        self.failures
            .retain(|at| now.saturating_sub(*at) < self.config.window);
        self.failures.push_back(now);

        if self.state == CircuitBreaker::HalfOpen {
            self.open(now);
            return true;
        }

        if self.failures.len() >= self.config.failures as usize {
            self.open(now);
            return true;
        }

        false
    }

    /// Переводит истёкший Open в HalfOpen и открывает истёкшую пробу заново.
    pub(crate) fn refresh(&mut self, now: Duration) {
        match self.state {
            CircuitBreaker::Open(until) if now >= until => {
                self.set_state(CircuitBreaker::HalfOpen, now);
                self.probe_deadline = None;
            }
            CircuitBreaker::HalfOpen
                if self.probe_deadline.is_some_and(|deadline| now >= deadline) =>
            {
                self.open(now);
            }
            _ => {}
        }
    }

    /// Открывает breaker на полный cooldown.
    fn open(&mut self, now: Duration) {
        let until = now.saturating_add(self.config.cooldown);
        self.set_state(CircuitBreaker::Open(until), now);
        self.probe_deadline = None;
    }

    /// Запоминает состояние и момент перехода.
    ///
    /// last_change меняется только при реальной смене состояния: повторный
    /// success на Closed или отказ, проигнорированный в Open, не сдвигают
    /// метку перехода.
    fn set_state(&mut self, state: CircuitBreaker, now: Duration) {
        if self.state != state {
            self.last_change = now;
        }
        self.state = state;
    }
}

/// Скользящий бюджет переключений стратегии для одного домена.
///
/// Хранит моменты переключений и не даёт превысить лимит за окно. Исходная
/// стратегия домена переключением не считается: бюджет расходуется только на
/// смену уже выбранной стратегии.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwitchBudget {
    max: u32,
    window: Duration,
    switches: VecDeque<Duration>,
}

impl SwitchBudget {
    /// Создаёт бюджет с лимитом и окном.
    #[must_use]
    pub fn new(max: u32, window: Duration) -> Self {
        Self {
            max,
            window,
            switches: VecDeque::new(),
        }
    }

    /// Возвращает лимит переключений за окно.
    #[must_use]
    pub const fn max(&self) -> u32 {
        self.max
    }

    /// Возвращает окно бюджета.
    #[must_use]
    pub const fn window(&self) -> Duration {
        self.window
    }

    /// Заменяет лимит и окно, сохраняя записанные переключения.
    ///
    /// History остаётся прежней: уже случившиеся switches не должны
    /// исчезнуть или обнулиться из-за config apply. Count/window читаются
    /// по новым значениям.
    pub(crate) fn set_config(&mut self, max: u32, window: Duration) {
        self.max = max;
        self.window = window;
    }

    /// Возвращает число переключений в окне на момент now.
    #[must_use]
    pub fn count(&self, now: Duration) -> u32 {
        let count = self
            .switches
            .iter()
            .filter(|at| now.saturating_sub(**at) < self.window)
            .count();
        u32::try_from(count).unwrap_or(u32::MAX)
    }

    /// Возвращает остаток переключений в окне.
    #[must_use]
    pub fn remaining(&self, now: Duration) -> u32 {
        self.max.saturating_sub(self.count(now))
    }

    /// Возвращает true, когда переключение разрешено.
    #[must_use]
    pub fn allows(&self, now: Duration) -> bool {
        self.remaining(now) > 0
    }

    /// Возвращает ближайший момент, когда запись покинет окно.
    ///
    /// Нужен для планирования status generation: исчерпание окна меняет
    /// наблюдаемый остаток бюджета без нового события.
    #[must_use]
    pub fn next_expiry(&self, now: Duration) -> Option<Duration> {
        self.switches
            .iter()
            .map(|at| at.saturating_add(self.window))
            .filter(|expiry| *expiry > now)
            .min()
    }

    /// Записывает переключение, если бюджет не исчерпан.
    ///
    /// Возвращает false, когда запись отклонена; отказанный вызов бюджет не
    /// расходует.
    pub fn record(&mut self, now: Duration) -> bool {
        self.switches
            .retain(|at| now.saturating_sub(*at) < self.window);

        if self.switches.len() >= self.max as usize {
            return false;
        }

        self.switches.push_back(now);
        true
    }
}

/// Скользящий бюджет проб стратегии для одного домена.
///
/// Семантика окон и записей совпадает со [SwitchBudget]: проба — это тоже
/// ограниченный по времени ресурс домена, и повторное использование того же
/// счётчика не создаёт второй источник истины. Отдельное имя фиксирует, что
/// лимит проб не связан с лимитом переключений.
pub type ProbeBudget = SwitchBudget;
