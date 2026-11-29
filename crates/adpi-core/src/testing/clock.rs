//! Manually advanced clock for deterministic tests.

use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use crate::Clock;

/// Epoch milliseconds used by a freshly created `FakeClock`.
///
/// 2023-11-14T22:13:20Z is an arbitrary fixed instant: audit timestamps become
/// reproducible instead of depending on the machine clock.
const DEFAULT_WALL_CLOCK_MS: u64 = 1_700_000_000_000;

/// Clock that moves only when a test moves it.
///
/// The monotonic and wall-clock views are tracked separately because the core
/// needs a monotonic timeline for timeouts and an epoch timeline for audit
/// records. No method reads the system clock and no method sleeps, so a replay
/// run does not depend on how fast the machine is.
#[derive(Debug, Clone)]
pub struct FakeClock {
    monotonic: Rc<Cell<Duration>>,
    wall_clock_ms: Rc<Cell<u64>>,
}

impl Default for FakeClock {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeClock {
    /// Creates a clock at the monotonic origin and the fixed fake epoch.
    #[must_use]
    pub fn new() -> Self {
        Self::at(Duration::ZERO, DEFAULT_WALL_CLOCK_MS)
    }

    /// Creates a clock at an explicit monotonic position and epoch time.
    #[must_use]
    pub fn at(monotonic: Duration, wall_clock_ms: u64) -> Self {
        Self {
            monotonic: Rc::new(Cell::new(monotonic)),
            wall_clock_ms: Rc::new(Cell::new(wall_clock_ms)),
        }
    }

    /// Advances both views by `delta`.
    ///
    /// The wall clock moves by the same millisecond-truncated amount, but it can
    /// also be moved on its own with `set_wall_clock_ms` to model a system clock
    /// adjustment. Sub-millisecond deltas advance only monotonic time.
    pub fn advance(&self, delta: Duration) {
        self.monotonic
            .set(self.monotonic.get().saturating_add(delta));
        let delta_ms = u64::try_from(delta.as_millis()).unwrap_or(u64::MAX);
        self.wall_clock_ms
            .set(self.wall_clock_ms.get().saturating_add(delta_ms));
    }

    /// Advances both views by `millis` milliseconds.
    pub fn advance_ms(&self, millis: u64) {
        self.advance(Duration::from_millis(millis));
    }

    /// Moves the wall clock without moving monotonic time.
    pub fn set_wall_clock_ms(&self, wall_clock_ms: u64) {
        self.wall_clock_ms.set(wall_clock_ms);
    }
}

impl Clock for FakeClock {
    fn now(&self) -> Duration {
        self.monotonic.get()
    }

    fn wall_clock_ms(&self) -> u64 {
        self.wall_clock_ms.get()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advance_moves_monotonic_and_wall_clock_together() {
        let clock = FakeClock::new();

        assert_eq!(clock.now(), Duration::ZERO);
        clock.advance(Duration::from_millis(250));
        assert_eq!(clock.now(), Duration::from_millis(250));
        assert_eq!(clock.wall_clock_ms(), DEFAULT_WALL_CLOCK_MS + 250);
    }

    #[test]
    fn clone_shares_the_same_timeline() {
        let clock = FakeClock::new();
        let clone = clock.clone();

        clone.advance_ms(250);

        assert_eq!(clock.now(), Duration::from_millis(250));
        assert_eq!(clock.wall_clock_ms(), DEFAULT_WALL_CLOCK_MS + 250);
    }

    #[test]
    fn wall_clock_can_jump_backwards_without_moving_monotonic_time() {
        let clock = FakeClock::at(Duration::from_secs(5), DEFAULT_WALL_CLOCK_MS);

        clock.set_wall_clock_ms(DEFAULT_WALL_CLOCK_MS - 60_000);

        assert_eq!(clock.now(), Duration::from_secs(5));
        assert_eq!(clock.wall_clock_ms(), DEFAULT_WALL_CLOCK_MS - 60_000);
    }
}
