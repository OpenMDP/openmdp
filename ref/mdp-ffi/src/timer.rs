//! The timer whose readings the endpoint is given, and what it can say of a
//! suspension of the device between two of them.
//!
//! Specs 02, 04 and 05 ask for a timer that keeps counting while the device
//! is suspended. `std::time::Instant` does not count that time on every
//! system. Where the core offers one that does (`mdp::clock`), and this
//! crate uses it (Android), [`Timer`] reads it, and beside it one that does
//! not: what the first moved further than the second is time the device was
//! suspended. Elsewhere [`Timer`] is an `Instant`, and the driver's
//! comparison with the wall clock is what finds a suspension.

#![forbid(unsafe_code)]

use std::io;
use std::time::{Duration, Instant};

/// A reading of one system clock, which may fail.
pub(crate) type Clock = Box<dyn FnMut() -> io::Result<Duration> + Send>;

/// The two clocks of a timer that counts suspended time.
pub(crate) struct CountingClocks {
    /// Counts the time the device is suspended.
    pub(crate) boottime: Clock,
    /// Does not.
    pub(crate) monotonic: Clock,
}

impl CountingClocks {
    /// The system's, on Android; `None` elsewhere, where the driver keeps
    /// to `Instant` and the wall clock.
    pub(crate) fn system() -> Option<CountingClocks> {
        #[cfg(target_os = "android")]
        {
            Some(CountingClocks { boottime: Box::new(mdp::clock::boottime), monotonic: Box::new(mdp::clock::monotonic) })
        }
        #[cfg(not(target_os = "android"))]
        {
            None
        }
    }

    /// `boottime`, with a reading of `monotonic` before and after it: the
    /// two clocks cannot be read at one instant.
    fn read(&mut self) -> io::Result<Read> {
        let before = (self.monotonic)()?;
        let boot = (self.boottime)()?;
        let after = (self.monotonic)()?;
        if after < before {
            return Err(io::Error::other("a clock went back"));
        }
        Ok(Read { before, boot, after })
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Read {
    before: Duration,
    boot: Duration,
    after: Duration,
}

/// The first reading: a day, so that no reading is near zero (as
/// `mdp-demo`).
const ORIGIN: Duration = Duration::from_secs(86_400);

/// The shortest suspension told. The comparison cannot take time the device
/// was awake for time suspended, since it counts the least that can have been
/// suspended; this only leaves room for the two clocks' rounding. The other
/// way it can miss one: a thread held up awake between the readings of the
/// clocks can hide a suspension as long.
const SHORTEST: Duration = Duration::from_millis(1);

/// What a reading says of the time since the last one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Gap {
    /// The timer counts suspended time, and these samples show no
    /// suspension of [`SHORTEST`] or more.
    Awake,
    /// The timer counts suspended time, and the device was suspended at some
    /// moment after `from`, the last reading. This reading counts it. When
    /// in that time, and so which deadlines passed asleep, is not known.
    Slept { from: Duration },
    /// The timer does not count suspended time: it cannot say.
    NotCounted,
    /// A clock could not be read, or went back. How long the device was
    /// suspended since the last reading is not known. From this reading on
    /// the timer is one that does not count suspended time.
    Failed,
}

pub(crate) enum Timer {
    /// `Instant`, from a reading given at `since`.
    Plain { since: Instant, base: Duration },
    /// The clock that counts suspended time, from its reading `start`.
    Counting { clocks: CountingClocks, start: Duration, last: Read },
}

impl Timer {
    /// Starts at [`ORIGIN`], on `clocks` if they are given and can be read,
    /// else on `Instant`. Nothing has been timed yet, so a failure here
    /// loses nothing; [`Self::counts`] says which it is.
    pub(crate) fn start(clocks: Option<CountingClocks>) -> Timer {
        if let Some(mut clocks) = clocks
            && let Ok(last) = clocks.read()
        {
            return Timer::Counting { clocks, start: last.boot, last };
        }
        Timer::Plain { since: Instant::now(), base: ORIGIN }
    }

    /// Whether the timer counts suspended time.
    pub(crate) fn counts(&self) -> bool {
        matches!(self, Timer::Counting { .. })
    }

    /// The time to compute a wait with: with the clocks that count suspended
    /// time, that of the last `read`, so that no failure is seen here and
    /// lost. The endpoint is given only readings of [`Self::read`].
    pub(crate) fn peek(&self) -> Duration {
        match self {
            Timer::Plain { since, base } => *base + since.elapsed(),
            Timer::Counting { start, last, .. } => ORIGIN + last.boot.saturating_sub(*start),
        }
    }

    /// A reading, and what it says of the time since the last `read` (or the
    /// start). Never less than the last one.
    pub(crate) fn read(&mut self) -> (Duration, Gap) {
        let Timer::Counting { clocks, start, last } = self else { return (self.peek(), Gap::NotCounted) };
        let from = ORIGIN + last.boot.saturating_sub(*start);
        match clocks.read() {
            Ok(read) if read.boot >= last.boot && read.before >= last.after => {
                // The most the device can have been awake between the two
                // readings of `boottime`; what is left, at least, was
                // suspended.
                let awake = read.after - last.before;
                let slept = (read.boot - last.boot).saturating_sub(awake);
                *last = read;
                let gap = if slept >= SHORTEST { Gap::Slept { from } } else { Gap::Awake };
                (ORIGIN + read.boot.saturating_sub(*start), gap)
            }
            _ => {
                *self = Timer::Plain { since: Instant::now(), base: from };
                (from, Gap::Failed)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// Clocks that give these readings, in order, then fail.
    fn clocks(boottime: &[u64], monotonic: &[u64]) -> CountingClocks {
        let scripted = |readings: &[u64]| -> Clock {
            let mut left: VecDeque<u64> = readings.iter().copied().collect();
            Box::new(move || left.pop_front().map(Duration::from_millis).ok_or_else(|| io::Error::other("no reading")))
        };
        CountingClocks { boottime: scripted(boottime), monotonic: scripted(monotonic) }
    }

    fn at(millis: u64) -> Duration {
        ORIGIN + Duration::from_millis(millis)
    }

    #[test]
    fn a_suspension_is_what_only_boottime_counted() {
        // Awake for 100 ms; then 10 s suspended and 50 ms awake; then awake.
        let mut timer = Timer::start(Some(clocks(&[5_000, 5_100, 15_150, 15_250], &[1_000, 1_000, 1_100, 1_100, 1_150, 1_150, 1_250, 1_250])));
        assert!(timer.counts());
        assert_eq!(timer.read(), (at(100), Gap::Awake));
        assert_eq!(timer.read(), (at(10_150), Gap::Slept { from: at(100) }));
        assert_eq!(timer.read(), (at(10_250), Gap::Awake), "told once");
    }

    /// A thread held up for 8 s between two of the clock readings was not
    /// suspended, wherever in the reading it was held.
    #[test]
    fn a_reading_held_up_is_not_a_suspension() {
        for (boot, before, after) in [(9_100, 1_100, 9_100), (1_100, 1_100, 9_100), (9_100, 9_100, 9_100)] {
            let mut timer = Timer::start(Some(clocks(&[1_000, boot, 9_200], &[1_000, 1_000, before, after, 9_200, 9_200])));
            assert_eq!(timer.read().1, Gap::Awake, "{boot} {before} {after}");
            assert_eq!(timer.read().1, Gap::Awake, "{boot} {before} {after}, the next");
        }
    }

    /// A clock that fails later: nothing is guessed. The reading is the last
    /// one, `Failed` once, and the timer goes on as one that cannot say.
    #[test]
    fn a_clock_that_fails_is_told_once() {
        let mut timer = Timer::start(Some(clocks(&[5_000, 5_100], &[1_000, 1_000, 1_100, 1_100])));
        assert_eq!(timer.read(), (at(100), Gap::Awake));
        assert_eq!(timer.peek(), at(100));
        assert_eq!(timer.read(), (at(100), Gap::Failed));
        assert!(!timer.counts());
        let (now, gap) = timer.read();
        assert!(now >= at(100) && now < at(60_000), "{now:?}");
        assert_eq!(gap, Gap::NotCounted);
    }

    /// A wait is computed from the last reading: the clocks are not read for
    /// it, so a failure they have only then does not go unsaid.
    #[test]
    fn a_wait_reads_no_clock() {
        let mut timer = Timer::start(Some(clocks(&[5_000, 5_100], &[1_000, 1_000, 1_100, 1_100])));
        assert_eq!((timer.peek(), timer.peek()), (at(0), at(0)));
        assert_eq!(timer.read(), (at(100), Gap::Awake));
    }

    #[test]
    fn a_clock_that_goes_back_is_a_failure() {
        let mut timer = Timer::start(Some(clocks(&[5_000, 4_000], &[1_000, 1_000, 1_100, 1_100])));
        assert_eq!(timer.read(), (at(0), Gap::Failed));
        let mut timer = Timer::start(Some(clocks(&[5_000, 5_100], &[1_000, 1_000, 900, 900])));
        assert_eq!(timer.read(), (at(0), Gap::Failed));
    }

    #[test]
    fn clocks_that_cannot_be_read_at_the_start_are_not_used() {
        for clocks in [None, Some(clocks(&[], &[1, 1])), Some(clocks(&[1], &[]))] {
            let mut timer = Timer::start(clocks);
            assert!(!timer.counts());
            assert_eq!(timer.read().1, Gap::NotCounted);
        }
    }
}
