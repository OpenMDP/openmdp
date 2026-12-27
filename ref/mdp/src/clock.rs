//! Two readings of the system's timers on Android and Linux: one that counts
//! the time the device is suspended and one that does not.
//!
//! Specs 02, 04 and 05 ask for a timer that keeps counting while the device
//! is suspended. [`std::time::Instant`] does not count that time on these
//! systems. [`boottime`] does, and can be the reading a caller gives to
//! [`crate::endpoint::Endpoint`]. The time by which it moved further than
//! [`monotonic`] between two moments is how long the device was suspended
//! between them, which is what a caller needs for
//! [`crate::endpoint::Endpoint::suspended`].
//!
//! Neither is a time of day, and setting the system's date moves neither.
//! Both start again when the device does, so a reading means nothing after
//! that. The two cannot be read at one instant: a difference as small as the
//! time between the two calls says nothing.

use std::io;
use std::time::Duration;

/// The time since the device started, the time it was suspended included
/// (`CLOCK_BOOTTIME`). An error if the system does not give it; no other
/// clock is read in its place.
pub fn boottime() -> io::Result<Duration> {
    read(libc::CLOCK_BOOTTIME)
}

/// The time since a fixed moment near the start of the device, the time it
/// was suspended not included (`CLOCK_MONOTONIC`). An error if the system
/// does not give it.
pub fn monotonic() -> io::Result<Duration> {
    read(libc::CLOCK_MONOTONIC)
}

/// Reads `clock`. A failure is returned as the system reports it.
#[allow(unsafe_code)]
fn read(clock: libc::clockid_t) -> io::Result<Duration> {
    let mut time = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `clock_gettime` writes one `timespec` through the pointer and
    // keeps nothing; the pointer is to `time`, which is this function's own
    // and valid for the whole call.
    if unsafe { libc::clock_gettime(clock, &mut time) } != 0 {
        return Err(io::Error::last_os_error());
    }
    duration(&time)
}

/// `time` as a [`Duration`]. An error if it is negative or its nanoseconds
/// are a second or more, which no working clock gives.
fn duration(time: &libc::timespec) -> io::Result<Duration> {
    match (u64::try_from(time.tv_sec), u32::try_from(time.tv_nsec)) {
        (Ok(seconds), Ok(nanos)) if nanos < 1_000_000_000 => Ok(Duration::new(seconds, nanos)),
        _ => Err(io::Error::new(io::ErrorKind::InvalidData, "the system gave a time that is not one")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_clocks_advance() {
        for clock in [boottime, monotonic] {
            let before = clock().unwrap();
            std::thread::sleep(Duration::from_millis(20));
            let after = clock().unwrap();
            assert!(after - before >= Duration::from_millis(20), "{before:?} to {after:?}");
        }
    }

    /// Time suspended is only ever added: the one that counts it is never
    /// behind the one that does not, read first.
    #[test]
    fn boottime_is_not_behind_monotonic() {
        let without = monotonic().unwrap();
        let with = boottime().unwrap();
        assert!(with >= without, "{with:?} is behind {without:?}");
    }

    /// Which of the two counts time suspended. Only a machine that has been
    /// suspended shows it, or a time namespace that moves the one clock and
    /// not the other, as a suspension does:
    ///
    /// ```text
    /// MDP_TEST_BOOTTIME_OFFSET=100000 unshare --user --map-root-user --time --boottime 100000 --fork <test binary> --nocapture clock
    /// ```
    ///
    /// Without the variable the test says that it is skipped. With it, the
    /// namespace is checked first.
    #[test]
    fn only_boottime_counts_time_suspended() {
        let Ok(offset) = std::env::var("MDP_TEST_BOOTTIME_OFFSET") else {
            eprintln!("skipped: MDP_TEST_BOOTTIME_OFFSET is not set (it needs a time namespace), so nothing here tells the two clocks apart");
            return;
        };
        let offset: u64 = offset.parse().unwrap();
        let table = std::fs::read_to_string("/proc/self/timens_offsets").unwrap();
        let moved: Vec<Vec<&str>> = table.lines().map(|line| line.split_whitespace().collect()).collect();
        let seconds = offset.to_string();
        assert!(offset >= 1_000 && moved == [vec!["monotonic", "0", "0"], vec!["boottime", &seconds, "0"]], "{table}");
        // At least the offset: the machine may have been suspended too.
        let without = monotonic().unwrap();
        let with = boottime().unwrap();
        assert!(with >= without + Duration::from_secs(offset), "{with:?} and {without:?}, {offset} s apart in this namespace");
        eprintln!("boottime is {:?} ahead of monotonic, with an offset of {offset} s", with - without);
    }

    #[test]
    fn a_clock_that_does_not_exist_is_an_error() {
        assert_eq!(read(9_999).unwrap_err().raw_os_error(), Some(libc::EINVAL));
    }

    #[test]
    fn a_time_that_is_not_one_is_an_error() {
        let time = |tv_sec, tv_nsec| duration(&libc::timespec { tv_sec, tv_nsec });
        assert_eq!(time(3, 999_999_999).unwrap(), Duration::new(3, 999_999_999));
        for (seconds, nanos) in [(-1, 0), (0, -1), (0, 1_000_000_000)] {
            assert_eq!(time(seconds, nanos).unwrap_err().kind(), io::ErrorKind::InvalidData);
        }
    }
}
