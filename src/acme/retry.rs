use std::collections::HashMap;
use std::time::Duration;

use tokio::time::Instant;

// Let's Encrypt allows 5 authorization failures per identifier per account per
// hour, refilling one every 12 minutes. This schedule (attempts at 0, 1, 5 and
// 21 minutes) stays under that, leaving room for an attempt after a restart.
const INITIAL_DELAY: Duration = Duration::from_secs(60);
const BACKOFF_FACTOR: u32 = 4;
const MAX_DELAY: Duration = Duration::from_secs(3600);

/// Backoff state for a certificate whose last issuance attempt failed
struct Backoff {
    delay: Duration,
    retry_at: Instant,
}

/// Tracks per-certificate exponential backoff for failed issuance attempts
#[derive(Default)]
pub struct RetrySchedule {
    pending: HashMap<String, Backoff>,
}

impl RetrySchedule {
    /// Record a failed attempt, returning the delay before the next one
    pub fn record_failure(&mut self, name: &str, now: Instant) -> Duration {
        let delay = match self.pending.get(name) {
            Some(backoff) => (backoff.delay * BACKOFF_FACTOR).min(MAX_DELAY),
            None => INITIAL_DELAY,
        };
        self.pending.insert(
            name.to_string(),
            Backoff {
                delay,
                retry_at: now + delay,
            },
        );
        delay
    }

    /// Reset the backoff for a certificate that no longer needs a retry
    pub fn clear(&mut self, name: &str) {
        self.pending.remove(name);
    }

    /// Whether a certificate is still backing off and should not be attempted
    pub fn is_waiting(&self, name: &str, now: Instant) -> bool {
        self.pending
            .get(name)
            .is_some_and(|backoff| now < backoff.retry_at)
    }

    /// Time to sleep until the earliest pending retry, capped at `max`
    pub fn sleep_duration(&self, now: Instant, max: Duration) -> Duration {
        self.pending
            .values()
            .map(|backoff| backoff.retry_at.saturating_duration_since(now))
            .fold(max, Duration::min)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHECK_INTERVAL: Duration = Duration::from_secs(3600);

    #[test]
    fn test_delay_grows_up_to_max() {
        let mut schedule = RetrySchedule::default();
        let now = Instant::now();

        let delays: Vec<u64> = (0..5)
            .map(|_| schedule.record_failure("a", now).as_secs())
            .collect();

        assert_eq!(delays, [60, 240, 960, 3600, 3600]);
    }

    #[test]
    fn test_persistent_failure_stays_within_rate_limit() {
        // Let's Encrypt: bucket of 5 failures, refilling one every 12 minutes.
        // At most 4 in any hour keeps one in reserve.
        let mut schedule = RetrySchedule::default();
        let start = Instant::now();
        let mut attempts = vec![start];
        for _ in 0..30 {
            let last = attempts[attempts.len() - 1];
            attempts.push(last + schedule.record_failure("a", last));
        }

        for (i, first) in attempts.iter().enumerate() {
            let in_window = attempts[i..]
                .iter()
                .filter(|at| **at - *first < Duration::from_secs(3600))
                .count();
            assert!(in_window <= 4, "{in_window} attempts in one hour");
        }
    }

    #[test]
    fn test_waits_until_retry_is_due() {
        let mut schedule = RetrySchedule::default();
        let now = Instant::now();
        let delay = schedule.record_failure("a", now);

        assert!(schedule.is_waiting("a", now));
        assert!(!schedule.is_waiting("a", now + delay));
        assert!(!schedule.is_waiting("b", now));
    }

    #[test]
    fn test_clear_resets_backoff() {
        let mut schedule = RetrySchedule::default();
        let now = Instant::now();
        schedule.record_failure("a", now);
        schedule.record_failure("a", now);

        schedule.clear("a");

        assert!(!schedule.is_waiting("a", now));
        assert_eq!(schedule.record_failure("a", now), INITIAL_DELAY);
    }

    #[test]
    fn test_sleeps_until_earliest_retry() {
        let mut schedule = RetrySchedule::default();
        let now = Instant::now();
        assert_eq!(schedule.sleep_duration(now, CHECK_INTERVAL), CHECK_INTERVAL);

        schedule.record_failure("a", now);
        schedule.record_failure("a", now);
        schedule.record_failure("b", now);

        assert_eq!(schedule.sleep_duration(now, CHECK_INTERVAL), INITIAL_DELAY);
        assert_eq!(
            schedule.sleep_duration(now + CHECK_INTERVAL, CHECK_INTERVAL),
            Duration::ZERO
        );
    }
}
