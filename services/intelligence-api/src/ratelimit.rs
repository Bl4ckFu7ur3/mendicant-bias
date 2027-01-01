//! Rate limiting for the endpoints an unauthenticated or semi-authenticated caller can
//! reach.
//!
//! The threat this addresses is not a clever one: the enrollment proof is strong, but
//! nothing stopped a caller with a valid certificate and an invitation from hammering the
//! claim endpoint, and nothing stopped an enrolled device from flooding the intake. Both
//! are availability problems, and both are cheap to exploit.
//!
//! Design notes, and what this deliberately does **not** do:
//!
//! * Token bucket per key. A key is `<route class>:<identity>` - the certificate
//!   fingerprint for device routes, the admin fingerprint for operator routes, or the peer
//!   address for the anonymous claim path. Per-identity rather than global, so one noisy
//!   device cannot lock everyone else out.
//! * In memory, per process. With several service instances each has its own budget, so the
//!   effective limit multiplies. That is stated in the deployment notes rather than
//!   pretended away; a shared counter needs Redis or Postgres and is not built.
//! * Fails closed under lock contention: if the map cannot be locked, the request is
//!   refused rather than allowed. A lock failure is not a reason to lift the limit.
//! * Refill is time-based, not tick-based, so the limiter does not need a background task.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Result of a rate check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allowed,
    /// The caller has to wait this long before the budget refills enough.
    Denied {
        retry_after: Duration,
    },
}

#[derive(Debug)]
struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

/// A token bucket per key.
#[derive(Debug)]
pub struct RateLimiter {
    buckets: Mutex<HashMap<String, Bucket>>,
    capacity: f64,
    refill_per_second: f64,
    /// Stop the map from growing without bound when many distinct callers appear.
    max_keys: usize,
}

impl RateLimiter {
    /// `capacity` requests immediately, then `refill_per_second` tokens per second.
    pub fn new(capacity: u32, refill_per_second: f64) -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
            capacity: capacity as f64,
            refill_per_second,
            max_keys: 10_000,
        }
    }

    /// A limiter for the enrollment claim path: small budget, slow refill.
    ///
    /// Five attempts match the invitation's own attempt budget, so the two agree instead of
    /// one of them being the real limit by accident.
    pub fn claim() -> Self {
        Self::new(5, 5.0 / 60.0)
    }

    /// A limiter for enrollment finalisation: a client normally completes once.
    pub fn complete() -> Self {
        Self::new(3, 3.0 / 60.0)
    }

    /// A limiter for incident intake: a busy host sends bursts, but not thousands.
    pub fn intake() -> Self {
        Self::new(30, 1.0)
    }

    /// A limiter for the public feed: anonymous, so the tightest budget of the three.
    /// Reading a page of published records is cheap, and nobody legitimately needs more
    /// than a handful of pages per second.
    pub fn feed() -> Self {
        Self::new(60, 2.0)
    }

    /// Consume one token for `key`, or say how long to wait.
    pub fn check(&self, key: &str) -> Decision {
        self.check_at(key, Instant::now())
    }

    /// Same as [`check`], with an explicit clock so time can be controlled in tests.
    pub fn check_at(&self, key: &str, now: Instant) -> Decision {
        let mut buckets = match self.buckets.lock() {
            Ok(guard) => guard,
            // A poisoned lock must not lift the limit. Refusing is the safe direction.
            Err(_) => {
                return Decision::Denied {
                    retry_after: Duration::from_secs(1),
                }
            }
        };

        // Review finding M-2: without expiry the table was a one-way street. 10 000 distinct
        // peer addresses - trivial over IPv6 - filled it and every *new* caller got 429 until
        // the process restarted. The attacker's own entries were long idle by then.
        //
        // Evicting only buckets that have refilled completely is safe: such a caller has its
        // full budget back, so dropping the entry changes nothing for them. An attacker
        // cannot use this to reset a budget, because a bucket that has refilled has nothing
        // to reset.
        if buckets.len() >= self.max_keys {
            let full = self.capacity;
            let refill = self.refill_per_second;
            buckets.retain(|_, bucket| {
                let elapsed = now
                    .saturating_duration_since(bucket.last_refill)
                    .as_secs_f64();
                (bucket.tokens + elapsed * refill).min(full) < full
            });
            if buckets.len() >= self.max_keys && !buckets.contains_key(key) {
                return Decision::Denied {
                    retry_after: Duration::from_secs(1),
                };
            }
        }

        let capacity = self.capacity;
        let refill = self.refill_per_second;
        let bucket = buckets.entry(key.to_string()).or_insert_with(|| Bucket {
            tokens: capacity,
            last_refill: now,
        });

        let elapsed = now
            .saturating_duration_since(bucket.last_refill)
            .as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * refill).min(capacity);
        bucket.last_refill = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            Decision::Allowed
        } else {
            let missing = 1.0 - bucket.tokens;
            let seconds = if refill > 0.0 { missing / refill } else { 60.0 };
            Decision::Denied {
                retry_after: Duration::from_secs_f64(seconds.min(3600.0)),
            }
        }
    }
}

/// The budgets the service runs with, one per reachable endpoint class.
#[derive(Debug, Clone)]
pub struct Limits {
    pub claim: std::sync::Arc<RateLimiter>,
    pub complete: std::sync::Arc<RateLimiter>,
    pub intake: std::sync::Arc<RateLimiter>,
    /// Only used by the public listener, which is off by default.
    pub feed: std::sync::Arc<RateLimiter>,
}

impl Limits {
    pub fn production() -> Self {
        Self {
            claim: std::sync::Arc::new(RateLimiter::claim()),
            complete: std::sync::Arc::new(RateLimiter::complete()),
            intake: std::sync::Arc::new(RateLimiter::intake()),
            feed: std::sync::Arc::new(RateLimiter::feed()),
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::production()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_budget_is_spent_then_refills() {
        let limiter = RateLimiter::new(2, 1.0);
        let start = Instant::now();

        assert_eq!(limiter.check_at("a", start), Decision::Allowed);
        assert_eq!(limiter.check_at("a", start), Decision::Allowed);
        assert!(matches!(
            limiter.check_at("a", start),
            Decision::Denied { .. }
        ));

        // one second later one token is back
        let later = start + Duration::from_secs(1);
        assert_eq!(limiter.check_at("a", later), Decision::Allowed);
    }

    #[test]
    fn keys_are_independent() {
        let limiter = RateLimiter::new(1, 0.0);
        let now = Instant::now();
        assert_eq!(limiter.check_at("a", now), Decision::Allowed);
        // b has its own budget: one noisy caller must not lock out another
        assert_eq!(limiter.check_at("b", now), Decision::Allowed);
        assert!(matches!(
            limiter.check_at("a", now),
            Decision::Denied { .. }
        ));
    }

    #[test]
    fn the_retry_hint_is_plausible() {
        let limiter = RateLimiter::new(1, 0.5); // one token per two seconds
        let start = Instant::now();
        limiter.check_at("k", start);
        match limiter.check_at("k", start) {
            Decision::Denied { retry_after } => {
                assert!(
                    retry_after >= Duration::from_secs(1) && retry_after <= Duration::from_secs(2),
                    "retry hint must be about one token's worth of time, got {retry_after:?}"
                );
            }
            Decision::Allowed => panic!("the budget must be exhausted"),
        }
    }

    #[test]
    fn tokens_do_not_exceed_the_capacity() {
        let limiter = RateLimiter::new(2, 100.0);
        let start = Instant::now();
        // a long idle period must not accumulate an unbounded budget
        let later = start + Duration::from_secs(3600);
        assert_eq!(limiter.check_at("a", later), Decision::Allowed);
        assert_eq!(limiter.check_at("a", later), Decision::Allowed);
        assert!(matches!(
            limiter.check_at("a", later),
            Decision::Denied { .. }
        ));
    }

    #[test]
    fn a_flood_of_distinct_keys_cannot_blow_up_the_table() {
        let limiter = RateLimiter::new(1, 1.0);
        let now = Instant::now();
        for index in 0..limiter.max_keys {
            assert_eq!(
                limiter.check_at(&format!("k{index}"), now),
                Decision::Allowed
            );
        }
        // the table is full; a new caller is refused instead of evicting an old entry
        assert!(matches!(
            limiter.check_at("one-more", now),
            Decision::Denied { .. }
        ));
    }

    #[test]
    fn the_presets_match_the_endpoint_they_guard() {
        // claim and the invitation attempt budget agree
        let claim = RateLimiter::claim();
        let now = Instant::now();
        for _ in 0..5 {
            assert_eq!(claim.check_at("d", now), Decision::Allowed);
        }
        assert!(matches!(claim.check_at("d", now), Decision::Denied { .. }));
    }

    /// Review finding M-2: with no expiry, 10 000 distinct keys made every *new* caller fail
    /// permanently. Now a filled table is pruned of buckets that have refilled - those
    /// callers have their full budget back, so dropping them changes nothing for them.
    #[test]
    fn a_full_table_recovers_instead_of_locking_everyone_out() {
        let limiter = RateLimiter::new(1, 1.0); // one token, one per second
        let start = Instant::now();

        // fill it
        for index in 0..limiter.max_keys {
            assert_eq!(
                limiter.check_at(&format!("k{index}"), start),
                Decision::Allowed
            );
        }

        // one second later every bucket has refilled; a new caller must be let in
        let later = start + Duration::from_secs(2);
        assert_eq!(
            limiter.check_at("a-new-caller", later),
            Decision::Allowed,
            "an idle table must not lock out newcomers forever"
        );

        // and a caller who is actively consuming is not evicted: after refilling, one token
        // is taken, so the bucket is not full and survives a second prune
        assert_eq!(limiter.check_at("busy", later), Decision::Allowed);
        assert!(matches!(
            limiter.check_at("busy", later),
            Decision::Denied { .. }
        ));
    }
}
