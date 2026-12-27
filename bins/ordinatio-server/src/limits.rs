//! Request limits per caller, as token buckets.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

pub struct Rate {
    /// Requests per second, and how many may come at once.
    pub per_second: f64,
    pub burst: f64,
    seen: Mutex<HashMap<String, (f64, Instant)>>,
}

impl Rate {
    pub fn new(per_second: f64, burst: f64) -> Self {
        Rate { per_second, burst, seen: Mutex::default() }
    }

    /// `Err` holds the seconds to wait.
    pub fn take(&self, who: &str) -> Result<(), u64> {
        let now = Instant::now();
        let mut m = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        if m.len() > 10_000 {
            // Whoever has a full bucket again needs no entry.
            m.retain(|_, (left, at)| *left + now.duration_since(*at).as_secs_f64() * self.per_second < self.burst);
        }
        let (left, at) = m.entry(who.to_owned()).or_insert((self.burst, now));
        *left = (*left + now.duration_since(*at).as_secs_f64() * self.per_second).min(self.burst);
        *at = now;
        if *left < 1.0 {
            return Err(((1.0 - *left) / self.per_second).ceil() as u64);
        }
        *left -= 1.0;
        Ok(())
    }
}
