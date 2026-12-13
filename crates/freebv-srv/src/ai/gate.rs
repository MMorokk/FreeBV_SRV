//! Per-member limits kept in memory: turns per minute and turns running
//! at once. They reset when the server restarts, which is fine for abuse
//! limits; credits and budgets live in the database.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Default)]
struct Slot {
    running: u32,
    recent: VecDeque<Instant>,
}

/// Admits turns.
#[derive(Default, Clone)]
pub struct Gate(Arc<Mutex<HashMap<String, Slot>>>);

/// A running turn; dropping it frees the slot.
pub struct Permit {
    gate: Gate,
    user: String,
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut m = self.gate.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(s) = m.get_mut(&self.user) {
            s.running = s.running.saturating_sub(1);
            if s.running == 0 && s.recent.is_empty() {
                m.remove(&self.user);
            }
        }
    }
}

/// Why a turn was not let in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Busy {
    TooMany,
    Running,
}

impl Gate {
    pub fn enter(&self, user: &str, per_minute: u32, at_once: u32) -> Result<Permit, Busy> {
        self.enter_at(user, per_minute, at_once, Instant::now())
    }

    fn enter_at(
        &self,
        user: &str,
        per_minute: u32,
        at_once: u32,
        now: Instant,
    ) -> Result<Permit, Busy> {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let s = m.entry(user.to_owned()).or_default();
        while s
            .recent
            .front()
            .is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60))
        {
            s.recent.pop_front();
        }
        if s.running >= at_once {
            return Err(Busy::Running);
        }
        if s.recent.len() >= per_minute as usize {
            return Err(Busy::TooMany);
        }
        s.running += 1;
        s.recent.push_back(now);
        Ok(Permit {
            gate: self.clone(),
            user: user.to_owned(),
        })
    }

    /// Forgets members with nothing running and nothing in the last minute.
    pub fn sweep(&self) {
        let now = Instant::now();
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        m.retain(|_, s| {
            s.running > 0
                || s.recent
                    .back()
                    .is_some_and(|t| now.duration_since(*t) < Duration::from_secs(60))
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_running_and_rate() {
        let g = Gate::default();
        let t0 = Instant::now();
        let p = g.enter_at("a", 3, 1, t0).unwrap();
        assert_eq!(g.enter_at("a", 3, 1, t0).err(), Some(Busy::Running));
        assert!(g.enter_at("b", 3, 1, t0).is_ok());
        drop(p);
        drop(g.enter_at("a", 3, 1, t0).unwrap());
        drop(g.enter_at("a", 3, 1, t0).unwrap());
        assert_eq!(g.enter_at("a", 3, 1, t0).err(), Some(Busy::TooMany));
        let later = t0 + Duration::from_secs(61);
        assert!(g.enter_at("a", 3, 1, later).is_ok());
    }
}
